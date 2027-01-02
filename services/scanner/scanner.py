import asyncio
import ipaddress
import logging
import os
import re
import secrets
from typing import Literal

from defusedxml import ElementTree as ET
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="UniFi Dashboard Scanner")
log = logging.getLogger(__name__)

MAX_PORTS_PER_SCAN = 1024
MAX_CONCURRENT_SCANS = int(os.getenv("SCANNER_MAX_CONCURRENT", "2"))
SCANNER_AUTH_TOKEN = os.getenv("SCANNER_AUTH_TOKEN", "").strip()
_SCAN_SEMAPHORE = asyncio.Semaphore(max(1, MAX_CONCURRENT_SCANS))
_PORT_SPEC_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")

_RFC1918 = [
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
]


def _is_private(ip: str) -> bool:
    try:
        address = ipaddress.IPv4Address(ip)
        return any(address in network for network in _RFC1918)
    except ValueError:
        return False


def _validate_ports(ports: str) -> str:
    spec = ports.strip()
    if not spec or len(spec) > 256 or not _PORT_SPEC_RE.fullmatch(spec):
        raise ValueError(
            "ports must be comma-separated port numbers or ranges (e.g. 22,80,443,8000-8080)"
        )
    total = 0
    for token in spec.split(","):
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                raise ValueError("port range must be within 1-65535 with start <= end")
            total += end - start + 1
        else:
            port = int(token)
            if not 1 <= port <= 65535:
                raise ValueError("port numbers must be within 1-65535")
            total += 1
        if total > MAX_PORTS_PER_SCAN:
            raise ValueError(f"port specification exceeds maximum of {MAX_PORTS_PER_SCAN} ports")
    return spec


class ScanRequest(BaseModel):
    target: str
    ports: str = Field(default="1-1024", max_length=256)
    scan_type: Literal["connect", "syn", "udp"] = "connect"


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/scan")
async def scan(
    request: ScanRequest,
    authorization: str | None = Header(default=None),
) -> dict:
    if SCANNER_AUTH_TOKEN:
        scheme, _, supplied = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not secrets.compare_digest(supplied, SCANNER_AUTH_TOKEN):
            raise HTTPException(401, "Invalid scanner token")

    if not _is_private(request.target):
        raise HTTPException(400, "Only RFC1918 addresses may be scanned")

    try:
        validated_ports = _validate_ports(request.ports)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    flags = {"connect": "-sT", "syn": "-sS", "udp": "-sU"}[request.scan_type]
    async with _SCAN_SEMAPHORE:
        proc = await asyncio.create_subprocess_exec(
            "nmap",
            "-oX",
            "-",
            flags,
            request.target,
            "-p",
            validated_ports,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            log.warning("nmap scan timed out for target=%s", request.target)
            raise HTTPException(504, "Port scan timed out") from exc

    if proc.returncode != 0:
        log.warning(
            "nmap scan failed rc=%s target=%s stderr=%s",
            proc.returncode,
            request.target,
            stderr.decode(errors="replace")[:500],
        )
        raise HTTPException(500, "Port scan failed")
    return {"host": request.target, "ports": _parse_nmap_xml(stdout.decode(errors="replace"))}


def _parse_nmap_xml(xml_str: str) -> list[dict]:
    root = ET.fromstring(xml_str)
    results = []
    for port in root.findall(".//port"):
        state_el = port.find("state")
        service_el = port.find("service")
        results.append(
            {
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"),
                "state": state_el.get("state", "") if state_el is not None else "",
                "service": service_el.get("name", "") if service_el is not None else "",
                "reason": state_el.get("reason", "") if state_el is not None else "",
            }
        )
    return results
