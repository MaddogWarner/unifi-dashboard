import asyncio
import ipaddress
import logging
import re
from datetime import UTC, datetime

from sqlalchemy import select

from app.config import settings
from app.database import async_session_factory
from app.models.firewall import FirewallLog, FirewallPolicy
from app.security import sanitise_log_value

log = logging.getLogger(__name__)

_RULE_RE = re.compile(r"\[([A-Za-z0-9_\-]+?)-(A|D|R)\]")
MAX_DATAGRAM_BYTES = 4096
MAX_QUEUE_SIZE = 2000
_VALID_PROTO_RE = re.compile(r"^[A-Za-z0-9_-]{1,16}$")


def _parse_fields(line: str) -> dict[str, str | None] | None:
    # One pass over whitespace-delimited fields; duplicate keys consistently use
    # the last value. UniFi can attach IN= directly to the closing rule marker.
    fields: dict[str, str] = {}
    for token in line.split():
        key, separator, value = token.partition("=")
        key = key.rpartition("]")[2]
        if separator and key in {"IN", "SRC", "DST", "PROTO", "SPT", "DPT"}:
            fields[key] = value
    if not all(fields.get(key) for key in ("SRC", "DST", "PROTO")):
        return None
    result: dict[str, str | None] = {
        "iface": fields.get("IN"),
        "src": fields["SRC"],
        "dst": fields["DST"],
        "proto": fields["PROTO"],
    }
    for key, name in (("SPT", "spt"), ("DPT", "dpt")):
        value = fields.get(key, "")
        # Strip leading zeroes and bound the digit count before integer conversion.
        digits = value.lstrip("0") or "0"
        result[name] = digits if value.isdecimal() and len(digits) <= 5 and int(digits) <= 65535 else None
    return result


def _is_valid_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _source_allowed(
    source_ip: str,
    allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if not allowed_networks:
        return True
    try:
        addr = ipaddress.ip_address(source_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in allowed_networks)


class SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        *,
        queue: asyncio.Queue[str] | None = None,
        allowed_sources: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
    ) -> None:
        self.received_count = 0
        self.unparsed_count = 0
        self.parsed_count = 0
        self.dropped_count = 0
        self.rejected_source_count = 0
        self.queue: asyncio.Queue[str] = queue if queue is not None else asyncio.Queue(maxsize=MAX_QUEUE_SIZE)
        self.allowed_sources = (
            settings.parsed_syslog_allowed_sources if allowed_sources is None else allowed_sources
        )

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.received_count += 1
        source_ip = str(addr[0]) if addr else ""
        if not _source_allowed(source_ip, self.allowed_sources):
            self.rejected_source_count += 1
            if self.rejected_source_count <= 5 or self.rejected_source_count % 1000 == 0:
                log.warning(
                    "Rejected syslog datagram #%s from unauthorised source %s",
                    self.rejected_source_count,
                    sanitise_log_value(source_ip, max_length=64),
                )
            return
        if len(data) > MAX_DATAGRAM_BYTES:
            self._log_unparsed("oversize", f"{len(data)} bytes")
            return
        line = data.decode("utf-8", errors="replace").replace("\x00", "").strip()
        if self.received_count == 1:
            log.info(
                "Received first syslog datagram from %s:%s",
                sanitise_log_value(source_ip, max_length=64),
                addr[1] if len(addr) > 1 else 0,
            )
        try:
            self.queue.put_nowait(line)
        except asyncio.QueueFull:
            self.dropped_count += 1
            if self.dropped_count <= 5 or self.dropped_count % 1000 == 0:
                log.warning(
                    "Syslog queue full (max %s); dropped %s datagram(s)",
                    self.queue.maxsize,
                    self.dropped_count,
                )

    async def run_worker(self) -> None:
        while True:
            line = await self.queue.get()
            try:
                await self._process(line)
            except Exception:
                log.exception("Failed to process syslog datagram")
            finally:
                self.queue.task_done()

    async def _process(self, line: str) -> None:
        rule_match = _RULE_RE.search(line)
        if not rule_match:
            self._log_unparsed("rule marker", line)
            return
        fields = _parse_fields(line)
        if fields is None:
            self._log_unparsed("IP/port fields", line)
            return
        if not (_is_valid_ip(fields["src"]) and _is_valid_ip(fields["dst"])):
            self._log_unparsed("valid IP addresses", line)
            return
        proto = fields["proto"] or ""
        if not _VALID_PROTO_RE.fullmatch(proto):
            self._log_unparsed("valid protocol", line)
            return
        src_port, dst_port = fields["spt"], fields["dpt"]
        rule_name, action = rule_match.group(1), rule_match.group(2)
        async with async_session_factory() as session:
            async with session.begin():
                policy_id = await session.scalar(
                    select(FirewallPolicy.id).where(FirewallPolicy.name == rule_name)
                )
                session.add(
                    FirewallLog(
                        timestamp=datetime.now(UTC),
                        rule_name=rule_name,
                        action=action,
                        src_ip=fields["src"],
                        dst_ip=fields["dst"],
                        src_port=int(src_port) if src_port else None,
                        dst_port=int(dst_port) if dst_port else None,
                        protocol=proto,
                        interface=fields["iface"],
                        direction=None,
                        matched_policy_id=policy_id,
                        raw_line=line,
                    )
                )
        self.parsed_count += 1
        if self.parsed_count == 1:
            log.info(
                "Parsed first firewall syslog event for rule '%s'",
                sanitise_log_value(rule_name, max_length=128),
            )

    def _log_unparsed(self, reason: str, line: str) -> None:
        self.unparsed_count += 1
        safe_line = sanitise_log_value(line)
        if self.unparsed_count <= 5:
            log.warning(
                "Ignoring non-firewall syslog datagram #%s (missing %s): %s",
                self.unparsed_count,
                reason,
                safe_line,
            )
        elif self.unparsed_count % 1000 == 0:
            log.warning(
                "Ignored %s non-firewall syslog datagrams so far (missing %s); latest: %s",
                self.unparsed_count,
                reason,
                safe_line,
            )


async def start_syslog_server() -> None:
    loop = asyncio.get_running_loop()
    allowed = settings.parsed_syslog_allowed_sources
    if not allowed:
        log.warning(
            "SYSLOG_ALLOWED_SOURCES is unset; UDP syslog accepts datagrams from any source IP"
        )
    protocol = SyslogProtocol(allowed_sources=allowed)
    worker = asyncio.create_task(protocol.run_worker())
    transport, _ = await loop.create_datagram_endpoint(
        lambda: protocol,
        local_addr=("0.0.0.0", settings.syslog_port),  # nosec B104 - container listens for LAN syslog
    )
    log.info("Syslog receiver listening on UDP 0.0.0.0:%s", settings.syslog_port)
    try:
        await asyncio.get_running_loop().create_future()
    finally:
        worker.cancel()
        transport.close()
