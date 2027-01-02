import asyncio
import json
import logging
import re
import zlib
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert

from app.config import settings
from app.database import async_session_factory
from app.models.cve import CVEAlert, CVEDeviceLink, DeviceInventory
from app.models.settings import AppSetting
from app.security import decrypt_secret, validate_outbound_url
from app.services import unifi_client

log = logging.getLogger(__name__)

NVD_MODIFIED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"
UI_RELEASES_URL = "https://community.ui.com/releases"
MAX_NVD_COMPRESSED_BYTES = 25 * 1024 * 1024
MAX_NVD_DECOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_BULLETIN_PAGES = 20
MAX_BULLETIN_BYTES = 5 * 1024 * 1024

_UBIQUITI_VENDORS = {"ui", "ubnt", "ubiquiti"}
_NETWORK_APP_PRODUCTS = {"unifi_network_application", "unifi_network_controller", "unifi_controller"}
_UNIFI_OS_PRODUCTS = {"unifi_os", "unifi_os_server", "unifi_os_console"}
_GATEWAY_TYPES = {"udm", "ugw", "uxg", "udr", "ucg"}


async def _get_setting(key: str, default: str = "") -> str:
    async with async_session_factory() as session:
        row = await session.get(AppSetting, key)
        return row.value if row else default


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, default=str)


def _parse_cpe(criteria: str) -> tuple[str, str, str, str] | None:
    """Return (part, vendor, product, version) for a CPE 2.3 string."""
    if not criteria or not criteria.startswith("cpe:2.3:"):
        return None
    parts = criteria.split(":")
    if len(parts) < 6:
        return None
    return parts[2].lower(), parts[3].lower(), parts[4].lower(), parts[5].lower()


def _is_ubiquiti_cpe(criteria: str) -> bool:
    parsed = _parse_cpe(criteria)
    return parsed is not None and parsed[1] in _UBIQUITI_VENDORS


def _ubiquiti_cpes(cve: dict) -> list[str]:
    cpes: list[str] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                if _is_ubiquiti_cpe(criteria):
                    cpes.append(criteria)
    return cpes


def _parse_version(value: str | None) -> tuple[int, ...] | None:
    if not value:
        return None
    match = re.search(r"(\d+(?:\.\d+)*)", value.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _compare_versions(actual: tuple[int, ...], bound: tuple[int, ...]) -> int:
    """Compare actual firmware/app version against an NVD bound at the bound's precision.

    UniFi firmware commonly appends a 4th build segment (e.g. 6.5.32.14509) while NVD
    publishes 3-part versions (e.g. 6.5.32). Comparing at the bound's segment length
    ensures 6.5.32.14509 is treated as equal to 6.5.32 rather than strictly greater.
    """
    length = len(bound)
    padded = actual[:length] + (0,) * max(0, length - len(actual))
    if padded < bound:
        return -1
    if padded > bound:
        return 1
    return 0


def _evaluate_version_match(actual_version: str | None, cpe_match: dict[str, Any]) -> str:
    """Evaluate a target version against an NVD cpeMatch object.

    Returns:
        "vulnerable" — version falls inside the vulnerable range.
        "patched" — version is confirmed newer than the fixed/upper bound.
        "not_affected" — version is strictly below the lower bound (never vulnerable).
        "unknown" — target version or CPE range cannot be compared.
    """
    actual = _parse_version(actual_version)
    if actual is None:
        return "unknown"

    start_inc = _parse_version(cpe_match.get("versionStartIncluding"))
    start_exc = _parse_version(cpe_match.get("versionStartExcluding"))
    end_inc = _parse_version(cpe_match.get("versionEndIncluding"))
    end_exc = _parse_version(cpe_match.get("versionEndExcluding"))

    parsed_cpe = _parse_cpe(str(cpe_match.get("criteria") or ""))
    exact_raw = parsed_cpe[3] if parsed_cpe else "*"
    exact_ver = None if exact_raw in {"*", "-", ""} else _parse_version(exact_raw)

    if end_exc is not None or end_inc is not None or start_inc is not None or start_exc is not None:
        if start_inc is not None and _compare_versions(actual, start_inc) < 0:
            return "not_affected"
        if start_exc is not None and _compare_versions(actual, start_exc) <= 0:
            return "not_affected"
        if end_exc is not None and _compare_versions(actual, end_exc) >= 0:
            return "patched"
        if end_inc is not None and _compare_versions(actual, end_inc) > 0:
            return "patched"
        return "vulnerable"

    if exact_ver is not None:
        cmp_val = _compare_versions(actual, exact_ver)
        if cmp_val == 0:
            return "vulnerable"
        return "patched" if cmp_val > 0 else "not_affected"

    return "unknown"


def _normalise_token(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def _device_matches_hw(device: DeviceInventory, hw_products: set[str]) -> bool:
    model_tok = _normalise_token(device.model)
    name_tok = _normalise_token(device.name)
    for hw in hw_products:
        hw_tok = _normalise_token(hw.replace("\\", ""))
        if not hw_tok:
            continue
        if model_tok and (model_tok == hw_tok or hw_tok in model_tok or model_tok in hw_tok):
            return True
        if name_tok and (name_tok == hw_tok or hw_tok in name_tok):
            return True
    return False


def _device_matches_product(device: DeviceInventory, product: str, hw_products: set[str]) -> bool:
    if hw_products:
        return _device_matches_hw(device, hw_products)
    model_tok = _normalise_token(device.model)
    name_tok = _normalise_token(device.name)
    prod_tok = _normalise_token(product)
    if not prod_tok:
        return False
    if model_tok and (model_tok in prod_tok or prod_tok in model_tok):
        return True
    if name_tok and (name_tok in prod_tok or prod_tok in name_tok):
        return True
    return False


def _find_gateway_device(devices: list[DeviceInventory]) -> DeviceInventory | None:
    for device in devices:
        raw = {}
        if device.raw_json:
            try:
                raw = json.loads(device.raw_json)
            except json.JSONDecodeError:
                raw = {}
        dev_type = str(raw.get("type") or "").lower()
        model_lower = (device.model or "").lower()
        if dev_type in _GATEWAY_TYPES or any(model_lower.startswith(prefix) for prefix in _GATEWAY_TYPES):
            return device
    return None


def evaluate_cve_against_inventory(
    cve: CVEAlert,
    devices: list[DeviceInventory],
    *,
    network_app_version: str | None = None,
    unifi_os_version: str | None = None,
) -> tuple[set[int], bool, bool]:
    """Evaluate a CVE against the synced device inventory and console versions.

    Returns:
        (vulnerable_device_ids, console_vulnerable, all_matched_patched)
        - vulnerable_device_ids: DeviceInventory IDs confirmed vulnerable (or matched without version range).
        - console_vulnerable: True when UniFi Network / UniFi OS matches and is still vulnerable.
        - all_matched_patched: True when at least one installed target matched this CVE's product
          and every matched target is confirmed on a patched version (safe to auto-acknowledge).
    """
    if not cve.raw_json:
        return set(), False, False
    try:
        raw = json.loads(cve.raw_json)
    except json.JSONDecodeError:
        return set(), False, False

    configs = raw.get("configurations") or []
    gateway = _find_gateway_device(devices)
    os_version = unifi_os_version or (gateway.firmware_version if gateway else None)

    vulnerable_ids: set[int] = set()
    console_vulnerable = False
    matched_any = False
    any_unpatched = False

    for config in configs:
        nodes = config.get("nodes") or []
        vuln_matches: list[dict[str, Any]] = []
        hw_products: set[str] = set()
        for node in nodes:
            for match in node.get("cpeMatch") or []:
                criteria = str(match.get("criteria") or "")
                parsed = _parse_cpe(criteria)
                if not parsed or parsed[1] not in _UBIQUITI_VENDORS:
                    continue
                part, _vendor, product, _ver = parsed
                if match.get("vulnerable", True):
                    vuln_matches.append(match)
                elif part == "h":
                    hw_products.add(product)

        for match in vuln_matches:
            parsed = _parse_cpe(str(match.get("criteria") or ""))
            if not parsed:
                continue
            product = parsed[2]

            if product in _NETWORK_APP_PRODUCTS and network_app_version:
                matched_any = True
                verdict = _evaluate_version_match(network_app_version, match)
                if verdict in {"vulnerable", "unknown"}:
                    any_unpatched = True
                    console_vulnerable = True
                    if gateway is not None:
                        vulnerable_ids.add(gateway.id)
                continue

            if product in _UNIFI_OS_PRODUCTS and os_version:
                matched_any = True
                verdict = _evaluate_version_match(os_version, match)
                if verdict in {"vulnerable", "unknown"}:
                    any_unpatched = True
                    console_vulnerable = True
                    if gateway is not None:
                        vulnerable_ids.add(gateway.id)
                continue

            for device in devices:
                if not _device_matches_product(device, product, hw_products):
                    continue
                matched_any = True
                verdict = _evaluate_version_match(device.firmware_version, match)
                if verdict in {"vulnerable", "unknown"}:
                    any_unpatched = True
                    vulnerable_ids.add(device.id)

    all_matched_patched = matched_any and not any_unpatched
    return vulnerable_ids, console_vulnerable, all_matched_patched


def _best_metric(cve: dict) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_items = metrics.get(key) or []
        if not metric_items:
            continue
        cvss = metric_items[0].get("cvssData", {})
        score = cvss.get("baseScore")
        severity = cvss.get("baseSeverity") or metric_items[0].get("baseSeverity")
        return float(score) if score is not None else None, severity
    return None, None


async def _download_bounded(client: httpx.AsyncClient, url: str, max_bytes: int) -> bytes:
    chunks = bytearray()
    async with client.stream("GET", url) as response:
        response.raise_for_status()
        async for chunk in response.aiter_bytes():
            chunks.extend(chunk)
            if len(chunks) > max_bytes:
                raise ValueError(f"Response from {url} exceeded {max_bytes} byte limit")
    return bytes(chunks)


def _decompress_gzip_bounded(raw: bytes, max_bytes: int) -> bytes:
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    output = decompressor.decompress(raw, max_bytes + 1)
    if len(output) > max_bytes or decompressor.unconsumed_tail:
        raise ValueError(f"Decompressed NVD feed exceeded {max_bytes} byte limit")
    tail = decompressor.flush(max_bytes - len(output) + 1)
    if len(output) + len(tail) > max_bytes:
        raise ValueError(f"Decompressed NVD feed exceeded {max_bytes} byte limit")
    return output + tail


async def _run_nvd_poll(proxy: str | None) -> None:
    async with httpx.AsyncClient(proxy=proxy, timeout=60, follow_redirects=False) as client:
        raw = await _download_bounded(client, NVD_MODIFIED_URL, MAX_NVD_COMPRESSED_BYTES)
    data = json.loads(_decompress_gzip_bounded(raw, MAX_NVD_DECOMPRESSED_BYTES))

    async with async_session_factory() as session:
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            if not cve_id:
                continue
            score, severity = _best_metric(cve)
            if score is None or score < 7.0:
                continue
            cpes = _ubiquiti_cpes(cve)
            if not cpes:
                continue
            description = next(
                (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                cve_id,
            )
            await session.execute(
                insert(CVEAlert)
                .values(
                    cve_id=cve_id,
                    title=description[:200],
                    description=description,
                    severity=(severity or "HIGH").upper(),
                    cvss_score=score,
                    published_at=_parse_datetime(cve.get("published")),
                    source="nvd",
                    affected_cpe=",".join(cpes),
                    raw_json=_json(cve),
                )
                .on_conflict_do_nothing(index_elements=["cve_id"])
            )
        await session.commit()


async def _run_bulletin_scrape(proxy: str | None) -> None:
    async with httpx.AsyncClient(proxy=proxy, timeout=30, follow_redirects=False) as client:
        index_bytes = await _download_bounded(client, UI_RELEASES_URL, MAX_BULLETIN_BYTES)
        index_text = index_bytes.decode("utf-8", errors="replace")
        paths = sorted(set(re.findall(r'href="(/releases/Security-Advisory-Bulletin[^"]+)"', index_text)))[
            :MAX_BULLETIN_PAGES
        ]
        for path in paths:
            url = f"https://community.ui.com{path}"
            page_bytes = await _download_bounded(client, url, MAX_BULLETIN_BYTES)
            page_text = page_bytes.decode("utf-8", errors="replace")
            for cve_id in set(re.findall(r"CVE-\d{4}-\d+", page_text)):
                async with async_session_factory() as session:
                    existing = await session.scalar(select(CVEAlert).where(CVEAlert.cve_id == cve_id))
                    if existing:
                        await session.execute(
                            update(CVEAlert)
                            .where(CVEAlert.cve_id == cve_id, CVEAlert.source == "nvd")
                            .values(source="ubiquiti", ubiquiti_bulletin_url=url)
                        )
                    else:
                        session.add(
                            CVEAlert(
                                cve_id=cve_id,
                                title=cve_id,
                                description="Ubiquiti security advisory bulletin",
                                severity="HIGH",
                                source="ubiquiti",
                                ubiquiti_bulletin_url=url,
                            )
                        )
                    await session.commit()


async def _update_device_inventory() -> None:
    devices = await unifi_client.get_devices()
    now = datetime.now(UTC)
    seen_uids: set[str] = set()
    async with async_session_factory() as session:
        for device in devices:
            uid = device.get("_id") or device.get("id") or device.get("mac")
            if not uid:
                continue
            seen_uids.add(uid)
            existing = await session.scalar(select(DeviceInventory).where(DeviceInventory.unifi_id == uid))
            if existing is None:
                existing = DeviceInventory(unifi_id=uid)
                session.add(existing)
            existing.name = device.get("name") or device.get("hostname")
            existing.model = device.get("model")
            existing.firmware_version = device.get("version")
            # Gateways report their WAN address in "ip" and their management address in "lan_ip".
            existing.ip_address = device.get("lan_ip") or device.get("ip")
            existing.site = settings.unifi_site
            existing.raw_json = _json(device)
            existing.synced_at = now
        if seen_uids:
            await session.execute(delete(DeviceInventory).where(DeviceInventory.unifi_id.not_in(seen_uids)))
        await session.commit()


async def _match_cves_to_devices() -> None:
    sysinfo = await unifi_client.get_sysinfo()
    network_app_version = sysinfo.get("version") if isinstance(sysinfo, dict) else None
    unifi_os_version = sysinfo.get("console_display_version") if isinstance(sysinfo, dict) else None
    now = datetime.now(UTC)

    async with async_session_factory() as session:
        devices = list((await session.scalars(select(DeviceInventory))).all())
        cves = list((await session.scalars(select(CVEAlert))).all())
        previous_links = list((await session.scalars(select(CVEDeviceLink))).all())
        previously_linked_cves = {link.cve_id for link in previous_links}

        # Drop stale non-Ubiquiti false positives (e.g. provectus:ui Kafka UI) from earlier polls.
        non_ubiquiti_ids: list[int] = []
        valid_cves: list[CVEAlert] = []
        for cve in cves:
            if cve.source == "nvd" and cve.affected_cpe:
                cpes = [item.strip() for item in cve.affected_cpe.split(",") if item.strip()]
                if cpes and not any(_is_ubiquiti_cpe(cpe) for cpe in cpes):
                    non_ubiquiti_ids.append(cve.id)
                    continue
            valid_cves.append(cve)
        if non_ubiquiti_ids:
            await session.execute(delete(CVEAlert).where(CVEAlert.id.in_(non_ubiquiti_ids)))
            log.info("Removed %d non-Ubiquiti false-positive CVE alert(s)", len(non_ubiquiti_ids))

        await session.execute(delete(CVEDeviceLink))
        auto_acked = 0
        for cve in valid_cves:
            vulnerable_ids, console_vulnerable, all_matched_patched = evaluate_cve_against_inventory(
                cve,
                devices,
                network_app_version=network_app_version,
                unifi_os_version=unifi_os_version,
            )
            for device_id in vulnerable_ids:
                session.add(CVEDeviceLink(cve_id=cve.cve_id, device_id=device_id))
            if (
                cve.acknowledged_at is None
                and not vulnerable_ids
                and not console_vulnerable
                and (all_matched_patched or cve.cve_id in previously_linked_cves)
            ):
                cve.acknowledged_at = now
                auto_acked += 1
        if auto_acked:
            log.info("Auto-acknowledged %d patched CVE alert(s)", auto_acked)
        await session.commit()


async def run_cve_collector_once() -> None:
    proxy_url = decrypt_secret(await _get_setting("http_proxy.url"))
    proxy_enabled = (await _get_setting("http_proxy.enabled", "false")).lower() == "true"
    proxy = proxy_url if proxy_enabled and proxy_url else None
    if proxy:
        validate_outbound_url(proxy, allow_private=True, require_dns=True)
    await _run_nvd_poll(proxy)
    await _run_bulletin_scrape(proxy)
    await _update_device_inventory()
    await _match_cves_to_devices()


async def run_cve_collector() -> None:
    while True:
        interval_hours = 24
        enabled = False
        try:
            enabled = (await _get_setting("cve_monitoring.enabled", "false")).lower() == "true"
            interval_hours = max(int(await _get_setting("cve_monitoring.poll_interval_hours", "24")), 1)
            if enabled:
                await run_cve_collector_once()
        except Exception:
            log.exception("CVE collector error")
        await asyncio.sleep(interval_hours * 3600 if enabled else 60)
