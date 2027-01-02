import asyncio
import logging
from typing import Any

import httpx
from sqlalchemy import select

from app.config import settings
from app.database import async_session_factory
from app.models.settings import AppSetting
from app.security import decrypt_secret, validate_outbound_url, validate_unifi_site

log = logging.getLogger(__name__)
MAX_RETRY_AFTER_SECONDS = 60.0


def _parse_retry_after(value: str | None) -> float:
    if not value:
        return 5.0
    try:
        delay = float(value)
    except ValueError:
        return 5.0
    return max(1.0, min(delay, MAX_RETRY_AFTER_SECONDS))


async def _load_config() -> tuple[str, str, str, bool | str]:
    """Returns (base_v1, base_v2, api_key, verify_ssl). DB values override env vars."""
    async with async_session_factory() as session:
        rows = {
            r.key: r.value
            for r in (
                await session.scalars(
                    select(AppSetting).where(
                        AppSetting.key.in_(
                            ["unifi.host", "unifi.api_key", "unifi.site", "unifi.verify_ssl"]
                        )
                    )
                )
            ).all()
        }
    host = (rows.get("unifi.host") or settings.unifi_host).rstrip("/")
    api_key = decrypt_secret(rows.get("unifi.api_key")) or settings.unifi_api_key
    site = rows.get("unifi.site") or settings.unifi_site
    verify_flag = rows.get("unifi.verify_ssl", str(settings.unifi_verify_ssl)).lower() == "true"
    verify: bool | str = settings.unifi_ca_bundle if settings.unifi_ca_bundle else verify_flag
    validate_outbound_url(host, allow_private=True)
    validate_unifi_site(site)
    return (
        f"{host}/proxy/network/api/s/{site}",
        f"{host}/proxy/network/integration/v1/sites/{site}",
        api_key,
        verify,
    )


def _client(api_key: str, verify: bool | str) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"X-API-KEY": api_key, "Accept": "application/json"},
        verify=verify,
        timeout=15,
        follow_redirects=False,
    )


def _raise_with_body(exc: httpx.HTTPStatusError) -> None:
    body = exc.response.text[:500].strip()
    msg = str(exc) + (f" — body: {body}" if body else "")
    raise httpx.HTTPStatusError(msg, request=exc.request, response=exc.response) from exc


async def _get(url: str, api_key: str, verify: bool | str) -> Any:
    async with _client(api_key, verify) as client:
        response = await client.get(url)
        if response.status_code == 429:
            await asyncio.sleep(_parse_retry_after(response.headers.get("Retry-After")))
            response = await client.get(url)
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            _raise_with_body(exc)
        return response.json()


async def _request(
    method: str, url: str, api_key: str, verify: bool | str, payload: dict | None = None
) -> Any:
    async with _client(api_key, verify) as client:
        response = await client.request(method, url, json=payload)
        if response.status_code == 429:
            await asyncio.sleep(_parse_retry_after(response.headers.get("Retry-After")))
            response = await client.request(method, url, json=payload)
        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            _raise_with_body(exc)
        if response.content:
            return response.json()
        return {}


def _data_items(data: Any) -> list[dict]:
    if isinstance(data, dict):
        items = data.get("data", data)
    else:
        items = data
    return items if isinstance(items, list) else [items]


def _first_item(data: Any) -> dict:
    items = _data_items(data)
    return items[0] if items else {}


async def get_firewall_policies() -> list[dict]:
    _base_v1, base_v2, api_key, verify = await _load_config()
    try:
        data = await _get(f"{base_v2}/firewall-policies", api_key, verify)
        return data.get("data", data) if isinstance(data, dict) else data
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            log.warning("firewall-policies v2 not available; falling back to legacy rules only")
            return []
        raise


async def get_firewall_rules() -> list[dict]:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _get(f"{base_v1}/rest/firewallrule", api_key, verify)
    return data.get("data", [])


async def get_port_forwards() -> list[dict] | None:
    base_v1, _base_v2, api_key, verify = await _load_config()
    try:
        data = await _get(f"{base_v1}/rest/portforward", api_key, verify)
        return _data_items(data)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            log.warning("portforward v1 endpoint not available; skipping WAN exposure correlation")
            return None
        raise


async def get_devices() -> list[dict]:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _get(f"{base_v1}/stat/device", api_key, verify)
    return _data_items(data)


async def get_sysinfo() -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    try:
        data = await _get(f"{base_v1}/stat/sysinfo", api_key, verify)
        items = _data_items(data)
        return items[0] if items and isinstance(items[0], dict) else {}
    except Exception:
        log.debug("Unable to fetch UniFi sysinfo; continuing without console application version")
        return {}


async def get_firewall_groups() -> list[dict]:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _get(f"{base_v1}/rest/firewallgroup", api_key, verify)
    return _data_items(data)


async def create_firewall_group(payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    try:
        data = await _request("POST", f"{base_v1}/rest/firewallgroup", api_key, verify, payload)
        return _first_item(data)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 400:
            raise
        # Group may already exist in UniFi from a prior failed attempt; reuse it if so.
        groups = await get_firewall_groups()
        existing = next((g for g in groups if g.get("name") == payload.get("name")), None)
        if existing:
            log.warning(
                "Firewall group '%s' already exists in UniFi (id=%s); reusing",
                payload.get("name"),
                existing.get("_id"),
            )
            return existing
        raise


async def update_firewall_group(group_id: str, payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _request("PUT", f"{base_v1}/rest/firewallgroup/{group_id}", api_key, verify, payload)
    return _first_item(data)


async def delete_firewall_group(group_id: str) -> None:
    base_v1, _base_v2, api_key, verify = await _load_config()
    await _request("DELETE", f"{base_v1}/rest/firewallgroup/{group_id}", api_key, verify)


async def create_firewall_rule(payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _request("POST", f"{base_v1}/rest/firewallrule", api_key, verify, payload)
    return _first_item(data)


async def update_firewall_rule(rule_id: str, payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _request("PUT", f"{base_v1}/rest/firewallrule/{rule_id}", api_key, verify, payload)
    return _first_item(data)


async def delete_firewall_rule(rule_id: str) -> None:
    base_v1, _base_v2, api_key, verify = await _load_config()
    await _request("DELETE", f"{base_v1}/rest/firewallrule/{rule_id}", api_key, verify)


async def get_networks() -> list[dict]:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _get(f"{base_v1}/rest/networkconf", api_key, verify)
    return data.get("data", [])


async def get_ids_config() -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _get(f"{base_v1}/rest/setting/ips", api_key, verify)
    items = data.get("data", [])
    return items[0] if items else {}


async def get_threat_events(limit: int = 500) -> list[dict]:
    base_v1, _base_v2, api_key, verify = await _load_config()
    try:
        data = await _get(f"{base_v1}/stat/event?_limit={limit}", api_key, verify)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            log.warning("stat/event endpoint not available; threat events will not be collected")
            return []
        raise
    events = data.get("data", [])
    return [event for event in events if event.get("key", "").startswith("EVT_IPS_")]


async def get_zones() -> list[dict]:
    _base_v1, base_v2, api_key, verify = await _load_config()
    try:
        data = await _get(f"{base_v2}/firewall-zones", api_key, verify)
        return data.get("data", data) if isinstance(data, dict) else data
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return []
        raise


async def get_zones_list() -> list[dict]:
    """Returns zone list from /proxy/network/v2/api/site/{site}/firewall/zone. Returns [] if unavailable."""
    base_v1, _base_v2, api_key, verify = await _load_config()
    # The zone list lives at a separate v2 internal API path, not the integration API.
    # /rest/zone → 400, integration /firewall-zones → 404 on Network 10.4.x.
    host, _, site = base_v1.rpartition("/proxy/network/api/s/")
    url = f"{host}/proxy/network/v2/api/site/{site}/firewall/zone"
    try:
        data = await _get(url, api_key, verify)
        items = data if isinstance(data, list) else _data_items(data)
        log.debug("Zone list loaded (%d zones)", len(items))
        return items
    except httpx.HTTPStatusError as exc:
        log.warning("Zone list endpoint returned HTTP %s", exc.response.status_code)
        return []
    except Exception as exc:
        log.warning("Zone list failed: %s", exc)
        return []


def _v2_policy_base(base_v1: str) -> str:
    """Returns /proxy/network/v2/api/site/{site} from the v1 base URL."""
    host, _, site = base_v1.rpartition("/proxy/network/api/s/")
    return f"{host}/proxy/network/v2/api/site/{site}"


async def zone_policy_api_available() -> bool:
    """Returns True if the v2 internal firewall-policies endpoint exists on this device."""
    base_v1, _base_v2, api_key, verify = await _load_config()
    url = f"{_v2_policy_base(base_v1)}/firewall-policies"
    try:
        await _get(url, api_key, verify)
        return True
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (400, 404):
            return False
        raise


async def get_zone_policies() -> list[dict]:
    """Returns [] if endpoint not available."""
    base_v1, _base_v2, api_key, verify = await _load_config()
    url = f"{_v2_policy_base(base_v1)}/firewall-policies"
    try:
        data = await _get(url, api_key, verify)
        return _data_items(data)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (400, 404):
            return []
        raise


async def create_zone_policy(payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _request("POST", f"{_v2_policy_base(base_v1)}/firewall-policies", api_key, verify, payload)
    return _first_item(data)


async def update_zone_policy(policy_id: str, payload: dict) -> dict:
    base_v1, _base_v2, api_key, verify = await _load_config()
    data = await _request("PUT", f"{_v2_policy_base(base_v1)}/firewall-policies/{policy_id}", api_key, verify, payload)
    return _first_item(data)


async def delete_zone_policy(policy_id: str) -> None:
    base_v1, _base_v2, api_key, verify = await _load_config()
    await _request("DELETE", f"{_v2_policy_base(base_v1)}/firewall-policies/{policy_id}", api_key, verify)


async def get_sites() -> list[dict]:
    _base_v1, base_v2, api_key, verify = await _load_config()
    # sites endpoint is at the v2 root (no site segment) — strip the site suffix
    host = base_v2.split("/proxy/network/integration/v1/sites/")[0]
    data = await _get(f"{host}/proxy/network/integration/v1/sites", api_key, verify)
    return data.get("data", data) if isinstance(data, dict) else data


async def check_connectivity() -> bool:
    try:
        await get_sites()
        return True
    except Exception:
        log.exception("UniFi connectivity check failed")
        return False
