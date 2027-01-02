import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cve import CVEAlert, CVEDeviceLink, DeviceInventory
from app.models.firewall import FirewallPolicy, FirewallPortForward, FirewallRule
from app.models.network import IdsConfig, Network
from app.models.scan import ScanResult
from app.schemas.assessment import AssessmentReportOut, CheckResultOut, CheckStatus

log = logging.getLogger(__name__)

DMZ_SCAN_MAX_AGE = timedelta(days=30)
_GATEWAY_DEVICE_TYPES = {"udm", "ugw", "uxg", "udr", "ucg"}
_UNTRUSTED_ZONE_TOKENS = ("iot", "smart home", "smarthome", "untrusted", "camera", "cctv")
_MANAGEMENT_ZONE_TOKENS = ("management", "mgmt", "admin", "infra")


def _parse_raw(raw_json: str | None) -> dict[str, Any]:
    if not raw_json:
        return {}
    try:
        parsed = json.loads(raw_json)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _is_predefined(raw: dict[str, Any]) -> bool:
    return bool(raw.get("predefined"))


def _is_return_traffic(raw: dict[str, Any]) -> bool:
    state_type = str(raw.get("connection_state_type") or "").upper()
    if state_type == "RESPOND_ONLY":
        return True
    states = {str(s).upper() for s in (raw.get("connection_states") or []) if s}
    return bool(states) and states <= {"ESTABLISHED", "RELATED"}


def _is_unscoped_endpoint(endpoint: Any) -> bool:
    if not isinstance(endpoint, dict):
        return True
    target = str(endpoint.get("matching_target") or "ANY").upper()
    port_type = str(endpoint.get("port_matching_type") or "ANY").upper()
    return target in {"", "ANY"} and port_type in {"", "ANY"}


def _normalise_utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


def _gateway_ips_from_devices(devices: list[DeviceInventory]) -> set[str]:
    ips: set[str] = set()
    for device in devices:
        raw = _parse_raw(device.raw_json)
        dev_type = str(raw.get("type") or "").lower()
        lan_ip = raw.get("lan_ip")
        if lan_ip:
            ips.add(str(lan_ip))
        if dev_type in _GATEWAY_DEVICE_TYPES and device.ip_address:
            ips.add(device.ip_address)
    return ips


async def build_report(db: AsyncSession) -> AssessmentReportOut:
    policies = list((await db.scalars(select(FirewallPolicy))).all())
    rules = list((await db.scalars(select(FirewallRule))).all())
    try:
        port_forwards = list((await db.scalars(select(FirewallPortForward))).all())
    except SQLAlchemyError:
        log.exception("Port-forward evidence table unavailable; continuing assessment without it")
        port_forwards = []
    networks = list((await db.scalars(select(Network))).all())
    ids_config = await db.scalar(select(IdsConfig).order_by(IdsConfig.synced_at.desc()).limit(1))
    last_scan = await db.scalar(
        select(ScanResult)
        .where(ScanResult.status == "done")
        .order_by(ScanResult.completed_at.desc(), ScanResult.created_at.desc())
    )
    try:
        devices = list((await db.scalars(select(DeviceInventory))).all())
        unacked_cves = list(
            (await db.scalars(select(CVEAlert).where(CVEAlert.acknowledged_at.is_(None)))).all()
        )
        cve_links = list((await db.scalars(select(CVEDeviceLink))).all())
    except SQLAlchemyError:
        log.exception("CVE/device tables unavailable; continuing assessment without CVE posture")
        devices = []
        unacked_cves = []
        cve_links = []

    checks = await run_checks(
        policies,
        rules,
        port_forwards,
        networks,
        ids_config,
        last_scan,
        devices=devices,
        unacked_cves=unacked_cves,
        cve_links=cve_links,
    )
    pass_count = sum(1 for check in checks if check.status == "pass")
    warn_count = sum(1 for check in checks if check.status == "warn")
    fail_count = sum(1 for check in checks if check.status == "fail")
    not_applicable_count = sum(1 for check in checks if check.status == "not_applicable")

    scored_checks = [check for check in checks if check.status != "not_applicable"]
    max_weight = sum(check.weight for check in scored_checks)
    if max_weight > 0:
        earned = sum(
            check.weight * (1.0 if check.status == "pass" else 0.5 if check.status == "warn" else 0.0)
            for check in scored_checks
        )
        score = max(0, min(100, round((earned / max_weight) * 100)))
    else:
        score = 100

    return AssessmentReportOut(
        score=score,
        pass_count=pass_count,
        warn_count=warn_count,
        fail_count=fail_count,
        not_applicable_count=not_applicable_count,
        checks=[CheckResultOut(**check.__dict__) for check in checks],
    )


@dataclass
class AssessmentEvidence:
    type: str
    target_ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    reason: str | None = None
    source: str | None = None
    matched_name: str | None = None
    scan_id: int | None = None
    observed_at: datetime | None = None


@dataclass
class CheckResult:
    check_id: str
    label: str
    status: CheckStatus
    detail: str
    recommendation: str
    weight: int = 10
    evidence: list[AssessmentEvidence] | None = None


def _result(
    check_id: str,
    label: str,
    status: CheckStatus,
    detail: str,
    recommendation: str,
    *,
    weight: int = 10,
    evidence: list[AssessmentEvidence] | None = None,
) -> CheckResult:
    return CheckResult(check_id, label, status, detail, recommendation, weight, evidence)


async def run_checks(
    policies: list[FirewallPolicy],
    rules: list[FirewallRule],
    port_forwards: list[FirewallPortForward],
    networks: list[Network],
    ids_config: IdsConfig | None,
    last_scan: ScanResult | None,
    *,
    devices: list[DeviceInventory] | None = None,
    unacked_cves: list[CVEAlert] | None = None,
    cve_links: list[CVEDeviceLink] | None = None,
) -> list[CheckResult]:
    device_list = devices or []
    gateway_ips = _gateway_ips_from_devices(device_list)
    return [
        check_ids_enabled(ids_config),
        check_ips_mode(ids_config),
        check_wan_to_internal_blocked(policies, rules),
        check_no_permit_any_any(policies, rules),
        check_cve_posture(device_list, unacked_cves or [], cve_links or []),
        check_guest_isolated(policies),
        check_dmz_zone(networks, last_scan, policies, rules, port_forwards, gateway_ips=gateway_ips),
        check_zone_pairs_covered(policies, networks),
        check_management_vlan(networks, policies),
        check_block_policies_logged(policies),
        check_policy_names(policies),
    ]


def check_ids_enabled(ids_config: IdsConfig | None) -> CheckResult:
    passed = bool(ids_config and ids_config.enabled)
    return _result(
        "check_ids_enabled",
        "IDS/IPS enabled",
        "pass" if passed else "fail",
        "IDS/IPS is enabled." if passed else "IDS/IPS is not enabled.",
        "Enable IDS/IPS on the UniFi console for threat visibility.",
        weight=15,
    )


def check_ips_mode(ids_config: IdsConfig | None) -> CheckResult:
    if not ids_config or not ids_config.enabled:
        return _result(
            "check_ips_mode",
            "IPS prevention mode",
            "warn",
            "IDS/IPS is currently disabled.",
            "Enable IPS prevention mode where appliance capacity and operational risk allow.",
            weight=10,
        )
    mode = ids_config.mode or "disabled"
    sensitivity = (ids_config.sensitivity or "").lower()
    try:
        categories = json.loads(ids_config.categories or "[]")
    except json.JSONDecodeError:
        categories = []

    if mode != "ips":
        return _result(
            "check_ips_mode",
            "IPS prevention mode",
            "warn",
            f"Current mode is {mode} (detection only).",
            "Switch from IDS detection to IPS prevention where operational risk allows.",
            weight=10,
        )
    gaps: list[str] = []
    if sensitivity == "low":
        gaps.append("sensitivity is set to low")
    if isinstance(categories, list) and len(categories) == 0:
        raw = _parse_raw(ids_config.raw_json)
        if "categories" in raw or "enabled_categories" in raw:
            gaps.append("no signature categories are enabled")
    if gaps:
        return _result(
            "check_ips_mode",
            "IPS prevention mode",
            "warn",
            f"IPS is active, but {', '.join(gaps)}.",
            "Review Threat Management sensitivity and signature categories in UniFi Network.",
            weight=10,
        )
    detail = f"IPS prevention mode active{f' ({sensitivity} sensitivity)' if sensitivity else ''}."
    return _result(
        "check_ips_mode",
        "IPS prevention mode",
        "pass",
        detail,
        "Maintain IPS prevention mode and review signature categories periodically.",
        weight=10,
    )


def check_wan_to_internal_blocked(
    policies: list[FirewallPolicy],
    rules: list[FirewallRule] | None = None,
) -> CheckResult:
    rule_list = rules or []
    if not policies and not rule_list:
        return _result(
            "check_wan_to_internal_blocked",
            "WAN to internal blocked",
            "not_applicable",
            "No firewall policies or legacy rules have been synced yet.",
            "Ensure UniFi console sync is working so inbound WAN controls can be verified.",
            weight=15,
        )
    if policies:
        risky = []
        for policy in policies:
            if not policy.enabled:
                continue
            if policy.action.upper() not in {"ALLOW", "ACCEPT"}:
                continue
            if (policy.src_zone or "").lower() not in {"external", "wan"}:
                continue
            if (policy.dst_zone or "").lower() not in {"internal", "lan"}:
                continue
            raw = _parse_raw(policy.raw_json)
            if _is_return_traffic(raw):
                continue
            risky.append(policy.name)
        return _result(
            "check_wan_to_internal_blocked",
            "WAN to internal blocked",
            "fail" if risky else "pass",
            f"Inbound WAN allow policies: {', '.join(risky)}"
            if risky
            else "No unsolicited WAN to internal allow policies found (stateful return traffic excluded).",
            "Remove or tightly scope unsolicited WAN to internal allow policies.",
            weight=15,
        )

    risky_rules = [
        rule.name
        for rule in rule_list
        if rule.enabled
        and rule.action.upper() in {"ALLOW", "ACCEPT"}
        and (rule.ruleset or "").upper() in {"WAN_IN", "WANV6_IN"}
        and not _is_return_traffic(_parse_raw(rule.raw_json))
    ]
    return _result(
        "check_wan_to_internal_blocked",
        "WAN to internal blocked",
        "fail" if risky_rules else "pass",
        f"Inbound WAN legacy allow rules: {', '.join(risky_rules)}"
        if risky_rules
        else "No unsolicited WAN_IN allow rules found.",
        "Remove or tightly scope unsolicited WAN_IN allow rules.",
        weight=15,
    )


def check_guest_isolated(policies: list[FirewallPolicy]) -> CheckResult:
    if not policies:
        return _result(
            "check_guest_isolated",
            "Guest and IoT isolation",
            "not_applicable",
            "No zone firewall policies have been synced yet.",
            "Ensure UniFi zone policies are syncing to verify guest and IoT isolation.",
            weight=10,
        )
    risky_guest: list[str] = []
    risky_iot: list[str] = []
    scoped_iot: list[str] = []
    for policy in policies:
        if not policy.enabled or policy.action.upper() not in {"ALLOW", "ACCEPT"}:
            continue
        src = (policy.src_zone or "").lower()
        dst = (policy.dst_zone or "").lower()
        if dst not in {"internal", "lan"}:
            continue
        raw = _parse_raw(policy.raw_json)
        if _is_return_traffic(raw):
            continue
        if src in {"hotspot", "guest"}:
            risky_guest.append(policy.name)
        elif any(token in src for token in _UNTRUSTED_ZONE_TOKENS):
            if _is_unscoped_endpoint(raw.get("source")) and _is_unscoped_endpoint(raw.get("destination")):
                risky_iot.append(policy.name)
            else:
                scoped_iot.append(policy.name)

    if risky_guest or risky_iot:
        parts = []
        if risky_guest:
            parts.append(f"Guest/Hotspot allow policies: {', '.join(risky_guest)}")
        if risky_iot:
            parts.append(f"Broad IoT/untrusted allow policies: {', '.join(risky_iot)}")
        return _result(
            "check_guest_isolated",
            "Guest and IoT isolation",
            "fail",
            "; ".join(parts) + ".",
            (
                "Block Guest/Hotspot and untrusted IoT zones from reaching Internal/LAN, "
                "or scope exceptions to specific hosts and ports."
            ),
            weight=10,
        )
    if scoped_iot:
        scoped_summary = ", ".join(scoped_iot[:5])
        return _result(
            "check_guest_isolated",
            "Guest and IoT isolation",
            "pass",
            f"Guest networks isolated; {len(scoped_iot)} scoped IoT exception(s) in place ({scoped_summary}).",
            "Periodically review scoped IoT-to-Internal exceptions to ensure they are still needed.",
            weight=10,
        )
    return _result(
        "check_guest_isolated",
        "Guest and IoT isolation",
        "pass",
        "Guest and untrusted IoT networks are isolated from internal zones.",
        "Maintain isolation between Guest/IoT and Internal zones.",
        weight=10,
    )


def check_zone_pairs_covered(
    policies: list[FirewallPolicy], networks: list[Network]
) -> CheckResult:
    if not policies:
        return _result(
            "check_zone_pairs_covered",
            "Zone pair coverage",
            "not_applicable",
            "No zone firewall policies have been synced yet.",
            "Sync zone policies to evaluate inter-zone coverage.",
            weight=5,
        )
    zones = {
        network.zone
        for network in networks
        if network.enabled and network.zone and (network.purpose or "").lower() != "wan"
    }
    if len(zones) < 2:
        return _result(
            "check_zone_pairs_covered",
            "Zone pair coverage",
            "not_applicable",
            "Fewer than two non-WAN zones have active networks assigned.",
            "Segment networks into dedicated zones (e.g. Internal, IoT, Guest) for east-west control.",
            weight=5,
        )
    covered = {(policy.src_zone, policy.dst_zone) for policy in policies if policy.enabled}
    missing = [
        f"{src}->{dst}"
        for src in sorted(zones)
        for dst in sorted(zones)
        if src != dst and (src, dst) not in covered
    ]
    return _result(
        "check_zone_pairs_covered",
        "Zone pair coverage",
        "warn" if missing else "pass",
        f"Missing policy pairs: {', '.join(missing[:10])}" if missing else "All active zone pairs have policies.",
        "Add explicit policies for each zone pair to avoid relying on implicit defaults.",
        weight=5,
    )


def check_no_permit_any_any(
    policies: list[FirewallPolicy],
    rules: list[FirewallRule] | None = None,
) -> CheckResult:
    rule_list = rules or []
    if not policies and not rule_list:
        return _result(
            "check_no_permit_any_any",
            "No permit any-any",
            "not_applicable",
            "No firewall policies or legacy rules have been synced yet.",
            "Sync firewall rules to verify there are no unrestricted permit any-any rules.",
            weight=15,
        )
    risky: list[str] = []
    for policy in policies:
        if not policy.enabled or policy.action.upper() not in {"ALLOW", "ACCEPT"}:
            continue
        raw = _parse_raw(policy.raw_json)
        if _is_predefined(raw) or _is_return_traffic(raw):
            continue
        proto = (policy.protocol or "all").lower()
        if proto in {"all", "any"} and policy.src_zone is None and policy.dst_zone is None:
            risky.append(policy.name)
    if not policies:
        for rule in rule_list:
            if not rule.enabled or rule.action.upper() not in {"ALLOW", "ACCEPT"}:
                continue
            raw = _parse_raw(rule.raw_json)
            if _is_return_traffic(raw):
                continue
            proto = (rule.protocol or "all").lower()
            src_any = not rule.src_address or rule.src_address.lower() in {"any", "0.0.0.0/0"}
            dst_any = not rule.dst_address or rule.dst_address.lower() in {"any", "0.0.0.0/0"}
            if proto in {"all", "any"} and src_any and dst_any and not rule.dst_port:
                risky.append(rule.name)
    return _result(
        "check_no_permit_any_any",
        "No permit any-any",
        "fail" if risky else "pass",
        f"Permit any-any rules: {', '.join(risky)}" if risky else "No unrestricted permit any-any policies found.",
        "Replace permit any-any rules with explicit source, destination, protocol, and port scopes.",
        weight=15,
    )


def check_cve_posture(
    devices: list[DeviceInventory],
    unacked_cves: list[CVEAlert],
    cve_links: list[CVEDeviceLink],
) -> CheckResult:
    if not devices and not unacked_cves:
        return _result(
            "check_cve_posture",
            "Device firmware CVE posture",
            "not_applicable",
            "CVE monitoring has not synced device inventory or advisories yet.",
            "Enable CVE monitoring in Settings to track firmware advisories against your UniFi devices.",
            weight=15,
        )
    device_names = {device.id: (device.name or device.model or f"Device #{device.id}") for device in devices}
    links_by_cve: dict[str, list[str]] = {}
    for link in cve_links:
        name = device_names.get(link.device_id)
        if name:
            links_by_cve.setdefault(link.cve_id, []).append(name)

    # Scope assessment deductions to CVEs linked to tracked devices/console or without CPE filters
    # (e.g. generic Ubiquiti bulletins), so unrelated products like AirMax/Talk don't fail the score.
    applicable_cves = [
        cve for cve in unacked_cves if cve.cve_id in links_by_cve or not cve.affected_cpe
    ]
    unrelated_count = len(unacked_cves) - len(applicable_cves)

    high_crit = [cve for cve in applicable_cves if cve.severity.upper() in {"CRITICAL", "HIGH"}]
    other = [cve for cve in applicable_cves if cve.severity.upper() not in {"CRITICAL", "HIGH"}]

    evidence = [
        AssessmentEvidence(
            type="cve_alert",
            matched_name=cve.cve_id,
            service=cve.severity.upper(),
            reason=", ".join(links_by_cve.get(cve.cve_id, [])) or "Advisory (no CPE filter)",
            source=cve.source,
            observed_at=cve.published_at or cve.created_at,
        )
        for cve in (high_crit + other)[:20]
    ]

    if high_crit:
        ids = ", ".join(cve.cve_id for cve in high_crit[:5])
        suffix = f" (+{len(high_crit) - 5} more)" if len(high_crit) > 5 else ""
        return _result(
            "check_cve_posture",
            "Device firmware CVE posture",
            "fail",
            f"{len(high_crit)} unacknowledged critical/high CVE(s) affecting tracked devices: {ids}{suffix}.",
            "Patch affected UniFi firmware or acknowledge advisories that do not apply to your deployment.",
            weight=15,
            evidence=evidence,
        )
    if other:
        return _result(
            "check_cve_posture",
            "Device firmware CVE posture",
            "warn",
            f"{len(other)} unacknowledged medium/low CVE advisory(ies) affecting tracked devices.",
            "Review open advisories in Threats → CVE Alerts and schedule firmware updates.",
            weight=15,
            evidence=evidence,
        )
    extra = (
        f" ({unrelated_count} unrelated Ubiquiti ecosystem advisory(ies) in CVE Alerts)"
        if unrelated_count
        else ""
    )
    return _result(
        "check_cve_posture",
        "Device firmware CVE posture",
        "pass",
        f"No unacknowledged CVEs affecting your {len(devices)} tracked UniFi device(s){extra}.",
        "Keep UniFi OS and device firmware up to date.",
        weight=15,
    )


def check_management_vlan(
    networks: list[Network],
    policies: list[FirewallPolicy] | None = None,
) -> CheckResult:
    policy_list = policies or []
    dedicated = any(
        (network.purpose or "").lower() == "management"
        or any(token in (network.zone or "").lower() for token in _MANAGEMENT_ZONE_TOKENS)
        or any(token in (network.name or "").lower() for token in _MANAGEMENT_ZONE_TOKENS)
        or (network.zone or "").lower() == "gateway"
        for network in networks
        if network.enabled
    )
    if dedicated:
        return _result(
            "check_management_vlan",
            "Management plane protection",
            "pass",
            "Dedicated management network or zone detected.",
            "Restrict console administration to the management VLAN.",
            weight=5,
        )
    # In UniFi zone-based firewalls, console management lives in the built-in Gateway zone.
    # Verify that External->Gateway is explicitly blocked and untrusted zones are blocked from Gateway.
    gateway_blocks_external = any(
        policy.enabled
        and policy.action.upper() in {"BLOCK", "DROP", "REJECT"}
        and (policy.src_zone or "").lower() in {"external", "wan"}
        and (policy.dst_zone or "").lower() == "gateway"
        for policy in policy_list
    )
    untrusted_zones = {
        (network.zone or "").lower()
        for network in networks
        if network.enabled
        and network.zone
        and (
            (network.zone or "").lower() in {"hotspot", "guest"}
            or any(token in (network.zone or "").lower() for token in _UNTRUSTED_ZONE_TOKENS)
        )
    }
    untrusted_to_gateway_unblocked = [
        zone
        for zone in sorted(untrusted_zones)
        if not any(
            policy.enabled
            and policy.action.upper() in {"BLOCK", "DROP", "REJECT"}
            and (policy.src_zone or "").lower() == zone
            and (policy.dst_zone or "").lower() == "gateway"
            for policy in policy_list
        )
    ]
    if gateway_blocks_external and not untrusted_to_gateway_unblocked:
        return _result(
            "check_management_vlan",
            "Management plane protection",
            "pass",
            "Gateway zone blocks inbound WAN and untrusted zone management access.",
            "Consider a dedicated management VLAN for switch and AP administration as the network grows.",
            weight=5,
        )
    if not networks and not policy_list:
        return _result(
            "check_management_vlan",
            "Management plane protection",
            "not_applicable",
            "No network or policy data synced yet.",
            "Sync networks and firewall policies to evaluate management plane protection.",
            weight=5,
        )
    detail = (
        f"Untrusted zone(s) without Gateway block policy: {', '.join(untrusted_to_gateway_unblocked)}."
        if untrusted_to_gateway_unblocked
        else "No dedicated management VLAN or explicit External->Gateway block policy found."
    )
    return _result(
        "check_management_vlan",
        "Management plane protection",
        "warn",
        detail,
        "Block Gateway zone access from WAN and untrusted VLANs, or use a dedicated management VLAN.",
        weight=5,
    )


def _open_ports_from_scan(
    last_scan: ScanResult | None,
    *,
    gateway_ips: set[str] | None = None,
    now: datetime | None = None,
) -> list[AssessmentEvidence]:
    if not last_scan or last_scan.status != "done" or not last_scan.result_json:
        return []
    observed = _normalise_utc(last_scan.completed_at or last_scan.created_at)
    reference_now = now or datetime.now(UTC)
    if observed and reference_now - observed > DMZ_SCAN_MAX_AGE:
        return []
    try:
        payload = json.loads(last_scan.result_json)
    except json.JSONDecodeError:
        return []
    target_ip = payload.get("host") or last_scan.target_ip
    if gateway_ips and target_ip in gateway_ips:
        return []
    evidence = []
    for port in payload.get("ports", []):
        if port.get("state") != "open":
            continue
        try:
            port_number = int(port.get("port")) if port.get("port") else None
        except (TypeError, ValueError):
            port_number = None
        evidence.append(
            AssessmentEvidence(
                type="open_port",
                target_ip=target_ip,
                port=port_number,
                protocol=port.get("protocol"),
                service=port.get("service") or None,
                reason=port.get("reason") or None,
                source="latest_scan",
                matched_name=f"Scan #{last_scan.id}",
                scan_id=last_scan.id,
                observed_at=observed,
            )
        )
    return evidence


def _port_matches(value: str | None, port: int | None) -> bool:
    if port is None or not value:
        return False
    for part in str(value).split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start, _, end = token.partition("-")
            if start.isdigit() and end.isdigit() and int(start) <= port <= int(end):
                return True
        elif token.isdigit() and int(token) == port:
            return True
    return False


def _protocol_matches(rule_protocol: str | None, protocol: str | None) -> bool:
    if not rule_protocol or not protocol:
        return True
    return rule_protocol.lower() in {"all", "both", "tcp_udp", protocol.lower()}


def _address_matches(value: str | None, target_ip: str | None) -> bool:
    if not value or value.lower() in {"any", "0.0.0.0/0"}:
        return True
    return target_ip is not None and target_ip in value


def _correlate_wan_exposure(
    open_ports: list[AssessmentEvidence],
    policies: list[FirewallPolicy],
    rules: list[FirewallRule],
    port_forwards: list[FirewallPortForward],
) -> list[AssessmentEvidence]:
    evidence: list[AssessmentEvidence] = []
    matched_forward_ids: set[str] = set()
    for open_port in open_ports:
        for forward in port_forwards:
            if not forward.enabled or forward.fwd_ip != open_port.target_ip:
                continue
            if not _protocol_matches(forward.protocol, open_port.protocol):
                continue
            if not (
                _port_matches(forward.fwd_port, open_port.port)
                or _port_matches(forward.dst_port, open_port.port)
            ):
                continue
            matched_forward_ids.add(forward.unifi_id)
            evidence.append(
                AssessmentEvidence(
                    type="wan_port_forward",
                    target_ip=open_port.target_ip,
                    port=open_port.port,
                    protocol=open_port.protocol,
                    service=open_port.service,
                    reason=open_port.reason,
                    source="unifi_port_forward",
                    matched_name=forward.name,
                    scan_id=open_port.scan_id,
                    observed_at=forward.synced_at,
                )
            )
        for rule in rules:
            if not rule.enabled or rule.action.upper() not in {"ALLOW", "ACCEPT"}:
                continue
            if not (rule.ruleset or "").upper().startswith("WAN"):
                continue
            if _is_return_traffic(_parse_raw(rule.raw_json)):
                continue
            if not _address_matches(rule.dst_address, open_port.target_ip):
                continue
            if rule.dst_port and not _port_matches(rule.dst_port, open_port.port):
                continue
            if not _protocol_matches(rule.protocol, open_port.protocol):
                continue
            evidence.append(
                AssessmentEvidence(
                    type="wan_firewall_rule",
                    target_ip=open_port.target_ip,
                    port=open_port.port,
                    protocol=open_port.protocol,
                    service=open_port.service,
                    reason=open_port.reason,
                    source="unifi_firewall_rule",
                    matched_name=rule.name,
                    scan_id=open_port.scan_id,
                    observed_at=rule.synced_at,
                )
            )
        for policy in policies:
            if not policy.enabled or policy.action.upper() not in {"ALLOW", "ACCEPT"}:
                continue
            if (policy.src_zone or "").lower() not in {"external", "wan"}:
                continue
            if (policy.dst_zone or "").lower() not in {"internal", "lan"}:
                continue
            if _is_return_traffic(_parse_raw(policy.raw_json)):
                continue
            evidence.append(
                AssessmentEvidence(
                    type="wan_zone_policy",
                    target_ip=open_port.target_ip,
                    port=open_port.port,
                    protocol=open_port.protocol,
                    service=open_port.service,
                    reason=open_port.reason,
                    source="unifi_zone_policy",
                    matched_name=policy.name,
                    scan_id=open_port.scan_id,
                    observed_at=policy.synced_at,
                )
            )

    # Surface enabled port forwards even when no recent scan covers their target host.
    for forward in port_forwards:
        if not forward.enabled or forward.unifi_id in matched_forward_ids:
            continue
        port_raw = (forward.fwd_port or forward.dst_port or "").split(",")[0].strip()
        port_num = int(port_raw) if port_raw.isdigit() else None
        evidence.append(
            AssessmentEvidence(
                type="wan_port_forward",
                target_ip=forward.fwd_ip,
                port=port_num,
                protocol=forward.protocol,
                source="unifi_port_forward",
                matched_name=forward.name,
                observed_at=forward.synced_at,
            )
        )
    return evidence


def check_dmz_zone(
    networks: list[Network],
    last_scan: ScanResult | None,
    policies: list[FirewallPolicy],
    rules: list[FirewallRule],
    port_forwards: list[FirewallPortForward],
    *,
    gateway_ips: set[str] | None = None,
    now: datetime | None = None,
) -> CheckResult:
    open_ports = _open_ports_from_scan(last_scan, gateway_ips=gateway_ips, now=now)
    wan_evidence = _correlate_wan_exposure(open_ports, policies, rules, port_forwards)
    evidence = [*wan_evidence, *open_ports]
    has_dmz = any(
        network.enabled and (network.zone or "").lower() == "dmz" for network in networks
    )

    if wan_evidence and not has_dmz:
        summary_items = open_ports if open_ports else wan_evidence
        summary = ", ".join(
            f"{item.target_ip or 'unknown'}:{item.port or '?'}/{item.protocol or 'tcp'}"
            + (f" ({item.service})" if item.service else "")
            for item in summary_items[:5]
        )
        return _result(
            "check_dmz_zone",
            "DMZ for exposed services",
            "fail",
            f"Likely WAN-exposed services found without a DMZ zone: {summary}.",
            "Move WAN-exposed hosts into a segmented DMZ zone isolated from Internal.",
            weight=10,
            evidence=evidence[:20],
        )
    if open_ports and not has_dmz:
        summary = ", ".join(
            f"{item.target_ip}:{item.port}/{item.protocol or 'tcp'}"
            + (f" ({item.service})" if item.service else "")
            for item in open_ports[:5]
        )
        return _result(
            "check_dmz_zone",
            "DMZ for exposed services",
            "warn",
            f"Open internal services found without a DMZ zone: {summary}.",
            "Place externally accessible or high-risk services in a segmented DMZ zone.",
            weight=10,
            evidence=evidence[:20],
        )
    if not last_scan and not any(pf.enabled for pf in port_forwards):
        return _result(
            "check_dmz_zone",
            "DMZ for exposed services",
            "not_applicable",
            "No active port forwards and no port scan on record.",
            "Run an internal port scan if you host services to verify DMZ segmentation.",
            weight=10,
        )
    return _result(
        "check_dmz_zone",
        "DMZ for exposed services",
        "pass",
        "No unsegmented WAN-exposed services detected.",
        "Keep WAN-exposed services isolated in a DMZ zone.",
        weight=10,
        evidence=evidence[:20] if evidence else None,
    )


def check_block_policies_logged(policies: list[FirewallPolicy]) -> CheckResult:
    custom_blocks = []
    missing = []
    for policy in policies:
        if not policy.enabled or policy.action.upper() not in {"BLOCK", "DROP", "REJECT"}:
            continue
        raw = _parse_raw(policy.raw_json)
        if _is_predefined(raw):
            continue
        custom_blocks.append(policy.name)
        if not (raw.get("logging") or raw.get("log") or raw.get("log_enabled")):
            missing.append(policy.name)
    if not custom_blocks:
        return _result(
            "check_block_policies_logged",
            "Block policy logging",
            "not_applicable" if not policies else "pass",
            "No custom block policies to evaluate."
            if not policies
            else "No unlogged custom block policies found (predefined system defaults excluded).",
            "Enable logging on custom deny controls that support audit and detection use cases.",
            weight=5,
        )
    return _result(
        "check_block_policies_logged",
        "Block policy logging",
        "warn" if missing else "pass",
        (
            f"Custom block policies without logging: {', '.join(missing)}"
            if missing
            else f"All {len(custom_blocks)} custom block policy(ies) have logging enabled."
        ),
        "Enable logging for custom deny controls that support audit and detection use cases.",
        weight=5,
    )


def check_policy_names(policies: list[FirewallPolicy]) -> CheckResult:
    custom = [
        policy
        for policy in policies
        if policy.enabled and not _is_predefined(_parse_raw(policy.raw_json))
    ]
    if not policies:
        return _result(
            "check_policy_names",
            "Policy naming",
            "not_applicable",
            "No firewall policies have been synced yet.",
            "Give custom policies clear, descriptive names.",
            weight=5,
        )
    generic = [policy.name for policy in custom if re.match(r"^Policy \d+$", policy.name)]
    return _result(
        "check_policy_names",
        "Policy naming",
        "warn" if generic else "pass",
        f"Generic policy names: {', '.join(generic)}" if generic else "Custom policy names are descriptive.",
        "Rename generic policies with source, destination, purpose, and ticket/change context.",
        weight=5,
    )
