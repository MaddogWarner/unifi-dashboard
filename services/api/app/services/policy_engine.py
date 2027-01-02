import json
from dataclasses import dataclass
from typing import Any

from app.models.firewall import FirewallPolicy


@dataclass
class ConflictReport:
    policy_a_id: int
    policy_b_id: int
    conflict_type: str
    description: str


def _parse_raw(policy: FirewallPolicy) -> dict[str, Any]:
    if not policy.raw_json:
        return {}
    try:
        parsed = json.loads(policy.raw_json)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _normalise_protocol(value: str | None) -> str:
    if not value:
        return "all"
    lowered = value.strip().lower()
    return "all" if lowered in {"", "all", "any"} else lowered


def _normalise_ip_version(raw: dict[str, Any]) -> str:
    value = str(raw.get("ip_version") or "BOTH").upper()
    return value if value in {"IPV4", "IPV6", "BOTH"} else "BOTH"


def _ip_version_covers(earlier: str, later: str) -> bool:
    return earlier == "BOTH" or earlier == later


def _protocol_covers(earlier: str, later: str) -> bool:
    return earlier == "all" or earlier == later


def _state_bucket(raw: dict[str, Any]) -> str:
    state_type = str(raw.get("connection_state_type") or "").upper()
    states = {str(s).upper() for s in (raw.get("connection_states") or []) if s}
    if state_type == "RESPOND_ONLY" or (states and states <= {"ESTABLISHED", "RELATED"}):
        return "return"
    if states == {"INVALID"}:
        return "invalid"
    if not states or state_type == "ALL":
        return "all"
    return ",".join(sorted(states))


def _state_covers(earlier: str, later: str) -> bool:
    return earlier == "all" or earlier == later


def _endpoint_signature(endpoint: Any) -> tuple[bool, str]:
    """Return (is_any, canonical_scope) for a UniFi source/destination object."""
    if not isinstance(endpoint, dict):
        return True, "ANY"
    target = str(endpoint.get("matching_target") or "ANY").upper()
    port_type = str(endpoint.get("port_matching_type") or "ANY").upper()
    is_any = target in {"", "ANY"} and port_type in {"", "ANY"}
    if is_any:
        return True, "ANY"
    relevant = {
        k: endpoint.get(k)
        for k in (
            "matching_target",
            "matching_target_type",
            "ips",
            "macs",
            "network_ids",
            "client_macs",
            "port_matching_type",
            "port",
            "port_group_id",
            "ip_group_id",
            "match_opposite_ports",
        )
        if endpoint.get(k) not in (None, "", [], False)
    }
    return False, json.dumps(relevant, sort_keys=True, default=str)


def _endpoint_covers(earlier: tuple[bool, str], later: tuple[bool, str]) -> bool:
    return earlier[0] or earlier[1] == later[1]


def _schedule_covers(earlier: str | None, later: str | None) -> bool:
    e = (earlier or "ALWAYS").upper()
    l_sched = (later or "ALWAYS").upper()
    return e == "ALWAYS" or e == l_sched


def _policy_order_key(policy: FirewallPolicy, raw: dict[str, Any]) -> tuple[int, int]:
    idx = raw.get("index")
    try:
        order = int(idx) if idx is not None else 999_999
    except (TypeError, ValueError):
        order = 999_999
    return (order, policy.id)


def detect_conflicts(policies: list[FirewallPolicy]) -> list[ConflictReport]:
    """Detect genuine shadowed or duplicate firewall policies in UniFi evaluation order.

    A conflict is only reported when an earlier enabled rule is at least as broad as
    a later enabled rule across zone pair, protocol, IP version, connection state,
    schedule, and source/destination match targets. Scoped custom allow/block rules
    placed before a predefined zone catch-all (e.g. Block All Traffic) are standard
    firewall exceptions, not conflicts.
    """
    enabled = [(policy, _parse_raw(policy)) for policy in policies if policy.enabled]
    ordered = sorted(enabled, key=lambda pair: _policy_order_key(pair[0], pair[1]))

    descriptors = [
        (
            policy,
            bool(raw.get("predefined")),
            _normalise_protocol(policy.protocol),
            _normalise_ip_version(raw),
            _state_bucket(raw),
            _endpoint_signature(raw.get("source")),
            _endpoint_signature(raw.get("destination")),
        )
        for policy, raw in ordered
    ]

    reports: list[ConflictReport] = []
    for index, first in enumerate(descriptors):
        p1, pre1, proto1, ipv1, state1, src1, dst1 = first
        for second in descriptors[index + 1 :]:
            p2, pre2, proto2, ipv2, state2, src2, dst2 = second
            if p1.src_zone != p2.src_zone or p1.dst_zone != p2.dst_zone:
                continue
            # Predefined system rule pairs (e.g. default return + default catch-all) are managed by UniFi.
            if pre1 and pre2:
                continue
            if not (
                _protocol_covers(proto1, proto2)
                and _ip_version_covers(ipv1, ipv2)
                and _state_covers(state1, state2)
                and _schedule_covers(p1.schedule, p2.schedule)
                and _endpoint_covers(src1, src2)
                and _endpoint_covers(dst1, dst2)
            ):
                continue

            if p1.action.upper() != p2.action.upper():
                reports.append(
                    ConflictReport(
                        policy_a_id=p1.id,
                        policy_b_id=p2.id,
                        conflict_type="shadow",
                        description=(
                            f"'{p1.name}' ({p1.action}) shadows "
                            f"'{p2.name}' ({p2.action}) on "
                            f"{p1.src_zone}->{p1.dst_zone}"
                        ),
                    )
                )
            else:
                reports.append(
                    ConflictReport(
                        policy_a_id=p1.id,
                        policy_b_id=p2.id,
                        conflict_type="duplicate",
                        description=(
                            f"'{p1.name}' and '{p2.name}' overlap with the same action ({p1.action}) on "
                            f"{p1.src_zone}->{p1.dst_zone}"
                        ),
                    )
                )
    return reports
