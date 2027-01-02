import asyncio
import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.collectors.poller import _upsert_networks
from app.database import Base
from app.models.cve import CVEAlert, CVEDeviceLink, DeviceInventory
from app.models.firewall import FirewallPolicy, FirewallPortForward
from app.models.network import IdsConfig, Network
from app.models.scan import ScanResult
from app.schemas.dashboard import AttentionItemOut
from app.services.assessment import (
    build_report,
    check_block_policies_logged,
    check_cve_posture,
    check_dmz_zone,
    check_guest_isolated,
    check_ips_mode,
    check_management_vlan,
    check_wan_to_internal_blocked,
)
from app.services.notifier import fingerprint
from app.services.policy_engine import detect_conflicts

NOW = datetime.now(UTC)


def _policy(
    id_: int,
    name: str,
    action: str,
    src_zone: str,
    dst_zone: str,
    *,
    enabled: bool = True,
    protocol: str | None = "all",
    raw: dict | None = None,
) -> FirewallPolicy:
    return FirewallPolicy(
        id=id_,
        unifi_id=f"pol-{id_}",
        name=name,
        action=action,
        src_zone=src_zone,
        dst_zone=dst_zone,
        enabled=enabled,
        protocol=protocol,
        schedule="ALWAYS",
        raw_json=json.dumps(raw or {}),
        synced_at=NOW,
    )


def test_stateful_return_traffic_and_disabled_rules_are_not_flagged() -> None:
    policies = [
        _policy(
            1,
            "Allow Return Traffic",
            "ALLOW",
            "External",
            "Internal",
            raw={
                "predefined": True,
                "connection_state_type": "RESPOND_ONLY",
                "connection_states": ["RELATED", "ESTABLISHED"],
            },
        ),
        _policy(
            2,
            "Allow Return Traffic",
            "ALLOW",
            "Hotspot",
            "Internal",
            raw={
                "predefined": True,
                "connection_state_type": "RESPOND_ONLY",
                "connection_states": ["RELATED", "ESTABLISHED"],
            },
        ),
        _policy(
            3,
            "Disabled WAN Allow",
            "ALLOW",
            "External",
            "Internal",
            enabled=False,
        ),
    ]

    assert check_wan_to_internal_blocked(policies).status == "pass"
    assert check_guest_isolated(policies).status == "pass"


def test_unsolicited_wan_allow_still_fails() -> None:
    policies = [
        _policy(1, "Allow WAN Admin", "ALLOW", "External", "Internal", raw={"connection_state_type": "ALL"}),
    ]
    res = check_wan_to_internal_blocked(policies)
    assert res.status == "fail"
    assert "Allow WAN Admin" in res.detail


def test_iot_scoped_exception_passes_while_broad_allow_fails() -> None:
    scoped = [
        _policy(
            1,
            "Allow IoT to Apple HomePod",
            "ALLOW",
            "IoT Smart Home",
            "Internal",
            raw={
                "source": {"matching_target": "ANY", "port_matching_type": "ANY"},
                "destination": {"matching_target": "IP", "ips": ["192.168.1.50"], "port_matching_type": "ANY"},
            },
        )
    ]
    res_scoped = check_guest_isolated(scoped)
    assert res_scoped.status == "pass"
    assert "scoped IoT exception" in res_scoped.detail

    broad = [
        _policy(
            2,
            "Allow All IoT to Internal",
            "ALLOW",
            "IoT Smart Home",
            "Internal",
            raw={
                "source": {"matching_target": "ANY", "port_matching_type": "ANY"},
                "destination": {"matching_target": "ANY", "port_matching_type": "ANY"},
            },
        )
    ]
    res_broad = check_guest_isolated(broad)
    assert res_broad.status == "fail"
    assert "Allow All IoT to Internal" in res_broad.detail


def test_block_logging_ignores_predefined_defaults() -> None:
    policies = [
        _policy(1, "Block All Traffic", "BLOCK", "External", "Internal", raw={"predefined": True, "logging": False}),
        _policy(2, "Block Invalid Traffic", "BLOCK", "IoT", "External", raw={"predefined": True, "logging": False}),
        _policy(3, "Hisense block DNS", "BLOCK", "IoT", "External", raw={"predefined": False, "logging": False}),
    ]
    res = check_block_policies_logged(policies)
    assert res.status == "warn"
    assert res.detail == "Custom block policies without logging: Hisense block DNS"


def test_dmz_excludes_gateway_ip_and_stale_scans_and_flags_port_forwards() -> None:
    gateway_scan = ScanResult(
        id=1,
        target_ip="192.168.1.1",
        scan_type="connect",
        ports_requested="80,443",
        status="done",
        result_json=json.dumps(
            {"host": "192.168.1.1", "ports": [{"port": 443, "protocol": "tcp", "state": "open", "service": "https"}]}
        ),
        created_at=NOW,
        completed_at=NOW,
    )
    res_gw = check_dmz_zone([], gateway_scan, [], [], [], gateway_ips={"192.168.1.1"}, now=NOW)
    assert res_gw.status == "pass"

    stale_scan = ScanResult(
        id=2,
        target_ip="192.168.1.20",
        scan_type="connect",
        ports_requested="443",
        status="done",
        result_json=json.dumps(
            {"host": "192.168.1.20", "ports": [{"port": 443, "protocol": "tcp", "state": "open", "service": "https"}]}
        ),
        created_at=NOW - timedelta(days=45),
        completed_at=NOW - timedelta(days=45),
    )
    res_stale = check_dmz_zone([], stale_scan, [], [], [], now=NOW)
    assert res_stale.status == "pass"

    pf = FirewallPortForward(
        unifi_id="pf-1",
        name="Web Server",
        enabled=True,
        protocol="tcp",
        dst_port="443",
        fwd_port="443",
        fwd_ip="192.168.1.50",
        raw_json="{}",
        synced_at=NOW,
    )
    res_pf = check_dmz_zone([], None, [], [], [pf], now=NOW)
    assert res_pf.status == "fail"
    assert res_pf.evidence and res_pf.evidence[0].matched_name == "Web Server"


def test_management_plane_passes_when_gateway_zone_blocks_wan_and_iot() -> None:
    networks = [
        Network(
            unifi_id="n1",
            name="Secured",
            zone="Internal",
            purpose="corporate",
            enabled=True,
            raw_json="{}",
            synced_at=NOW,
        ),
        Network(
            unifi_id="n2",
            name="IoT",
            zone="IoT Smart Home",
            purpose="corporate",
            enabled=True,
            raw_json="{}",
            synced_at=NOW,
        ),
    ]
    policies = [
        _policy(1, "Block WAN to Gateway", "BLOCK", "External", "Gateway"),
        _policy(2, "Block IoT to Gateway", "BLOCK", "IoT Smart Home", "Gateway"),
    ]
    assert check_management_vlan(networks, policies).status == "pass"


def test_cve_posture_and_ips_sensitivity_checks() -> None:
    device = DeviceInventory(id=1, unifi_id="d1", name="UDR", model="UDMA6B9", ip_address="192.168.1.1")
    crit = CVEAlert(id=1, cve_id="CVE-2026-9999", severity="CRITICAL", source="nvd", created_at=NOW)
    link = CVEDeviceLink(cve_id="CVE-2026-9999", device_id=1)

    assert check_cve_posture([], [], []).status == "not_applicable"
    assert check_cve_posture([device], [], []).status == "pass"
    res = check_cve_posture([device], [crit], [link])
    assert res.status == "fail"
    assert "CVE-2026-9999" in res.detail

    low_ips = IdsConfig(
        id=1, enabled=True, mode="ips", sensitivity="low", categories='["malware"]', raw_json="{}", synced_at=NOW
    )
    assert check_ips_mode(low_ips).status == "warn"


def test_detect_conflicts_ignores_scoped_exceptions_and_catches_real_shadows() -> None:
    policies = [
        _policy(
            1,
            "Allow IoT to HomePod",
            "ALLOW",
            "IoT Smart Home",
            "Internal",
            raw={
                "index": 10000,
                "predefined": False,
                "source": {"matching_target": "ANY", "port_matching_type": "ANY"},
                "destination": {"matching_target": "IP", "ips": ["192.168.1.50"], "port_matching_type": "ANY"},
            },
        ),
        _policy(
            2,
            "Block All Traffic",
            "BLOCK",
            "IoT Smart Home",
            "Internal",
            raw={
                "index": 30001,
                "predefined": True,
                "source": {"matching_target": "ANY", "port_matching_type": "ANY"},
                "destination": {"matching_target": "ANY", "port_matching_type": "ANY"},
            },
        ),
    ]
    assert detect_conflicts(policies) == []

    # Now add a broad rule BEFORE a later specific rule — that IS a real shadow.
    real_shadow = [
        _policy(
            10,
            "Broad Allow All",
            "ALLOW",
            "IoT Smart Home",
            "Internal",
            raw={"index": 10000, "source": {"matching_target": "ANY"}, "destination": {"matching_target": "ANY"}},
        ),
        _policy(
            11,
            "Specific Block",
            "BLOCK",
            "IoT Smart Home",
            "Internal",
            raw={
                "index": 10005,
                "source": {"matching_target": "ANY"},
                "destination": {"matching_target": "IP", "ips": ["192.168.1.50"]},
            },
        ),
    ]
    conflicts = detect_conflicts(real_shadow)
    assert len(conflicts) == 1
    assert conflicts[0].conflict_type == "shadow"
    assert conflicts[0].policy_a_id == 10
    assert conflicts[0].policy_b_id == 11


def test_weighted_scoring_and_network_zone_pruning() -> None:
    async def scenario() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            async with factory() as session:
                session.add(
                    Network(
                        unifi_id="stale-oid",
                        name="Old Net",
                        zone="LAN",
                        purpose="corporate",
                        enabled=True,
                        raw_json="{}",
                        synced_at=NOW,
                    )
                )
                await session.commit()

                await _upsert_networks(
                    session,
                    [
                        {
                            "_id": "net-1",
                            "name": "Secured",
                            "purpose": "corporate",
                            "networkgroup": "LAN",
                            "firewall_zone_id": "z-int",
                        },
                        {
                            "_id": "net-2",
                            "name": "IoT",
                            "purpose": "corporate",
                            "networkgroup": "LAN",
                            "firewall_zone_id": "z-iot",
                        },
                    ],
                    zones=[
                        {"_id": "z-int", "name": "Internal", "network_ids": ["net-1"]},
                        {"_id": "z-iot", "name": "IoT Smart Home", "network_ids": ["net-2"]},
                    ],
                )
                await session.commit()

                nets = list((await session.scalars(select(Network).order_by(Network.unifi_id))).all())
                assert [(n.unifi_id, n.zone) for n in nets] == [("net-1", "Internal"), ("net-2", "IoT Smart Home")]

                session.add(
                    IdsConfig(
                        id=1,
                        enabled=True,
                        mode="ips",
                        sensitivity="medium",
                        categories='["malware"]',
                        raw_json="{}",
                        synced_at=NOW,
                    )
                )
                await session.commit()
                report = await build_report(session)
                assert report.not_applicable_count > 0
                assert report.score > 0
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_notifier_fingerprint_distinguishes_changed_assessment_detail() -> None:
    a = AttentionItemOut(
        severity="critical",
        category="assessment",
        title="WAN to internal blocked",
        detail="Inbound WAN allow policies: Rule A",
        link="/assessment",
    )
    b = AttentionItemOut(
        severity="critical",
        category="assessment",
        title="WAN to internal blocked",
        detail="Inbound WAN allow policies: Rule A, Rule B",
        link="/assessment",
    )
    assert fingerprint(a) != fingerprint(b)
