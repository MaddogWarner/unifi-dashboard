import asyncio
import json

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.collectors import cve_collector
from app.database import Base
from app.models.cve import CVEAlert, CVEDeviceLink, DeviceInventory
from app.routers.cve import get_cve_alerts
from app.services.assessment import check_cve_posture
from app.services.attention import build_attention


def _nvd_raw(
    criteria: str,
    *,
    end_exc: str | None = None,
    end_inc: str | None = None,
    start_inc: str | None = None,
    hw_cpes: list[str] | None = None,
) -> str:
    vuln_match: dict = {"criteria": criteria, "vulnerable": True}
    if start_inc:
        vuln_match["versionStartIncluding"] = start_inc
    if end_inc:
        vuln_match["versionEndIncluding"] = end_inc
    if end_exc:
        vuln_match["versionEndExcluding"] = end_exc
    nodes: list[dict] = [{"operator": "OR", "cpeMatch": [vuln_match]}]
    if hw_cpes:
        nodes.append(
            {
                "operator": "OR",
                "cpeMatch": [{"criteria": hw, "vulnerable": False} for hw in hw_cpes],
            }
        )
    return json.dumps({"configurations": [{"nodes": nodes}]})


def test_cpe_vendor_filter_rejects_kafka_ui_and_accepts_ubiquiti() -> None:
    assert cve_collector._is_ubiquiti_cpe("cpe:2.3:a:provectus:ui:*:*:*:*:*:kafka:*:*") is False
    assert cve_collector._is_ubiquiti_cpe("cpe:2.3:a:ui:unifi_network_application:*:*:*:*:*:*:*:*") is True
    assert cve_collector._is_ubiquiti_cpe("cpe:2.3:o:ubnt:unifi_switch_firmware:*:*:*:*:*:*:*:*") is True


def test_auto_acknowledges_patched_network_app_and_device_cves_and_purges_non_ubiquiti(monkeypatch) -> None:
    async def scenario() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        factory = async_sessionmaker(engine, expire_on_commit=False)
        monkeypatch.setattr(cve_collector, "async_session_factory", factory)

        sysinfo_state = {"version": "10.3.10", "console_display_version": "6.1.14"}

        async def fake_sysinfo() -> dict:
            return dict(sysinfo_state)

        monkeypatch.setattr(cve_collector.unifi_client, "get_sysinfo", fake_sysinfo)

        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            async with factory() as session:
                udr = DeviceInventory(
                    unifi_id="dev-udr",
                    name="Dream Router 5G Max",
                    model="UDMA6B9",
                    firmware_version="6.1.14.37529",
                    ip_address="192.168.1.1",
                    raw_json=json.dumps({"type": "udm"}),
                )
                u6 = DeviceInventory(
                    unifi_id="dev-u6",
                    name="U6-Lite",
                    model="U6-Lite",
                    firmware_version="6.5.50.14500",
                    ip_address="192.168.1.20",
                    raw_json=json.dumps({"type": "uap"}),
                )
                net_cve = CVEAlert(
                    cve_id="CVE-2026-54405",
                    severity="HIGH",
                    source="nvd",
                    affected_cpe="cpe:2.3:a:ui:unifi_network_application:*:*:*:*:*:*:*:*",
                    raw_json=_nvd_raw(
                        "cpe:2.3:a:ui:unifi_network_application:*:*:*:*:*:*:*:*",
                        end_exc="10.4.57",
                    ),
                )
                ap_cve = CVEAlert(
                    cve_id="CVE-2023-35085",
                    severity="CRITICAL",
                    source="nvd",
                    affected_cpe="cpe:2.3:o:ui:unifi_uap_firmware:*:*:*:*:*:*:*:*",
                    raw_json=_nvd_raw(
                        "cpe:2.3:o:ui:unifi_uap_firmware:*:*:*:*:*:*:*:*",
                        end_inc="6.5.50",
                        hw_cpes=["cpe:2.3:h:ui:u6-lite:-:*:*:*:*:*:*:*"],
                    ),
                )
                kafka_cve = CVEAlert(
                    cve_id="CVE-2026-5562",
                    severity="HIGH",
                    source="nvd",
                    affected_cpe="cpe:2.3:a:provectus:ui:*:*:*:*:*:kafka:*:*",
                    raw_json=_nvd_raw("cpe:2.3:a:provectus:ui:*:*:*:*:*:kafka:*:*", end_inc="0.7.2"),
                )
                unrelated_cve = CVEAlert(
                    cve_id="CVE-2026-50747",
                    severity="CRITICAL",
                    source="nvd",
                    affected_cpe="cpe:2.3:a:ui:unifi_talk_application:*:*:*:*:*:*:*:*",
                    raw_json=_nvd_raw("cpe:2.3:a:ui:unifi_talk_application:*:*:*:*:*:*:*:*", end_exc="5.2.2"),
                )
                session.add_all([udr, u6, net_cve, ap_cve, kafka_cve, unrelated_cve])
                await session.commit()

            # First pass: Network 10.3.10 and U6-Lite 6.5.50.14500 are BOTH vulnerable.
            await cve_collector._match_cves_to_devices()

            async with factory() as session:
                cves = {c.cve_id: c for c in (await session.scalars(select(CVEAlert))).all()}
                links = list((await session.scalars(select(CVEDeviceLink))).all())
                assert "CVE-2026-5562" not in cves  # non-Ubiquiti purged
                assert cves["CVE-2026-54405"].acknowledged_at is None
                assert cves["CVE-2023-35085"].acknowledged_at is None
                assert cves["CVE-2026-50747"].acknowledged_at is None
                linked_cves = {link.cve_id for link in links}
                assert linked_cves == {"CVE-2026-54405", "CVE-2023-35085"}

                # Now simulate patching both UniFi Network (11.1.69) and U6-Lite (6.6.77.15402).
                sysinfo_state["version"] = "11.1.69"
                u6_row = await session.scalar(select(DeviceInventory).where(DeviceInventory.unifi_id == "dev-u6"))
                assert u6_row is not None
                u6_row.firmware_version = "6.6.77.15402"
                await session.commit()

            await cve_collector._match_cves_to_devices()

            async with factory() as session:
                cves = {c.cve_id: c for c in (await session.scalars(select(CVEAlert))).all()}
                links = list((await session.scalars(select(CVEDeviceLink))).all())
                assert links == []
                assert cves["CVE-2026-54405"].acknowledged_at is not None
                assert cves["CVE-2023-35085"].acknowledged_at is not None
                # Unrelated product stays unacknowledged for reference, but doesn't fail assessment.
                assert cves["CVE-2026-50747"].acknowledged_at is None

                devs = list((await session.scalars(select(DeviceInventory))).all())
                unacked = [c for c in cves.values() if c.acknowledged_at is None]
                posture = check_cve_posture(devs, unacked, links)
                assert posture.status == "pass"
                assert "1 unrelated Ubiquiti ecosystem" in posture.detail
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_affected_only_filter_and_attention_rollup() -> None:
    async def scenario() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async def reachable() -> bool:
            return True

        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            async with factory() as session:
                sw = DeviceInventory(
                    unifi_id="dev-sw",
                    name="USW Flex 2.5G 5 comms",
                    model="USWED35",
                    firmware_version="2.1.8.971",
                    ip_address="192.168.1.29",
                    raw_json="{}",
                )
                linked_cve = CVEAlert(
                    cve_id="CVE-2023-35085",
                    severity="CRITICAL",
                    source="nvd",
                    affected_cpe="cpe:2.3:o:ui:unifi_switch_firmware:*:*:*:*:*:*:*:*",
                    raw_json="{}",
                )
                unrelated_cve = CVEAlert(
                    cve_id="CVE-2026-50747",
                    severity="CRITICAL",
                    source="nvd",
                    affected_cpe="cpe:2.3:a:ui:unifi_talk_application:*:*:*:*:*:*:*:*",
                    raw_json="{}",
                )
                session.add_all([sw, linked_cve, unrelated_cve])
                await session.flush()
                session.add(CVEDeviceLink(cve_id="CVE-2023-35085", device_id=sw.id))
                await session.commit()

                filtered = await get_cve_alerts(acknowledged=False, affected_only=True, limit=50, db=session)
                assert filtered.total == 1
                assert [item.cve_id for item in filtered.items] == ["CVE-2023-35085"]

                all_open = await get_cve_alerts(acknowledged=False, affected_only=False, limit=50, db=session)
                assert all_open.total == 2

                attention_out = await build_attention(session, connectivity_check=reachable)
                cve_items = [item for item in attention_out.items if item.category == "cve"]
                assert len(cve_items) == 1
                assert cve_items[0].title == "1 unacknowledged CVE alert"
        finally:
            await engine.dispose()

    asyncio.run(scenario())
