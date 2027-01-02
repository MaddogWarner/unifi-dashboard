import asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.collectors import cve_collector
from app.database import Base
from app.models.cve import DeviceInventory


def _run_sync(monkeypatch, initial_rows: list[DeviceInventory], api_devices: list[dict]) -> list[DeviceInventory]:
    async def scenario() -> list[DeviceInventory]:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        monkeypatch.setattr(cve_collector, "async_session_factory", session_factory)

        async def fake_get_devices() -> list[dict]:
            return api_devices

        monkeypatch.setattr(cve_collector.unifi_client, "get_devices", fake_get_devices)
        try:
            async with engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
            if initial_rows:
                async with session_factory() as session:
                    session.add_all(initial_rows)
                    await session.commit()

            await cve_collector._update_device_inventory()

            async with session_factory() as session:
                return list((await session.scalars(select(DeviceInventory).order_by(DeviceInventory.unifi_id))).all())
        finally:
            await engine.dispose()

    return asyncio.run(scenario())


def test_prefers_lan_ip_for_gateways_and_falls_back_to_ip(monkeypatch) -> None:
    rows = _run_sync(
        monkeypatch,
        initial_rows=[],
        api_devices=[
            {
                "_id": "157d9dd6-d968-47e8-a9b6-d4d853d8d1e8",
                "name": "Dream Router 5G Max",
                "model": "UDMA6B9",
                "version": "6.1.14.37529",
                "ip": "100.122.20.64",
                "lan_ip": "192.168.1.1",
            },
            {
                "_id": "1ca0a1ad-cf72-45e2-822e-8b64f9847f35",
                "name": "USW Flex 2.5G 5 Main",
                "model": "USWED35",
                "version": "7.4.12.1073",
                "ip": "192.168.1.59",
            },
        ],
    )

    by_id = {row.unifi_id: row for row in rows}
    assert by_id["157d9dd6-d968-47e8-a9b6-d4d853d8d1e8"].ip_address == "192.168.1.1"
    assert by_id["1ca0a1ad-cf72-45e2-822e-8b64f9847f35"].ip_address == "192.168.1.59"


def test_prunes_stale_device_rows_not_returned_by_unifi(monkeypatch) -> None:
    stale_object_id = DeviceInventory(
        unifi_id="69dc9ce5999eba3de48f5d34",
        name="Dream Router 5G Max",
        model="UDMA6B9",
        firmware_version="6.0.17.36539",
        ip_address="100.122.20.64",
    )
    rows = _run_sync(
        monkeypatch,
        initial_rows=[stale_object_id],
        api_devices=[
            {
                "_id": "157d9dd6-d968-47e8-a9b6-d4d853d8d1e8",
                "name": "Dream Router 5G Max",
                "model": "UDMA6B9",
                "version": "6.1.14.37529",
                "ip": "100.122.20.64",
                "lan_ip": "192.168.1.1",
            }
        ],
    )

    assert [row.unifi_id for row in rows] == ["157d9dd6-d968-47e8-a9b6-d4d853d8d1e8"]
    assert rows[0].ip_address == "192.168.1.1"


def test_empty_device_response_does_not_wipe_inventory(monkeypatch) -> None:
    existing = DeviceInventory(
        unifi_id="157d9dd6-d968-47e8-a9b6-d4d853d8d1e8",
        name="Dream Router 5G Max",
        model="UDMA6B9",
        firmware_version="6.1.14.37529",
        ip_address="192.168.1.1",
    )
    rows = _run_sync(monkeypatch, initial_rows=[existing], api_devices=[])

    assert [row.unifi_id for row in rows] == ["157d9dd6-d968-47e8-a9b6-d4d853d8d1e8"]
