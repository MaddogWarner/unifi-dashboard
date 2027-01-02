import asyncio
import gzip
import ipaddress
import socket
import uuid
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth import JWT_SECRET, RESET_PASSWORD_SECRET, VERIFICATION_SECRET, VersionedJWTStrategy
from app.collectors.cve_collector import _decompress_gzip_bounded
from app.collectors.syslog import SyslogProtocol
from app.database import Base
from app.main import migrate_plaintext_secrets
from app.models.settings import AppSetting
from app.models.threatfeed import ThreatFeedSource
from app.models.user import User
from app.routers import cve as cve_router
from app.routers import notifications as notifications_router
from app.routers import scan as scan_router
from app.routers import settings as settings_router
from app.routers import threatfeed as threatfeed_router
from app.schemas.settings import SettingsUpdate
from app.schemas.threatfeed import ThreatFeedUpdate
from app.security import (
    decrypt_secret,
    encrypt_secret,
    is_encrypted_secret,
    sanitise_error,
    validate_auth_secret,
    validate_outbound_url,
    validate_port_spec,
    validate_unifi_site,
)
from app.services.unifi_client import _parse_retry_after


def _superuser() -> User:
    return User(
        id=uuid.uuid4(),
        email="admin@example.test",
        hashed_password="x",
        is_active=True,
        is_superuser=True,
        is_verified=True,
        token_version=0,
    )


def test_auth_secret_rejects_placeholder_and_short_values() -> None:
    for bad in ("", "short", "change-this-long-random-secret", "changeme", "x" * 31):
        with pytest.raises(RuntimeError):
            validate_auth_secret(bad)
    good = "a" * 32
    assert validate_auth_secret(good) == good
    assert len({JWT_SECRET, RESET_PASSWORD_SECRET, VERIFICATION_SECRET}) == 3


@pytest.mark.parametrize(
    "url,allow_private",
    [
        ("http://scanner:8002/scan", False),
        ("http://scanner:8002/scan", True),
        ("http://api:8000/api/v1/health", True),
        ("http://postgres:5432/", True),
        ("http://mcp:8001/", True),
        ("http://localhost:8000/", True),
        ("http://sub.localhost/", True),
        ("http://metadata.google.internal/", True),
        ("http://foo.internal/", True),
        ("http://0.0.0.0:8000/", True),
        ("http://2130706433/", True),
        ("http://0x7f000001/", True),
        ("http://0177.0.0.1/", True),
        ("http://127.1/", True),
        ("http://169.254.169.254/latest/meta-data/", True),
        ("http://100.64.0.1/", False),
        ("http://192.168.1.1/", False),
    ],
)
def test_validate_outbound_url_blocks_ssrf_targets(url: str, allow_private: bool) -> None:
    with pytest.raises(ValueError):
        validate_outbound_url(url, allow_private=allow_private)


def test_validate_outbound_url_blocks_dns_resolving_to_loopback(monkeypatch) -> None:
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="resolves"):
        validate_outbound_url("https://rebind.example.invalid/feed", allow_private=True)


def test_validate_outbound_url_requires_dns_when_requested(monkeypatch) -> None:
    def fake_fail(host, port, type=0):
        raise socket.gaierror("not found")

    monkeypatch.setattr(socket, "getaddrinfo", fake_fail)
    validate_outbound_url("https://unresolvable.example.invalid/feed", require_dns=False)
    with pytest.raises(ValueError, match="resolved"):
        validate_outbound_url("https://unresolvable.example.invalid/feed", require_dns=True)


def test_validate_unifi_site_rejects_traversal() -> None:
    assert validate_unifi_site("default") == "default"
    assert validate_unifi_site("site_01-au") == "site_01-au"
    for bad in ("", "../admin", "a/b", "site?foo=1", "a b"):
        with pytest.raises(ValueError):
            validate_unifi_site(bad)


def test_validate_port_spec_bounds_and_syntax() -> None:
    assert validate_port_spec("22,80,443,8000-8010") == "22,80,443,8000-8010"
    for bad in ("", "-", "T:80", "*", "0", "65536", "100-50", "1-65535", "1-1025"):
        with pytest.raises(ValueError):
            validate_port_spec(bad)


def test_secret_encryption_round_trip_and_migration(monkeypatch) -> None:
    ciphertext = encrypt_secret("super-secret-value")
    assert is_encrypted_secret(ciphertext)
    assert ciphertext != "super-secret-value"
    assert decrypt_secret(ciphertext) == "super-secret-value"
    assert decrypt_secret("legacy-plaintext") == "legacy-plaintext"

    async def scenario() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as session:
                session.add(AppSetting(key="unifi.api_key", value="plain-unifi-key"))
                session.add(
                    ThreatFeedSource(
                        name="MISP",
                        url="https://192.168.1.20",
                        source_type="misp",
                        api_key="plain-misp-key",
                    )
                )
                await session.commit()
            monkeypatch.setattr("app.main.async_session_factory", factory)
            await migrate_plaintext_secrets()
            async with factory() as session:
                setting = await session.get(AppSetting, "unifi.api_key")
                source = await session.get(ThreatFeedSource, 1)
                assert setting is not None and is_encrypted_secret(setting.value)
                assert decrypt_secret(setting.value) == "plain-unifi-key"
                assert source is not None and is_encrypted_secret(source.api_key)
                assert decrypt_secret(source.api_key) == "plain-misp-key"
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_paired_secret_rotation_blocks_url_redirect_exfiltration() -> None:
    async def scenario() -> None:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            async with factory() as db:
                db.add(AppSetting(key="unifi.host", value="https://192.168.1.1"))
                db.add(AppSetting(key="unifi.api_key", value=encrypt_secret("real-key")))
                db.add(AppSetting(key="notifications.ntfy_url", value="https://192.168.1.10/topic"))
                db.add(AppSetting(key="notifications.ntfy_token", value=encrypt_secret("real-ntfy")))
                db.add(
                    ThreatFeedSource(
                        name="MISP",
                        url="https://192.168.1.20",
                        source_type="misp",
                        api_key=encrypt_secret("real-misp"),
                    )
                )
                await db.commit()

                # Changing host while leaving masked secret must be rejected.
                with pytest.raises(HTTPException, match="unifi.api_key"):
                    await settings_router.update_settings(
                        SettingsUpdate(
                            settings={
                                "unifi.host": "https://192.168.1.99",
                                "unifi.api_key": settings_router.SECRET_MASK,
                            }
                        ),
                        db,
                        _superuser(),
                    )

                with pytest.raises(HTTPException, match="notifications.ntfy_token"):
                    await settings_router.update_settings(
                        SettingsUpdate(settings={"notifications.ntfy_url": "https://192.168.1.99/evil"}),
                        db,
                        _superuser(),
                    )

                with pytest.raises(HTTPException, match="API key"):
                    await threatfeed_router.update_feed(
                        1,
                        ThreatFeedUpdate(url="https://192.168.1.99"),
                        db,
                        _superuser(),
                    )

                # Changing host WITH a new secret succeeds.
                await settings_router.update_settings(
                    SettingsUpdate(
                        settings={
                            "unifi.host": "https://192.168.1.99",
                            "unifi.api_key": "new-key",
                        }
                    ),
                    db,
                    _superuser(),
                )
        finally:
            await engine.dispose()

    asyncio.run(scenario())


def test_admin_endpoints_require_superuser_dependency() -> None:
    from app.auth import current_superuser

    checked_routes = [
        (settings_router.router, "/"),
        (threatfeed_router.router, "/feeds"),
        (threatfeed_router.router, "/feeds/{feed_id}"),
        (threatfeed_router.router, "/pending-rules/{pending_id}/approve"),
        (threatfeed_router.router, "/pending-rules/{pending_id}/reject"),
        (threatfeed_router.router, "/refresh"),
        (scan_router.router, "/"),
        (notifications_router.router, "/test"),
        (cve_router.router, "/alerts/{alert_id}/acknowledge"),
        (cve_router.router, "/refresh"),
    ]
    for router, path in checked_routes:
        matching = [
            r
            for r in router.routes
            if r.path == path and (set(r.methods) - {"GET"} or router is settings_router.router)
        ]
        assert matching, f"Route {path} not found"
        for route in matching:
            deps = [dep.call for dep in route.dependant.dependencies]
            assert current_superuser in deps, f"{route.methods} {path} must require current_superuser"


@pytest.mark.asyncio
async def test_versioned_jwt_rejects_revoked_tokens() -> None:
    user = _superuser()
    strategy = VersionedJWTStrategy(secret=JWT_SECRET, lifetime_seconds=3600)
    token = await strategy.write_token(user)

    manager = AsyncMock()
    manager.parse_id = lambda raw: uuid.UUID(raw)
    manager.get = AsyncMock(return_value=user)

    assert await strategy.read_token(token, manager) is user

    # Simulate password change / logout incrementing token_version.
    user.token_version += 1
    assert await strategy.read_token(token, manager) is None


@pytest.mark.asyncio
async def test_syslog_source_allowlist_queue_cap_and_ip_validation(caplog) -> None:
    allowed = [ipaddress.ip_network("192.168.1.1/32")]
    protocol = SyslogProtocol(queue=asyncio.Queue(maxsize=1), allowed_sources=allowed)

    protocol.datagram_received(b"[RULE-D] SRC=1.2.3.4 DST=192.168.1.1 PROTO=TCP", ("192.168.1.50", 514))
    assert protocol.rejected_source_count == 1
    assert protocol.queue.empty()

    protocol.datagram_received(b"[RULE-D] SRC=1.2.3.4 DST=192.168.1.1 PROTO=TCP", ("192.168.1.1", 514))
    protocol.datagram_received(b"[RULE-D] SRC=1.2.3.4 DST=192.168.1.1 PROTO=TCP", ("192.168.1.1", 514))
    assert protocol.dropped_count == 1

    # Invalid IP rejected in _process
    await protocol._process("[RULE-D] SRC=not-an-ip DST=192.168.1.1 PROTO=TCP")
    assert protocol.parsed_count == 0
    assert protocol.unparsed_count == 1

    # Newlines sanitised in unparsed warnings
    with caplog.at_level("WARNING"):
        protocol._log_unparsed("test", "line1\nFAKE LOG ENTRY")
    assert "line1 FAKE LOG ENTRY" in caplog.text
    assert "\nFAKE LOG ENTRY" not in caplog.text


def test_retry_after_clamping_gzip_cap_and_error_redaction() -> None:
    assert _parse_retry_after("99999") == 60.0
    assert _parse_retry_after("0.1") == 1.0
    assert _parse_retry_after("not-a-number") == 5.0

    payload = gzip.compress(b"A" * 2048)
    assert _decompress_gzip_bounded(payload, 4096) == b"A" * 2048
    with pytest.raises(ValueError, match="byte limit"):
        _decompress_gzip_bounded(payload, 512)

    redacted = sanitise_error(RuntimeError("proxy failed: http://alice:s3cr3t@proxy.local:8080\ninjected"))
    assert "s3cr3t" not in redacted
    assert "http://<redacted>@proxy.local:8080" in redacted
    assert "\n" not in redacted
