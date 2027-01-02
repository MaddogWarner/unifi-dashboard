import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

import scanner


def test_rfc1918_guard_rejects_public_and_loopback() -> None:
    client = TestClient(scanner.app)
    for target in ("8.8.8.8", "127.0.0.1", "169.254.169.254", "not-an-ip"):
        response = client.post("/scan", json={"target": target, "ports": "80"})
        assert response.status_code == 400


def test_ports_validation_rejects_unsafe_nmap_specs() -> None:
    client = TestClient(scanner.app)
    for ports in ("-", "1-65535", "1-1025", "T:80", "*", "0", "70000", "443-80"):
        response = client.post("/scan", json={"target": "192.168.1.1", "ports": ports})
        assert response.status_code == 400


def test_timeout_kills_and_reaps_nmap_process(monkeypatch) -> None:
    client = TestClient(scanner.app)
    proc = MagicMock()
    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=-9)

    async def slow_communicate():
        await asyncio.sleep(5)
        return b"", b""

    proc.communicate = slow_communicate
    monkeypatch.setattr(scanner, "SCANNER_AUTH_TOKEN", "")

    async def fake_wait_for(coro, timeout):
        coro.close()
        raise TimeoutError()

    with (
        patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=proc)),
        patch("scanner.asyncio.wait_for", fake_wait_for),
    ):
        response = client.post("/scan", json={"target": "192.168.1.1", "ports": "22,80"})

    assert response.status_code == 504
    proc.kill.assert_called_once()
    proc.wait.assert_awaited_once()


def test_scanner_auth_token_enforced_when_configured(monkeypatch) -> None:
    client = TestClient(scanner.app)
    monkeypatch.setattr(scanner, "SCANNER_AUTH_TOKEN", "shared-secret-token")

    unauth = client.post("/scan", json={"target": "192.168.1.1", "ports": "80"})
    assert unauth.status_code == 401

    wrong = client.post(
        "/scan",
        json={"target": "192.168.1.1", "ports": "80"},
        headers={"Authorization": "Bearer wrong"},
    )
    assert wrong.status_code == 401

    # Valid token reaches RFC1918 guard (400 for 8.8.8.8 instead of 401).
    valid = client.post(
        "/scan",
        json={"target": "8.8.8.8", "ports": "80"},
        headers={"Authorization": "Bearer shared-secret-token"},
    )
    assert valid.status_code == 400
