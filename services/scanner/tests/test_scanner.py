import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scanner  # noqa: E402


class TestRfc1918Guard(unittest.TestCase):
    def test_accepts_rfc1918_boundaries(self) -> None:
        for ip in (
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
        ):
            with self.subTest(ip=ip):
                self.assertTrue(scanner._is_private(ip))

    def test_rejects_non_rfc1918_targets(self) -> None:
        for ip in (
            "8.8.8.8",
            "1.1.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "::1",
            "fc00::1",
            "192.168.1.0/24",
            "localhost",
            "",
        ):
            with self.subTest(ip=ip):
                self.assertFalse(scanner._is_private(ip))


class TestBuildNmapCmd(unittest.TestCase):
    def test_connect_scan_omits_privileged(self) -> None:
        req = scanner.ScanRequest(target="192.168.1.1", ports="22,80", scan_type="connect")
        self.assertEqual(
            scanner._build_nmap_cmd(req),
            ["nmap", "-oX", "-", "-sT", "192.168.1.1", "-p", "22,80"],
        )

    def test_syn_scan_includes_privileged(self) -> None:
        req = scanner.ScanRequest(target="10.0.0.1", ports="1-1024", scan_type="syn")
        self.assertEqual(
            scanner._build_nmap_cmd(req),
            ["nmap", "--privileged", "-oX", "-", "-sS", "10.0.0.1", "-p", "1-1024"],
        )

    def test_udp_scan_includes_privileged(self) -> None:
        req = scanner.ScanRequest(target="172.16.0.1", ports="53,123", scan_type="udp")
        self.assertEqual(
            scanner._build_nmap_cmd(req),
            ["nmap", "--privileged", "-oX", "-", "-sU", "172.16.0.1", "-p", "53,123"],
        )


class TestScanEndpoint(unittest.IsolatedAsyncioTestCase):
    async def test_rejects_public_target_without_running_nmap(self) -> None:
        req = scanner.ScanRequest(target="8.8.8.8", ports="80", scan_type="syn")
        with patch("scanner.asyncio.create_subprocess_exec") as exec_mock:
            with self.assertRaises(HTTPException) as ctx:
                await scanner.scan(req)
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("RFC1918", str(ctx.exception.detail))
        exec_mock.assert_not_called()

    async def test_invokes_nmap_with_expected_flags(self) -> None:
        sample_xml = (
            b"<nmaprun><host><ports>"
            b'<port protocol="tcp" portid="443">'
            b'<state state="open" reason="syn-ack"/>'
            b'<service name="https"/>'
            b"</port></ports></host></nmaprun>"
        )
        for scan_type, expected_cmd in (
            ("connect", ("nmap", "-oX", "-", "-sT", "192.168.1.1", "-p", "443")),
            ("syn", ("nmap", "--privileged", "-oX", "-", "-sS", "192.168.1.1", "-p", "443")),
            ("udp", ("nmap", "--privileged", "-oX", "-", "-sU", "192.168.1.1", "-p", "443")),
        ):
            with self.subTest(scan_type=scan_type):
                proc = AsyncMock()
                proc.returncode = 0
                proc.communicate = AsyncMock(return_value=(sample_xml, b""))
                req = scanner.ScanRequest(target="192.168.1.1", ports="443", scan_type=scan_type)
                with patch("scanner.asyncio.create_subprocess_exec", return_value=proc) as exec_mock:
                    result = await scanner.scan(req)
                self.assertEqual(exec_mock.call_args.args, expected_cmd)
                self.assertEqual(
                    result,
                    {
                        "host": "192.168.1.1",
                        "ports": [
                            {
                                "port": 443,
                                "protocol": "tcp",
                                "state": "open",
                                "service": "https",
                                "reason": "syn-ack",
                            }
                        ],
                    },
                )


if __name__ == "__main__":
    unittest.main()
