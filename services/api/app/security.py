import base64
import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENCRYPTED_PREFIX = "enc:v1:"
MIN_AUTH_SECRET_LENGTH = 32
_PLACEHOLDER_SECRETS = {
    "",
    "changeme",
    "secret",
    "test-secret",
    "change-this-long-random-secret",
    "change-this-long-random-token",
}
_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "scanner",
    "api",
    "postgres",
    "mcp",
    "frontend",
    "nginx",
}
_SITE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PORT_SPEC_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$")
_URL_CRED_RE = re.compile(r"(https?://)([^/@\s]+)@", re.IGNORECASE)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def validate_auth_secret(secret: str) -> str:
    value = secret.strip()
    if value.lower() in _PLACEHOLDER_SECRETS or len(value) < MIN_AUTH_SECRET_LENGTH:
        raise RuntimeError(
            f"AUTH_SECRET must be set to a random value of at least {MIN_AUTH_SECRET_LENGTH} "
            "characters and must not use an example placeholder."
        )
    return value


def derive_subkey(secret: str, info: bytes, length: int = 32) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"unifi-dashboard-kdf-v1",
        info=info,
    )
    return hkdf.derive(secret.encode("utf-8"))


def derive_subkey_hex(secret: str, info: bytes, length: int = 32) -> str:
    return derive_subkey(secret, info, length).hex()


def _get_fernet() -> Fernet:
    explicit = os.getenv("SETTINGS_ENCRYPTION_KEY", "").strip()
    if explicit:
        try:
            return Fernet(explicit.encode("utf-8"))
        except ValueError:
            key = base64.urlsafe_b64encode(
                derive_subkey(explicit, b"unifi-dashboard:settings-encryption", 32)
            )
            return Fernet(key)
    auth_secret = validate_auth_secret(os.environ["AUTH_SECRET"])
    key = base64.urlsafe_b64encode(
        derive_subkey(auth_secret, b"unifi-dashboard:settings-encryption", 32)
    )
    return Fernet(key)


def is_encrypted_secret(value: str | None) -> bool:
    return bool(value and value.startswith(ENCRYPTED_PREFIX))


def encrypt_secret(value: str) -> str:
    if not value or is_encrypted_secret(value):
        return value
    token = _get_fernet().encrypt(value.encode("utf-8")).decode("ascii")
    return f"{ENCRYPTED_PREFIX}{token}"


def decrypt_secret(value: str | None) -> str:
    if not value:
        return ""
    if not is_encrypted_secret(value):
        return value
    token = value[len(ENCRYPTED_PREFIX) :].encode("ascii")
    try:
        return _get_fernet().decrypt(token).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError(
            "Unable to decrypt stored secret; check SETTINGS_ENCRYPTION_KEY / AUTH_SECRET."
        ) from exc


def _is_blocked_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if not allow_private and (ip.is_private or not ip.is_global):
        return True
    return False


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch non-standard IPv4 encodings (decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1,
    # shorthand 127.1) that ipaddress.ip_address rejects but OS resolvers accept.
    try:
        packed = socket.inet_aton(host)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def validate_outbound_url(
    url: str, *, allow_private: bool = False, require_dns: bool = False
) -> None:
    if not url or _CONTROL_CHAR_RE.search(url) or any(ch.isspace() for ch in url):
        raise ValueError("URL contains invalid characters")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must be http or https")
    host = parsed.hostname.rstrip(".").lower()
    if (
        host in _BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".internal")
    ):
        raise ValueError("local or metadata endpoints are not allowed")

    ip = _parse_ip_literal(host)
    if ip is not None:
        if _is_blocked_ip(ip, allow_private=allow_private):
            raise ValueError("private, local, multicast, or reserved IP URLs are not allowed")
        return

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if require_dns:
            raise ValueError(f"hostname could not be resolved: {host}") from exc
        return

    if not infos:
        if require_dns:
            raise ValueError(f"hostname could not be resolved: {host}")
        return

    for _family, _type, _proto, _canon, sockaddr in infos:
        resolved = ipaddress.ip_address(sockaddr[0])
        if _is_blocked_ip(resolved, allow_private=allow_private):
            raise ValueError(
                "URL resolves to a private, local, multicast, or reserved IP address"
            )


def validate_unifi_site(site: str) -> str:
    if not _SITE_RE.fullmatch(site):
        raise ValueError(
            "unifi.site must be 1-64 characters of letters, numbers, hyphens, or underscores"
        )
    return site


def validate_port_spec(ports: str, *, max_ports: int = 1024) -> str:
    spec = ports.strip()
    if not spec or len(spec) > 256 or not _PORT_SPEC_RE.fullmatch(spec):
        raise ValueError(
            "ports must be comma-separated port numbers or ranges (e.g. 22,80,443,8000-8080)"
        )
    total = 0
    for token in spec.split(","):
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                raise ValueError("port range must be within 1-65535 with start <= end")
            total += end - start + 1
        else:
            port = int(token)
            if not 1 <= port <= 65535:
                raise ValueError("port numbers must be within 1-65535")
            total += 1
        if total > max_ports:
            raise ValueError(f"port specification exceeds maximum of {max_ports} ports")
    return spec


def sanitise_log_value(value: str, *, max_length: int = 512) -> str:
    cleaned = _CONTROL_CHAR_RE.sub(" ", value)
    if len(cleaned) > max_length:
        return cleaned[:max_length] + "..."
    return cleaned


def sanitise_error(exc: Exception, *, max_length: int = 300) -> str:
    redacted = _URL_CRED_RE.sub(r"\1<redacted>@", str(exc))
    return sanitise_log_value(redacted, max_length=max_length)
