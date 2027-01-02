"""URL normalization, DNS resolution, and strict SSRF protection."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.config import DEFAULT_SETTINGS, Settings

DnsResolver = Callable[[str, int], list[str]]

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_METADATA_IP = ipaddress.ip_address("169.254.169.254")
_AZURE_WIRESERVER_IP = ipaddress.ip_address("168.63.129.16")


class SSRFError(ValueError):
    """Raised when a URL or resolved IP address is blocked by SSRF policy."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated outbound target pinned to a specific public IP address."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    pinned_ip: str


def _parse_int_part(part: str) -> int | None:
    """Parse a decimal, octal (0...), or hex (0x...) IPv4 part."""
    if not part:
        return None
    lowered = part.lower()
    try:
        if lowered.startswith("0x"):
            if len(lowered) == 2:
                return None
            return int(lowered, 16)
        if lowered.startswith("0") and len(lowered) > 1:
            if not all(ch in "01234567" for ch in lowered):
                return None
            return int(lowered, 8)
        if not part.isdigit():
            return None
        return int(part, 10)
    except ValueError:
        return None


def parse_obfuscated_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and obfuscated (decimal/hex/octal/short-form) IP literals."""
    cleaned = host.strip("[]").rstrip(".")
    if not cleaned:
        return None

    # Standard IPv4 or IPv6 (including IPv4-mapped IPv6 like ::ffff:127.0.0.1)
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Legacy inet_aton IPv4 forms: 1, 2, 3, or 4 dot-separated parts
    parts = cleaned.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    nums: list[int] = []
    for part in parts:
        parsed = _parse_int_part(part)
        if parsed is None or parsed < 0:
            return None
        nums.append(parsed)

    if len(nums) == 1:
        val = nums[0]
        if val > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(val)

    if len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | nums[1])

    if len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])

    # 4 parts
    if any(n > 0xFF for n in nums):
        return None
    return ipaddress.IPv4Address(
        (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    )


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public unicast address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        if addr == _METADATA_IP or addr == _AZURE_WIRESERVER_IP or addr in _CGNAT_NETWORK:
            return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.is_site_local:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return False

    return True


def normalize_url(raw_url: str) -> str:
    """Normalize a user-supplied URL, defaulting missing schemes to https://."""
    if not isinstance(raw_url, str):
        raise SSRFError("URL must be a string")

    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFError("URL must not be empty")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SSRFError("URL contains invalid control characters")

    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    return cleaned


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve hostname using the system resolver and deduplicate returned IPs."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFError("Could not resolve hostname") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        # Strip IPv6 scope IDs if any (e.g. fe80::1%eth0)
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def validate_url_and_resolve(
    raw_url: str,
    *,
    settings: Settings = DEFAULT_SETTINGS,
    resolver: DnsResolver | None = None,
) -> ValidatedTarget:
    """Validate URL syntax, scheme, port, and DNS results; return pinned target."""
    normalized = normalize_url(raw_url)
    parsed = urlsplit(normalized)

    scheme = parsed.scheme.lower()
    if scheme not in settings.allowed_schemes:
        raise SSRFError(f"Scheme '{scheme}' is not allowed (only http/https)")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("Credentials in URLs are not allowed")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFError("URL must include a valid hostname")

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFError("Invalid port in URL") from exc

    if port not in settings.allowed_ports:
        raise SSRFError(f"Port {port} is not allowed (only 80 and 443)")

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise SSRFError("Localhost targets are not allowed")

    # Reject or canonicalize IP literals (including decimal/hex/octal/IPv4-mapped IPv6)
    literal_ip = parse_obfuscated_ip(hostname)
    if literal_ip is not None:
        ip_str = str(literal_ip)
        if not is_public_ip(ip_str):
            raise SSRFError(f"IP address {ip_str} is not a public routable address")
        return ValidatedTarget(
            url=normalized,
            scheme=scheme,
            hostname=ip_str,
            port=port,
            resolved_ips=(ip_str,),
            pinned_ip=ip_str,
        )

    resolve = resolver or default_dns_resolver
    resolved = resolve(hostname, port)
    if not resolved:
        raise SSRFError(f"Hostname '{hostname}' did not resolve to any IP address")

    # Reject if ANY resolved address is non-public
    for ip_str in resolved:
        if not is_public_ip(ip_str):
            raise SSRFError(
                f"Hostname '{hostname}' resolved to blocked address {ip_str}"
            )

    return ValidatedTarget(
        url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=tuple(resolved),
        pinned_ip=resolved[0],
    )
