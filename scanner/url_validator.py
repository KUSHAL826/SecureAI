"""Strict URL validation and SSRF / DNS-rebinding protections for SecureScan AI."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from config.constants import (
    ALLOWED_PORTS,
    ALLOWED_SCHEMES,
    BLOCKED_HOSTNAMES,
)


class URLValidationError(ValueError):
    """Raised when a target URL is syntactically invalid or uses an unsafe scheme/port."""


class SSRFBlockedError(URLValidationError):
    """Raised when a target hostname or resolved IP violates SSRF safety policies."""


_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_CLOUD_METADATA_V6 = ipaddress.IPv6Network("fd00:ec2::/32")


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized and SSRF-verified scan target."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path: str
    query: str
    resolved_ips: tuple[str, ...]

    @property
    def origin(self) -> str:
        default_port = (self.scheme == "http" and self.port == 80) or (
            self.scheme == "https" and self.port == 443
        )
        if default_port:
            return f"{self.scheme}://{self.hostname}"
        return f"{self.scheme}://{self.hostname}:{self.port}"


def is_safe_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a publicly routable unicast IP address.

    Blocks loopback, RFC1918 private, link-local (including 169.254.169.254),
    multicast, reserved, unspecified, CGNAT (100.64.0.0/10), IPv4-mapped IPv6
    private addresses, and cloud metadata IPv6 ranges.
    """
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) so IPv4 rules apply strictly
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip in _CLOUD_METADATA_V6:
        return False

    if not ip.is_global:
        return False

    return True


def _check_hostname_policy(hostname: str) -> str:
    """Normalize hostname and enforce blocked-hostname rules."""
    cleaned = hostname.strip().rstrip(".").lower()
    if not cleaned:
        raise URLValidationError("Target URL must include a valid hostname.")

    # Reject raw whitespace or control chars
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise URLValidationError("Hostname contains invalid characters.")

    # Convert IDNA internationalized domain names safely
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("Hostname could not be IDNA-encoded.") from exc

    if ascii_host in BLOCKED_HOSTNAMES:
        raise SSRFBlockedError(f"Target hostname '{ascii_host}' is blocked by SSRF policy.")

    if ascii_host.endswith((".localhost", ".local", ".internal", ".localdomain")):
        raise SSRFBlockedError(f"Internal or local domain '{ascii_host}' is not permitted.")

    # If the hostname is an IP literal, validate it immediately
    stripped_ip = ascii_host.strip("[]")
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(stripped_ip)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_safe_public_ip(stripped_ip):
            raise SSRFBlockedError(
                f"Target IP '{ascii_host}' is a private, loopback, link-local, or reserved address."
            )
    else:
        # Not an IP literal — verify basic domain label format
        if "." not in ascii_host:
            raise URLValidationError(
                f"Hostname '{ascii_host}' must be a fully qualified public domain name."
            )

    return ascii_host


def resolve_and_validate_host(hostname: str, port: int) -> tuple[str, ...]:
    """Resolve hostname via system DNS and ensure ALL returned IPs are safe public IPs."""
    ascii_host = _check_hostname_policy(hostname)

    # Check if IP literal
    stripped = ascii_host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        if not is_safe_public_ip(stripped):
            raise SSRFBlockedError(f"IP address '{stripped}' is blocked by SSRF policy.")
        return (stripped,)
    except ValueError:
        pass

    try:
        addr_infos = socket.getaddrinfo(
            ascii_host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise URLValidationError(f"Could not resolve hostname '{ascii_host}': {exc}") from exc

    resolved: list[str] = []
    for info in addr_infos:
        ip_str = info[4][0]
        if not is_safe_public_ip(ip_str):
            raise SSRFBlockedError(
                f"Hostname '{ascii_host}' resolved to non-public IP '{ip_str}', blocked by SSRF policy."
            )
        if ip_str not in resolved:
            resolved.append(ip_str)

    if not resolved:
        raise URLValidationError(f"No routable IP addresses found for '{ascii_host}'.")

    return tuple(resolved)


def validate_target_url(
    raw_url: str,
    *,
    resolve_dns: bool = True,
    allowed_ports: set[int] | None = None,
) -> ValidatedTarget:
    """Validate URL syntax, scheme, port, hostname, and resolved public IPs.

    Args:
        raw_url: User-supplied website URL.
        resolve_dns: When True, resolves DNS and verifies all returned IPs are public.
        allowed_ports: Optional override for allowed TCP ports.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise URLValidationError("Please enter a website URL.")

    candidate = raw_url.strip()
    if any(ord(c) < 32 for c in candidate):
        raise URLValidationError("URL contains invalid control characters.")

    # Prepend https:// only if user omitted scheme entirely (no ://)
    if "://" not in candidate:
        if ":" in candidate.split("/", 1)[0]:
            # Catch schemes like javascript:alert(1) or file:/etc/passwd
            maybe_scheme = candidate.split(":", 1)[0].lower()
            if maybe_scheme not in ALLOWED_SCHEMES and not maybe_scheme.replace(".", "").isalnum():
                raise URLValidationError(f"Unsupported or unsafe URL scheme '{maybe_scheme}'.")
            if maybe_scheme in {"javascript", "data", "file", "ftp", "gopher", "vbscript"}:
                raise URLValidationError(f"URL scheme '{maybe_scheme}' is not permitted.")
        candidate = f"https://{candidate}"

    parsed = urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(
            f"Only HTTP and HTTPS URLs are permitted (got '{scheme or 'none'}')."
        )

    if parsed.username or parsed.password:
        raise URLValidationError("URLs containing embedded credentials are not permitted.")

    if not parsed.hostname:
        raise URLValidationError("Target URL must include a valid hostname.")

    ascii_host = _check_hostname_policy(parsed.hostname)

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise URLValidationError("Target URL contains an invalid port number.") from exc

    default_port = 443 if scheme == "https" else 80
    port = explicit_port if explicit_port is not None else default_port

    permitted_ports = allowed_ports if allowed_ports is not None else ALLOWED_PORTS
    if port not in permitted_ports:
        raise URLValidationError(
            f"Port {port} is restricted. Permitted ports: {sorted(permitted_ports)}."
        )

    path = parsed.path or "/"
    query = parsed.query or ""

    # Rebuild normalized URL cleanly without fragments
    netloc = ascii_host if explicit_port is None else f"{ascii_host}:{port}"
    normalized_url = urlunsplit((scheme, netloc, path, query, ""))

    resolved_ips: tuple[str, ...] = ()
    if resolve_dns:
        resolved_ips = resolve_and_validate_host(ascii_host, port)

    return ValidatedTarget(
        original_url=raw_url.strip(),
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=ascii_host,
        port=port,
        path=path,
        query=query,
        resolved_ips=resolved_ips,
    )
