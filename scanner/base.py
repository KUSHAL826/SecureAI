"""Base finding schema, scan context, and SSRF-hardened HTTP client for SecureScan AI."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urljoin

import httpcore
import httpx

from config.constants import (
    Category,
    Confidence,
    DEFAULT_TIMEOUT_SECONDS,
    FindingStatus,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    ScanMode,
    Severity,
)
from scanner.url_validator import (
    SSRFBlockedError,
    URLValidationError,
    ValidatedTarget,
    resolve_and_validate_host,
    validate_target_url,
)

USER_AGENT = "SecureScanAI/1.0 (+https://securescan.local; Authorized Defensive Assessment)"

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|private[_-]?key|aws_secret)\s*[:=]\s*[^\s'\";]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)authorization:\s*(bearer|basic)\s+[A-Za-z0-9\-._~+/=]+"),
]


def sanitize_evidence(text: str, max_len: int = 500) -> str:
    """Redact potential secret values and cap evidence length for safe display/storage."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "")
    for pat in _SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED_SENSITIVE_VALUE]", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class Finding:
    """Standardized finding produced by every security check."""

    id: str
    name: str
    category: Category
    status: FindingStatus
    severity: Severity
    confidence: Confidence
    affected_component: str
    evidence: str
    expected_behavior: str
    observed_behavior: str
    explanation_id: str
    short_summary: str
    recommended_remediation: str
    verification_instructions: str
    layer: str
    scanner_module: str
    cvss_score: float | None = None
    remediation_priority: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a clean JSON-safe dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category.value,
            "status": self.status.value,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "affected_component": self.affected_component,
            "evidence": sanitize_evidence(self.evidence, max_len=1200),
            "expected_behavior": self.expected_behavior,
            "observed_behavior": self.observed_behavior,
            "explanation_id": self.explanation_id,
            "short_summary": self.short_summary,
            "recommended_remediation": self.recommended_remediation,
            "verification_instructions": self.verification_instructions,
            "layer": self.layer,
            "scanner_module": self.scanner_module,
            "cvss_score": self.cvss_score,
            "remediation_priority": self.remediation_priority,
        }


@dataclass
class HttpResponseData:
    """Bounded, safe representation of an HTTP response."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    raw_set_cookies: list[str]
    body_text: str
    body_truncated: bool
    redirect_chain: list[str]
    elapsed_ms: float


class PinnedSafeNetworkBackend(httpcore.SyncBackend):
    """httpcore backend that resolves DNS, validates public IPs, and pins the TCP connection."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        # Resolve and validate every returned IP immediately before connecting (DNS rebinding protection)
        validated_ips = resolve_and_validate_host(host, port)
        # Prefer IPv4 first if available for broad compatibility, otherwise first validated IP
        pinned_ip = next(
            (ip for ip in validated_ips if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)),
            validated_ips[0],
        )
        return super().connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class SafeHttpClient:
    """SSRF-hardened HTTP client with redirect revalidation and strict response size limits."""

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_redirects: int = MAX_REDIRECTS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes

    def _build_client(self, verify_ssl: bool = True) -> httpx.Client:
        transport = httpx.HTTPTransport(verify=verify_ssl, trust_env=False)
        # Inject our pinned DNS-validating backend into the underlying httpcore pool
        if hasattr(transport, "_pool") and hasattr(transport._pool, "_network_backend"):
            transport._pool._network_backend = PinnedSafeNetworkBackend()
        return httpx.Client(
            transport=transport,
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": USER_AGENT},
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        read_body: bool = True,
        verify_ssl: bool = True,
        max_bytes: int | None = None,
    ) -> HttpResponseData:
        """Perform an SSRF-validated HTTP request with bounded body reading and hop validation."""
        target = validate_target_url(url, resolve_dns=True)
        current_url = target.normalized_url
        redirect_chain: list[str] = []
        byte_limit = max_bytes if max_bytes is not None else self.max_response_bytes

        with self._build_client(verify_ssl=verify_ssl) as client:
            for hop in range(self.max_redirects + 1):
                req_headers = dict(headers or {})
                with client.stream(method.upper(), current_url, headers=req_headers) as resp:
                    status_code = resp.status_code
                    is_redirect = status_code in {301, 302, 303, 307, 308} and "location" in resp.headers

                    if is_redirect and follow_redirects and hop < self.max_redirects:
                        next_raw = urljoin(current_url, resp.headers["location"])
                        next_target = validate_target_url(next_raw, resolve_dns=True)
                        redirect_chain.append(f"{status_code} -> {next_target.normalized_url}")
                        current_url = next_target.normalized_url
                        continue

                    body_chunks: list[bytes] = []
                    total_bytes = 0
                    truncated = False
                    if read_body and method.upper() != "HEAD":
                        for chunk in resp.iter_bytes(chunk_size=16384):
                            if total_bytes + len(chunk) > byte_limit:
                                remaining = byte_limit - total_bytes
                                if remaining > 0:
                                    body_chunks.append(chunk[:remaining])
                                truncated = True
                                break
                            body_chunks.append(chunk)
                            total_bytes += len(chunk)

                    raw_bytes = b"".join(body_chunks)
                    encoding = resp.encoding if isinstance(resp.encoding, str) and resp.encoding else "utf-8"
                    body_text = raw_bytes.decode(encoding, errors="replace")

                    # Preserve case-insensitive header lookup via lowercase keys
                    flat_headers = {k.lower(): v for k, v in resp.headers.items()}
                    raw_set_cookies = resp.headers.get_list("set-cookie")
                    elapsed_ms = resp.elapsed.total_seconds() * 1000 if resp.elapsed else 0.0

                    return HttpResponseData(
                        url=target.normalized_url,
                        final_url=current_url,
                        status_code=status_code,
                        headers=flat_headers,
                        raw_set_cookies=raw_set_cookies,
                        body_text=body_text,
                        body_truncated=truncated,
                        redirect_chain=redirect_chain,
                        elapsed_ms=elapsed_ms,
                    )

            raise URLValidationError(f"Exceeded maximum redirects ({self.max_redirects}).")


@dataclass
class ScanConfig:
    """Authorized scan parameters supplied by the user."""

    target: ValidatedTarget
    mode: ScanMode
    authorization_confirmed: bool
    dkim_selector: str = ""
    # Optional authorized advanced settings (never used unless mode == AUTHORIZED_ADVANCED)
    auth_header_name: str = ""
    auth_header_value: str = ""
    secondary_auth_header_value: str = ""
    authorized_test_endpoint: str = ""
    forbidden_test_endpoint: str = ""


@dataclass
class ScanContext:
    """Shared per-scan context passed across scanning modules to avoid duplicate baseline requests."""

    config: ScanConfig
    http_client: SafeHttpClient
    baseline_https: HttpResponseData | None = None
    baseline_http: HttpResponseData | None = None
    primary_response: HttpResponseData | None = None
    discovered_api_paths: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    progress_callback: Callable[[str, int, int], None] | None = None
