"""Curl Raw Wire & HTTP/2 Header Verification Module — strictly SSRF-pinned, read-only, shell=False."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, USER_AGENT, sanitize_evidence
from scanner.url_validator import validate_target_url


def _format_curl_resolve_ip(ip_str: str) -> str:
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        return f"[{ip_str}]"
    return ip_str


def _redact_raw_curl_headers(raw_output: str) -> str:
    """Strip any Set-Cookie / Authorization / sensitive values from raw curl wire headers."""
    safe_lines: list[str] = []
    for line in raw_output.splitlines():
        low = line.lower().strip()
        if low.startswith("set-cookie:"):
            cookie_name = line.split(":", 1)[1].strip().split("=", 1)[0].strip()
            attrs = "; ".join(line.split(";")[1:]).strip()
            safe_lines.append(f"Set-Cookie: {cookie_name}=[REDACTED]{('; ' + attrs) if attrs else ''}")
        elif low.startswith(("authorization:", "proxy-authorization:", "x-api-key:")):
            hdr_name = line.split(":", 1)[0]
            safe_lines.append(f"{hdr_name}: [REDACTED]")
        else:
            safe_lines.append(line)
    return sanitize_evidence("\n".join(safe_lines), max_len=900)


def run_curl_scan(context: ScanContext) -> list[Finding]:
    """Run a strictly SSRF-pinned, read-only curl HEAD probe to cross-check raw HTTP/TLS wire headers."""
    mod = "curl_scanner"
    curl_bin = shutil.which("curl") or shutil.which("curl.exe")
    if not curl_bin:
        return [
            Finding(
                id="curl_wire_headers",
                name="Curl Raw Wire & HTTP Protocol Verification",
                category=Category.WEB_CONFIG,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Raw HTTP/TLS Wire Probe (curl)",
                evidence="curl executable is not available in the runtime PATH.",
                expected_behavior="Consistent raw HTTP/2+ and security headers observed via curl.",
                observed_behavior="curl binary unavailable; skipped safely.",
                explanation_id="curl_wire_headers",
                short_summary="Curl raw wire verification was skipped because curl is not installed.",
                recommended_remediation="Install curl to enable raw CLI header cross-verification.",
                verification_instructions="Run: curl -sSI <url>",
                layer="Connection",
                scanner_module=mod,
            )
        ]

    # Re-validate target and pin DNS right before invoking curl (mitigates SSRF & DNS rebinding)
    target = validate_target_url(context.config.target.normalized_url, resolve_dns=True)
    pinned_ip = next(
        (ip for ip in target.resolved_ips if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)),
        target.resolved_ips[0],
    )
    resolve_entry = f"{target.hostname}:{target.port}:{_format_curl_resolve_ip(pinned_ip)}"

    cmd = [
        curl_bin,
        "--silent",
        "--show-error",
        "--head",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "6",
        "--max-time",
        "10",
        "--noproxy",
        "*",
        "--resolve",
        resolve_entry,
        "--user-agent",
        USER_AGENT,
        "--",
        target.normalized_url,
    ]

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
    except Exception as exc:
        return [
            Finding(
                id="curl_wire_headers",
                name="Curl Raw Wire & HTTP Protocol Verification",
                category=Category.WEB_CONFIG,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Raw HTTP/TLS Wire Probe (curl)",
                evidence=sanitize_evidence(f"curl execution error: {exc}"),
                expected_behavior="Curl HEAD probe completes within timeout.",
                observed_behavior="Curl probe errored.",
                explanation_id="curl_wire_headers",
                short_summary="Curl raw wire check encountered a runtime error.",
                recommended_remediation="Test manually with curl -sSI <url>.",
                verification_instructions=f"Run: curl -sSI {target.normalized_url}",
                layer="Connection",
                scanner_module=mod,
            )
        ]

    if proc.returncode != 0 or not proc.stdout.strip():
        return [
            Finding(
                id="curl_wire_headers",
                name="Curl Raw Wire & HTTP Protocol Verification",
                category=Category.WEB_CONFIG,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_component="Raw HTTP/TLS Wire Probe (curl)",
                evidence=sanitize_evidence(proc.stderr or f"curl exited with code {proc.returncode}"),
                expected_behavior="Target responds cleanly to HEAD requests with HTTP/1.1 or HTTP/2+.",
                observed_behavior=f"curl HEAD probe returned exit code {proc.returncode}.",
                explanation_id="curl_wire_headers",
                short_summary="Curl HEAD probe could not retrieve raw headers (server may block HEAD or timed out).",
                recommended_remediation="Verify the server supports standard HTTP HEAD requests cleanly.",
                verification_instructions=f"Run: curl -sSI {target.normalized_url}",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        ]

    raw_redacted = _redact_raw_curl_headers(proc.stdout)
    first_line = proc.stdout.splitlines()[0].strip() if proc.stdout.splitlines() else ""
    curl_headers = {}
    for line in proc.stdout.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            curl_headers[k.strip().lower()] = v.strip()

    # Cross-check consistency with httpx baseline headers if baseline matched same URL without redirect
    mismatches: list[str] = []
    base_resp = context.baseline_https or context.primary_response
    if base_resp and base_resp.final_url.rstrip("/") == target.normalized_url.rstrip("/"):
        for sec_hdr in ("content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options"):
            in_curl = sec_hdr in curl_headers
            in_httpx = sec_hdr in base_resp.headers
            if in_curl != in_httpx:
                mismatches.append(f"{sec_hdr} (curl={in_curl}, httpx={in_httpx})")

    if mismatches:
        return [
            Finding(
                id="curl_wire_headers",
                name="Curl Raw Wire & HTTP Header Consistency",
                category=Category.WEB_CONFIG,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Raw HTTP/TLS Wire Probe (curl)",
                evidence=f"Status Line: {first_line} | Mismatches (HEAD vs GET): {', '.join(mismatches)}\n{raw_redacted}",
                expected_behavior="Security headers should be emitted consistently across GET and HEAD requests and across HTTP/1.1 & HTTP/2.",
                observed_behavior="Header differences observed between curl HEAD probe and GET response: " + ", ".join(mismatches),
                explanation_id="curl_wire_headers",
                short_summary="Curl HEAD probe observed slightly different security headers than GET; check edge/proxy caching rules.",
                recommended_remediation="Ensure CDN/proxy security header rules apply uniformly to all HTTP methods (GET and HEAD).",
                verification_instructions=f"Compare: curl -sSI {target.normalized_url} and curl -sSD - -o /dev/null {target.normalized_url}",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        ]

    return [
        Finding(
            id="curl_wire_headers",
            name="Curl Raw Wire & HTTP Protocol Verification",
            category=Category.WEB_CONFIG,
            status=FindingStatus.PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component="Raw HTTP/TLS Wire Probe (curl)",
            evidence=f"Pinned DNS: {resolve_entry} | Wire status: {first_line}\n{raw_redacted}",
            expected_behavior="Curl raw wire probe confirms HTTP protocol and consistent security headers.",
            observed_behavior=f"Curl wire check succeeded ({first_line}); security headers match baseline.",
            explanation_id="curl_wire_headers",
            short_summary=f"Curl raw wire check verified ({first_line}) with consistent response headers.",
            recommended_remediation="Continue serving consistent security headers across HTTP/1.1, HTTP/2, HEAD, and GET.",
            verification_instructions=f"Run: curl -sSI --resolve {resolve_entry} {target.normalized_url}",
            layer="Connection",
            scanner_module=mod,
        )
    ]
