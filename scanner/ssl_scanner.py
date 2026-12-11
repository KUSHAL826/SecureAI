"""Module 1 (SSL/TLS): Certificate validity, expiry, hostname match, issuer, and negotiated TLS protocol."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from config.constants import Category, Confidence, DEFAULT_TLS_TIMEOUT_SECONDS, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def _connect_tls(pinned_ip: str, hostname: str, port: int, context: ssl.SSLContext) -> dict:
    """Open a TCP connection strictly to pinned_ip and wrap with TLS using SNI=hostname."""
    family = socket.AF_INET6 if isinstance(ipaddress.ip_address(pinned_ip), ipaddress.IPv6Address) else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
        raw_sock.settimeout(DEFAULT_TLS_TIMEOUT_SECONDS)
        raw_sock.connect((pinned_ip, port))
        with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            cert = tls_sock.getpeercert()
            version = tls_sock.version()
            cipher = tls_sock.cipher()
            return {"cert": cert or {}, "version": version, "cipher": cipher}


def _probe_legacy_tls(pinned_ip: str, hostname: str, port: int, tls_ver: ssl.TLSVersion) -> str:
    """Safely check whether a specific legacy TLS version is accepted.

    Returns 'ACCEPTED', 'REJECTED', or 'UNSUPPORTED_BY_LOCAL_OPENSSL'.
    """
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = tls_ver
        ctx.maximum_version = tls_ver
    except (ValueError, ssl.SSLError, AttributeError):
        return "UNSUPPORTED_BY_LOCAL_OPENSSL"

    try:
        _connect_tls(pinned_ip, hostname, port, ctx)
        return "ACCEPTED"
    except (ssl.SSLError, OSError, TimeoutError):
        return "REJECTED"


def run_ssl_scan(context: ScanContext) -> list[Finding]:
    """Inspect TLS certificate validity, expiry, hostname matching, issuer, and protocol info."""
    findings: list[Finding] = []
    target = context.config.target
    mod = "ssl_scanner"

    tls_port = 443 if target.port in (80, 443) else target.port
    pinned_ip = next(
        (ip for ip in target.resolved_ips if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)),
        target.resolved_ips[0] if target.resolved_ips else "",
    )

    if not pinned_ip:
        findings.append(
            Finding(
                id="tls_cert_validity",
                name="TLS Certificate Validity & Hostname Match",
                category=Category.HTTPS_TLS,
                status=FindingStatus.ERROR,
                severity=Severity.HIGH,
                confidence=Confidence.LOW,
                affected_component=f"TLS Socket ({target.hostname}:{tls_port})",
                evidence="No validated IP address available for TLS connection.",
                expected_behavior="Valid trusted TLS certificate matching target hostname.",
                observed_behavior="Could not resolve a safe public IP for TLS handshake.",
                explanation_id="tls_cert_validity",
                short_summary="TLS inspection failed because no safe target IP was resolved.",
                recommended_remediation="Verify DNS resolution for the target domain.",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname}",
                layer="Connection",
                scanner_module=mod,
            )
        )
        return findings

    # 1. Strict verified handshake
    verified_ctx = ssl.create_default_context()
    verified_info: dict | None = None
    verify_error: str | None = None
    try:
        verified_info = _connect_tls(pinned_ip, target.hostname, tls_port, verified_ctx)
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
    except Exception as exc:
        findings.append(
            Finding(
                id="tls_cert_validity",
                name="TLS Certificate Validity & Hostname Match",
                category=Category.HTTPS_TLS,
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_component=f"TLS Socket ({target.hostname}:{tls_port})",
                evidence=sanitize_evidence(f"TLS handshake to {pinned_ip}:{tls_port} failed: {exc}"),
                expected_behavior="Server completes TLS handshake with a trusted certificate.",
                observed_behavior="TLS handshake failed.",
                explanation_id="tls_cert_validity",
                short_summary="Could not complete a TLS handshake on port 443.",
                recommended_remediation="Enable TLS on port 443 and install a valid certificate chain.",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname}",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )
        return findings

    if verify_error:
        findings.append(
            Finding(
                id="tls_cert_validity",
                name="TLS Certificate Validity & Hostname Match",
                category=Category.HTTPS_TLS,
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_component=f"TLS Certificate ({target.hostname}:{tls_port})",
                evidence=sanitize_evidence(verify_error),
                expected_behavior="Certificate chains to a trusted CA, is within validity dates, and matches the hostname.",
                observed_behavior=f"Certificate verification failed: {sanitize_evidence(verify_error)}",
                explanation_id="tls_cert_validity",
                short_summary="The TLS certificate failed trust chain, expiry, or hostname verification.",
                recommended_remediation="Install a valid CA-signed certificate with the full intermediate chain covering the exact domain.",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname} -verify_return_error",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )
        return findings

    cert = verified_info["cert"]
    tls_version = verified_info.get("version") or "Unknown"
    cipher = verified_info.get("cipher")
    cipher_str = f"{cipher[0]} ({cipher[2]} bits)" if cipher and len(cipher) >= 3 else "Unknown"

    issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
    subject_parts = dict(x[0] for x in cert.get("subject", ()) if x)
    issuer_name = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
    subject_cn = subject_parts.get("commonName") or target.hostname
    san_list = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    findings.append(
        Finding(
            id="tls_cert_validity",
            name="TLS Certificate Validity & Hostname Match",
            category=Category.HTTPS_TLS,
            status=FindingStatus.PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component=f"TLS Certificate ({target.hostname}:{tls_port})",
            evidence=f"Subject CN: {subject_cn} | Issuer: {issuer_name} | SANs: {', '.join(san_list[:5]) or 'N/A'} | Chain verified against system CA store.",
            expected_behavior="Certificate is trusted, valid, and matches the target hostname.",
            observed_behavior="TLS certificate passed CA trust chain and hostname verification.",
            explanation_id="tls_cert_validity",
            short_summary=f"Valid TLS certificate issued by {issuer_name} matching {target.hostname}.",
            recommended_remediation="Monitor certificate renewal automation so trust remains uninterrupted.",
            verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname}",
            layer="Connection",
            scanner_module=mod,
        )
    )

    # 2. Certificate expiry
    not_after_raw = cert.get("notAfter")
    if not_after_raw:
        try:
            expiry_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry_dt - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append(
                    Finding(
                        id="tls_cert_expiry",
                        name="TLS Certificate Expiration",
                        category=Category.HTTPS_TLS,
                        status=FindingStatus.FAIL,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        affected_component="TLS Certificate Validity Window",
                        evidence=f"notAfter={not_after_raw} ({days_left} days remaining)",
                        expected_behavior="Certificate expiration date is well in the future (> 30 days).",
                        observed_behavior=f"Certificate expired {abs(days_left)} day(s) ago.",
                        explanation_id="tls_cert_expiry",
                        short_summary="The TLS certificate has expired.",
                        recommended_remediation="Renew and deploy a new TLS certificate immediately.",
                        verification_instructions=f"Run: echo | openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname} 2>/dev/null | openssl x509 -noout -dates",
                        layer="Connection",
                        scanner_module=mod,
                        remediation_priority="Immediate",
                    )
                )
            elif days_left < 30:
                findings.append(
                    Finding(
                        id="tls_cert_expiry",
                        name="TLS Certificate Expiration",
                        category=Category.HTTPS_TLS,
                        status=FindingStatus.WARNING,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        affected_component="TLS Certificate Validity Window",
                        evidence=f"notAfter={not_after_raw} ({days_left} days remaining)",
                        expected_behavior="Certificate has at least 30 days before expiration.",
                        observed_behavior=f"Certificate expires in {days_left} days.",
                        explanation_id="tls_cert_expiry",
                        short_summary=f"The TLS certificate expires soon ({days_left} days remaining).",
                        recommended_remediation="Renew the TLS certificate soon and verify automated renewal (e.g., ACME/Certbot).",
                        verification_instructions=f"Run: echo | openssl s_client -connect {target.hostname}:{tls_port} -servername {target.hostname} 2>/dev/null | openssl x509 -noout -dates",
                        layer="Connection",
                        scanner_module=mod,
                        remediation_priority="Medium Priority",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="tls_cert_expiry",
                        name="TLS Certificate Expiration",
                        category=Category.HTTPS_TLS,
                        status=FindingStatus.PASS,
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        affected_component="TLS Certificate Validity Window",
                        evidence=f"notAfter={not_after_raw} ({days_left} days remaining)",
                        expected_behavior="Certificate is valid and not close to expiration.",
                        observed_behavior=f"Certificate is valid for {days_left} more days.",
                        explanation_id="tls_cert_expiry",
                        short_summary=f"TLS certificate is current ({days_left} days until expiry).",
                        recommended_remediation="Keep automated renewal active.",
                        verification_instructions=f"Run: echo | openssl s_client -connect {target.hostname}:{tls_port} 2>/dev/null | openssl x509 -noout -dates",
                        layer="Connection",
                        scanner_module=mod,
                    )
                )
        except ValueError:
            pass

    # 3. Negotiated TLS Protocol & Legacy TLS Probe (accurately reported)
    tls10 = _probe_legacy_tls(pinned_ip, target.hostname, tls_port, ssl.TLSVersion.TLSv1)
    tls11 = _probe_legacy_tls(pinned_ip, target.hostname, tls_port, ssl.TLSVersion.TLSv1_1)
    legacy_accepted = [ver for ver, res in [("TLS 1.0", tls10), ("TLS 1.1", tls11)] if res == "ACCEPTED"]

    if legacy_accepted:
        findings.append(
            Finding(
                id="tls_protocol_version",
                name="TLS Protocol Version Support",
                category=Category.HTTPS_TLS,
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_component="TLS Protocol Negotiation",
                evidence=f"Default negotiated: {tls_version} ({cipher_str}) | Legacy protocols accepted: {', '.join(legacy_accepted)}",
                expected_behavior="Only TLS 1.2 and TLS 1.3 should be accepted; TLS 1.0 and 1.1 must be disabled.",
                observed_behavior=f"Server accepted deprecated protocol(s): {', '.join(legacy_accepted)}.",
                explanation_id="tls_protocol_version",
                short_summary=f"Deprecated TLS protocol(s) ({', '.join(legacy_accepted)}) are still enabled on this server.",
                recommended_remediation="Disable TLS 1.0 and TLS 1.1 in your web server or load balancer TLS policy; allow only TLS 1.2 and TLS 1.3.",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -tls1_1",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="High Priority",
            )
        )
    elif tls_version in {"TLSv1.2", "TLSv1.3"}:
        probe_note = f"TLS 1.0 probe: {tls10}, TLS 1.1 probe: {tls11}"
        findings.append(
            Finding(
                id="tls_protocol_version",
                name="TLS Protocol Version Support",
                category=Category.HTTPS_TLS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="TLS Protocol Negotiation",
                evidence=f"Negotiated: {tls_version} | Cipher: {cipher_str} | {probe_note}",
                expected_behavior="Modern TLS 1.2 or TLS 1.3 negotiated; legacy TLS 1.0/1.1 disabled.",
                observed_behavior=f"Server negotiated {tls_version} with {cipher_str}.",
                explanation_id="tls_protocol_version",
                short_summary=f"Server negotiated modern {tls_version} ({cipher_str}).",
                recommended_remediation="Prefer TLS 1.3 with AEAD cipher suites (AES-GCM / ChaCha20-Poly1305).",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port} -tls1_3",
                layer="Connection",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="tls_protocol_version",
                name="TLS Protocol Version Support",
                category=Category.HTTPS_TLS,
                status=FindingStatus.WARNING,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_component="TLS Protocol Negotiation",
                evidence=f"Negotiated: {tls_version} | Cipher: {cipher_str}",
                expected_behavior="Modern TLS 1.2 or TLS 1.3 negotiated.",
                observed_behavior=f"Server negotiated {tls_version}.",
                explanation_id="tls_protocol_version",
                short_summary=f"Negotiated TLS protocol was {tls_version}; verify only TLS 1.2+ is enabled.",
                recommended_remediation="Enforce TLS 1.2 minimum (ideally TLS 1.3) in server configuration.",
                verification_instructions=f"Run: openssl s_client -connect {target.hostname}:{tls_port}",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )

    return findings
