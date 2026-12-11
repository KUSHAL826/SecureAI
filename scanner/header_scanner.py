"""Module 2: HTTP Security Headers evaluation (presence AND policy strength)."""

from __future__ import annotations

import re

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def _eval_csp(headers: dict[str, str]) -> Finding:
    csp = headers.get("content-security-policy", "")
    csp_ro = headers.get("content-security-policy-report-only", "")
    mod = "header_scanner"

    if not csp:
        note = f" (Report-Only header observed: {sanitize_evidence(csp_ro, 160)})" if csp_ro else ""
        return Finding(
            id="hdr_csp",
            name="Content-Security-Policy (CSP)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Content-Security-Policy",
            evidence=f"Content-Security-Policy header was not present in the response.{note}",
            expected_behavior="A restrictive Content-Security-Policy header limiting script, object, and framing sources.",
            observed_behavior="Content-Security-Policy header is absent" + (" (only Report-Only is set)." if csp_ro else "."),
            explanation_id="hdr_csp",
            short_summary="No enforcing Content-Security-Policy header was observed, reducing defense-in-depth against XSS.",
            recommended_remediation="Define a Content-Security-Policy header starting with default-src 'self' and strict script-src rules.",
            verification_instructions="Inspect response headers in DevTools Network tab or run: curl -sI <url> | grep -i content-security-policy",
            layer="Browser",
            scanner_module=mod,
            remediation_priority="High Priority",
        )

    lower = csp.lower()
    weaknesses: list[str] = []
    advisories: list[str] = []
    if "'unsafe-inline'" in lower:
        weaknesses.append("allows 'unsafe-inline'")
    if "'unsafe-eval'" in lower:
        weaknesses.append("allows 'unsafe-eval'")
    if re.search(r"(?:^|\s|\;)(?:default-src|script-src)[^;]*\s\*(\s|;|$)", lower):
        weaknesses.append("uses wildcard '*' in script-src or default-src")
    if re.search(r"(?:^|\s|\;)script-src[^;]*(?:data:|blob:)", lower):
        weaknesses.append("permits 'data:' or 'blob:' in script-src")
    if "http:" in lower:
        weaknesses.append("permits unencrypted 'http:' sources")
    if "default-src" not in lower and "script-src" not in lower:
        weaknesses.append("omits both default-src and script-src")

    # Deep CSP directives checked by senior AppSec engineers
    if "object-src" not in lower and "default-src 'none'" not in lower:
        advisories.append("missing object-src 'none'")
    if "base-uri" not in lower:
        advisories.append("missing base-uri")
    if "frame-ancestors" not in lower:
        advisories.append("missing frame-ancestors")
    if "form-action" not in lower:
        advisories.append("missing form-action")

    if weaknesses:
        detail = ", ".join(weaknesses)
        if advisories:
            detail += f"; hardening gaps: {', '.join(advisories)}"
        return Finding(
            id="hdr_csp",
            name="Content-Security-Policy (CSP)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.WARNING,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Content-Security-Policy",
            evidence=f"Content-Security-Policy: {sanitize_evidence(csp, 350)}",
            expected_behavior="Strict CSP without 'unsafe-inline', 'unsafe-eval', wildcards, or data:/http: script sources, and defining object-src 'none', base-uri, frame-ancestors, and form-action.",
            observed_behavior="CSP is present but weakened because it " + detail + ".",
            explanation_id="hdr_csp",
            short_summary=f"Content-Security-Policy is present but weakened ({', '.join(weaknesses)}).",
            recommended_remediation="Replace 'unsafe-inline' with nonces/hashes, remove wildcards/data: in script-src, and enforce object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'.",
            verification_instructions="Verify updated Content-Security-Policy header via curl -I and browser DevTools.",
            layer="Browser",
            scanner_module=mod,
            remediation_priority="Medium Priority",
        )

    if advisories:
        return Finding(
            id="hdr_csp",
            name="Content-Security-Policy (CSP) Hardening Directives",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.WARNING,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Content-Security-Policy",
            evidence=f"Content-Security-Policy: {sanitize_evidence(csp, 350)} | Missing directives: {', '.join(advisories)}",
            expected_behavior="Complete CSP including object-src 'none', base-uri 'self', frame-ancestors, and form-action.",
            observed_behavior=f"Base CSP avoids unsafe-inline/eval, but lacks: {', '.join(advisories)}.",
            explanation_id="hdr_csp",
            short_summary=f"CSP is active, but missing hardening directives ({', '.join(advisories)}).",
            recommended_remediation="Add object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self' to close base-tag, plugin, and form-hijack vectors.",
            verification_instructions="Inspect Content-Security-Policy via curl -sI <url>.",
            layer="Browser",
            scanner_module=mod,
            remediation_priority="Recommended Improvements",
        )

    return Finding(
        id="hdr_csp",
        name="Content-Security-Policy (CSP)",
        category=Category.SECURITY_HEADERS,
        status=FindingStatus.PASS,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        affected_component="HTTP Response Header: Content-Security-Policy",
        evidence=f"Content-Security-Policy: {sanitize_evidence(csp, 350)}",
        expected_behavior="Enforcing CSP header without broad unsafe directives.",
        observed_behavior="CSP is present and avoids common unsafe-inline / unsafe-eval / wildcard pitfalls.",
        explanation_id="hdr_csp",
        short_summary="A restrictive Content-Security-Policy header is configured.",
        recommended_remediation="Continue testing CSP violations with report-to/report-uri.",
        verification_instructions="Check response headers with curl -sI <url>.",
        layer="Browser",
        scanner_module=mod,
    )


def _eval_hsts(headers: dict[str, str], is_https: bool) -> Finding:
    hsts = headers.get("strict-transport-security", "")
    mod = "header_scanner"

    if not is_https:
        return Finding(
            id="hdr_hsts",
            name="Strict-Transport-Security (HSTS)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.NOT_APPLICABLE,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Strict-Transport-Security",
            evidence="Target did not respond over HTTPS; browsers ignore HSTS over plain HTTP.",
            expected_behavior="HSTS header served over HTTPS responses.",
            observed_behavior="Cannot evaluate HSTS without an HTTPS response.",
            explanation_id="hdr_hsts",
            short_summary="HSTS only applies to HTTPS responses; HTTPS was unavailable.",
            recommended_remediation="Enable HTTPS first, then add Strict-Transport-Security.",
            verification_instructions="Run: curl -sI https://<host> | grep -i strict-transport-security",
            layer="Connection",
            scanner_module=mod,
        )

    if not hsts:
        return Finding(
            id="hdr_hsts",
            name="Strict-Transport-Security (HSTS)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Strict-Transport-Security",
            evidence="Strict-Transport-Security header not present on HTTPS response.",
            expected_behavior="Strict-Transport-Security: max-age=31536000; includeSubDomains",
            observed_behavior="HSTS header is missing.",
            explanation_id="hdr_hsts",
            short_summary="HSTS is missing, allowing initial plain-HTTP requests before redirect.",
            recommended_remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
            verification_instructions="Run: curl -sI https://<host> | grep -i strict-transport-security",
            layer="Connection",
            scanner_module=mod,
            remediation_priority="High Priority",
        )

    match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age == 0:
        return Finding(
            id="hdr_hsts",
            name="Strict-Transport-Security (HSTS)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.FAIL,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Strict-Transport-Security",
            evidence=f"Strict-Transport-Security: {sanitize_evidence(hsts)}",
            expected_behavior="HSTS max-age of at least 15,768,000 seconds (6 months) or 31,536,000 seconds (1 year).",
            observed_behavior="HSTS max-age is 0 or missing, which disables HSTS caching.",
            explanation_id="hdr_hsts",
            short_summary="HSTS header has max-age=0 or invalid max-age, effectively disabling protection.",
            recommended_remediation="Set max-age=31536000; includeSubDomains once HTTPS is confirmed across subdomains.",
            verification_instructions="Run: curl -sI https://<host> | grep -i strict-transport-security",
            layer="Connection",
            scanner_module=mod,
            remediation_priority="Medium Priority",
        )

    if max_age < 15768000:
        return Finding(
            id="hdr_hsts",
            name="Strict-Transport-Security (HSTS)",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.WARNING,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Strict-Transport-Security",
            evidence=f"Strict-Transport-Security: {sanitize_evidence(hsts)}",
            expected_behavior="HSTS max-age >= 15,768,000 seconds (recommended 31,536,000).",
            observed_behavior=f"HSTS is configured with short max-age={max_age}s.",
            explanation_id="hdr_hsts",
            short_summary=f"HSTS is enabled but max-age ({max_age}s) is shorter than 6 months.",
            recommended_remediation="Increase HSTS max-age to 31536000 (1 year) and add includeSubDomains if appropriate.",
            verification_instructions="Run: curl -sI https://<host> | grep -i strict-transport-security",
            layer="Connection",
            scanner_module=mod,
            remediation_priority="Recommended Improvements",
        )

    return Finding(
        id="hdr_hsts",
        name="Strict-Transport-Security (HSTS)",
        category=Category.SECURITY_HEADERS,
        status=FindingStatus.PASS,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        affected_component="HTTP Response Header: Strict-Transport-Security",
        evidence=f"Strict-Transport-Security: {sanitize_evidence(hsts)}",
        expected_behavior="HSTS max-age >= 15,768,000 seconds.",
        observed_behavior=f"HSTS is properly configured (max-age={max_age}s).",
        explanation_id="hdr_hsts",
        short_summary="HSTS is strongly configured to enforce HTTPS in browsers.",
        recommended_remediation="Consider HSTS preloading if all subdomains support HTTPS permanently.",
        verification_instructions="Run: curl -sI https://<host> | grep -i strict-transport-security",
        layer="Connection",
        scanner_module=mod,
    )


def run_header_scan(context: ScanContext) -> list[Finding]:
    """Evaluate all key HTTP security headers and their policy configurations."""
    resp = context.baseline_https or context.primary_response
    mod = "header_scanner"
    if resp is None:
        return [
            Finding(
                id="hdr_unavailable",
                name="HTTP Security Headers",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP Response Headers",
                evidence="No HTTP response received to inspect headers.",
                expected_behavior="HTTP response containing security headers.",
                observed_behavior="Target failed to return an HTTP response.",
                explanation_id="hdr_csp",
                short_summary="Security headers could not be checked because no HTTP response was received.",
                recommended_remediation="Ensure the target website is reachable.",
                verification_instructions="Run: curl -I <url>",
                layer="Browser",
                scanner_module=mod,
            )
        ]

    headers = resp.headers
    is_https = resp.final_url.startswith("https://")
    findings: list[Finding] = [
        _eval_csp(headers),
        _eval_hsts(headers, is_https),
    ]

    # CSP Report-Only (informational visibility)
    csp_ro = headers.get("content-security-policy-report-only", "")
    findings.append(
        Finding(
            id="hdr_csp_report_only",
            name="Content-Security-Policy-Report-Only",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.PASS if csp_ro else FindingStatus.NOT_APPLICABLE,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Content-Security-Policy-Report-Only",
            evidence=f"Header value: {sanitize_evidence(csp_ro)}" if csp_ro else "Not configured (optional when enforcing CSP is active).",
            expected_behavior="Optional monitoring header used while testing new CSP directives.",
            observed_behavior="Present." if csp_ro else "Not present.",
            explanation_id="hdr_csp_report_only",
            short_summary="CSP Report-Only header is " + ("active for policy monitoring." if csp_ro else "not set (optional)."),
            recommended_remediation="Use Report-Only when rolling out stricter CSP rules without breaking functionality.",
            verification_instructions="Check response headers with curl -sI <url>.",
            layer="Browser",
            scanner_module=mod,
        )
    )

    # X-Frame-Options (also consider CSP frame-ancestors)
    xfo = headers.get("x-frame-options", "")
    csp = headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if xfo.upper() in {"DENY", "SAMEORIGIN"}:
        findings.append(
            Finding(
                id="hdr_xfo",
                name="Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: X-Frame-Options",
                evidence=f"X-Frame-Options: {sanitize_evidence(xfo)}" + (f" | CSP frame-ancestors also present" if has_frame_ancestors else ""),
                expected_behavior="X-Frame-Options set to DENY or SAMEORIGIN, and/or CSP frame-ancestors configured.",
                observed_behavior=f"X-Frame-Options is {sanitize_evidence(xfo)}.",
                explanation_id="hdr_xfo",
                short_summary="Clickjacking protection is properly configured via X-Frame-Options.",
                recommended_remediation="Ensure CSP frame-ancestors is also set for modern browsers.",
                verification_instructions="Run: curl -sI <url> | grep -i x-frame-options",
                layer="Browser",
                scanner_module=mod,
            )
        )
    elif has_frame_ancestors and "'*'" not in csp and " * " not in csp:
        findings.append(
            Finding(
                id="hdr_xfo",
                name="Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="CSP frame-ancestors",
                evidence=f"CSP includes frame-ancestors directive; X-Frame-Options={sanitize_evidence(xfo) or 'absent'}.",
                expected_behavior="Clickjacking protection via CSP frame-ancestors or X-Frame-Options.",
                observed_behavior="CSP frame-ancestors restricts framing.",
                explanation_id="hdr_xfo",
                short_summary="Framing is restricted via modern CSP frame-ancestors.",
                recommended_remediation="Optionally add X-Frame-Options: SAMEORIGIN for legacy browser support.",
                verification_instructions="Inspect Content-Security-Policy header via curl -sI <url>.",
                layer="Browser",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="hdr_xfo",
                name="Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.FAIL if not xfo else FindingStatus.WARNING,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: X-Frame-Options",
                evidence=f"X-Frame-Options: {sanitize_evidence(xfo) or 'missing'} | CSP frame-ancestors: {'present' if has_frame_ancestors else 'missing'}",
                expected_behavior="X-Frame-Options: DENY or SAMEORIGIN and CSP frame-ancestors 'self' or 'none'.",
                observed_behavior="Neither valid X-Frame-Options nor restrictive CSP frame-ancestors was observed.",
                explanation_id="hdr_xfo",
                short_summary="No clickjacking framing protection (X-Frame-Options or CSP frame-ancestors) was detected.",
                recommended_remediation="Add X-Frame-Options: SAMEORIGIN (or DENY) and CSP frame-ancestors 'self'.",
                verification_instructions="Run: curl -sI <url> | grep -i x-frame-options",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )

    # X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "")
    if xcto.strip().lower() == "nosniff":
        findings.append(
            Finding(
                id="hdr_xcto",
                name="X-Content-Type-Options",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: X-Content-Type-Options",
                evidence=f"X-Content-Type-Options: {sanitize_evidence(xcto)}",
                expected_behavior="X-Content-Type-Options: nosniff",
                observed_behavior="Header is set to nosniff.",
                explanation_id="hdr_xcto",
                short_summary="MIME-type sniffing is disabled via X-Content-Type-Options: nosniff.",
                recommended_remediation="Keep nosniff enabled on all responses.",
                verification_instructions="Run: curl -sI <url> | grep -i x-content-type-options",
                layer="Browser",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="hdr_xcto",
                name="X-Content-Type-Options",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.FAIL,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: X-Content-Type-Options",
                evidence=f"X-Content-Type-Options: {sanitize_evidence(xcto) or 'missing'}",
                expected_behavior="X-Content-Type-Options: nosniff",
                observed_behavior="Header is missing or not set to nosniff.",
                explanation_id="hdr_xcto",
                short_summary="X-Content-Type-Options: nosniff is missing, allowing browsers to guess MIME types.",
                recommended_remediation="Set X-Content-Type-Options: nosniff on all HTTP responses.",
                verification_instructions="Run: curl -sI <url> | grep -i x-content-type-options",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )

    # Referrer-Policy
    rp = headers.get("referrer-policy", "").strip().lower()
    strong_rp = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "no-referrer-when-downgrade",
    }
    if not rp:
        findings.append(
            Finding(
                id="hdr_referrer_policy",
                name="Referrer-Policy",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: Referrer-Policy",
                evidence="Referrer-Policy header not observed.",
                expected_behavior="Referrer-Policy set (e.g., strict-origin-when-cross-origin or no-referrer).",
                observed_behavior="Header absent; browser default applies.",
                explanation_id="hdr_referrer_policy",
                short_summary="Referrer-Policy is not explicitly configured.",
                recommended_remediation="Add Referrer-Policy: strict-origin-when-cross-origin.",
                verification_instructions="Run: curl -sI <url> | grep -i referrer-policy",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    elif rp == "unsafe-url":
        findings.append(
            Finding(
                id="hdr_referrer_policy",
                name="Referrer-Policy",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: Referrer-Policy",
                evidence=f"Referrer-Policy: {sanitize_evidence(rp)}",
                expected_behavior="Restrictive Referrer-Policy preventing full URL leakage across origins.",
                observed_behavior="Referrer-Policy is set to unsafe-url, leaking full URLs and query strings to third parties.",
                explanation_id="hdr_referrer_policy",
                short_summary="Referrer-Policy is set to unsafe-url, leaking full URLs to external sites.",
                recommended_remediation="Change Referrer-Policy to strict-origin-when-cross-origin or no-referrer.",
                verification_instructions="Run: curl -sI <url> | grep -i referrer-policy",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        is_strong = any(p in rp for p in strong_rp)
        findings.append(
            Finding(
                id="hdr_referrer_policy",
                name="Referrer-Policy",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS if is_strong else FindingStatus.WARNING,
                severity=Severity.INFO if is_strong else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Header: Referrer-Policy",
                evidence=f"Referrer-Policy: {sanitize_evidence(rp)}",
                expected_behavior="Privacy-preserving Referrer-Policy.",
                observed_behavior=f"Referrer-Policy is set to {sanitize_evidence(rp)}.",
                explanation_id="hdr_referrer_policy",
                short_summary=f"Referrer-Policy is configured ({sanitize_evidence(rp)}).",
                recommended_remediation="Prefer strict-origin-when-cross-origin or no-referrer.",
                verification_instructions="Run: curl -sI <url> | grep -i referrer-policy",
                layer="Browser",
                scanner_module=mod,
            )
        )

    # Permissions-Policy
    pp = headers.get("permissions-policy", "")
    findings.append(
        Finding(
            id="hdr_permissions_policy",
            name="Permissions-Policy",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.PASS if pp else FindingStatus.WARNING,
            severity=Severity.INFO if pp else Severity.LOW,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: Permissions-Policy",
            evidence=f"Permissions-Policy: {sanitize_evidence(pp)}" if pp else "Permissions-Policy header not present.",
            expected_behavior="Permissions-Policy restricts unused powerful browser APIs (camera, microphone, geolocation).",
            observed_behavior="Permissions-Policy is configured." if pp else "Permissions-Policy header is absent.",
            explanation_id="hdr_permissions_policy",
            short_summary="Permissions-Policy is " + ("present to restrict sensitive browser features." if pp else "not configured (hardening recommendation)."),
            recommended_remediation="Add Permissions-Policy: geolocation=(), microphone=(), camera=() as appropriate.",
            verification_instructions="Run: curl -sI <url> | grep -i permissions-policy",
            layer="Browser",
            scanner_module=mod,
            remediation_priority=None if pp else "Recommended Improvements",
        )
    )

    # Cross-Origin Isolation headers: COOP, CORP, COEP
    for header_key, fid, fname, expl_id in [
        ("cross-origin-opener-policy", "hdr_coop", "Cross-Origin-Opener-Policy (COOP)", "hdr_coop"),
        ("cross-origin-resource-policy", "hdr_corp", "Cross-Origin-Resource-Policy (CORP)", "hdr_corp"),
        ("cross-origin-embedder-policy", "hdr_coep", "Cross-Origin-Embedder-Policy (COEP)", "hdr_coep"),
    ]:
        val = headers.get(header_key, "")
        findings.append(
            Finding(
                id=fid,
                name=fname,
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS if val else FindingStatus.WARNING,
                severity=Severity.INFO if val else Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component=f"HTTP Response Header: {fname}",
                evidence=f"{header_key}: {sanitize_evidence(val)}" if val else f"{header_key} header not present.",
                expected_behavior=f"{fname} configured when cross-origin isolation is desired.",
                observed_behavior=f"{fname} is set to '{sanitize_evidence(val)}'." if val else f"{fname} header is not set.",
                explanation_id=expl_id,
                short_summary=f"{fname} is " + ("configured." if val else "not configured (recommended cross-origin hardening)."),
                recommended_remediation=f"Evaluate adding {fname} if compatible with third-party embeds and popups.",
                verification_instructions=f"Run: curl -sI <url> | grep -i {header_key}",
                layer="Browser",
                scanner_module=mod,
                remediation_priority=None if val else "Recommended Improvements",
            )
        )

    # X-Permitted-Cross-Domain-Policies
    xpcdp = headers.get("x-permitted-cross-domain-policies", "").strip().lower()
    findings.append(
        Finding(
            id="hdr_xpcdp",
            name="X-Permitted-Cross-Domain-Policies",
            category=Category.SECURITY_HEADERS,
            status=FindingStatus.PASS if xpcdp in {"none", "master-only"} else FindingStatus.WARNING,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component="HTTP Response Header: X-Permitted-Cross-Domain-Policies",
            evidence=f"X-Permitted-Cross-Domain-Policies: {sanitize_evidence(xpcdp) or 'missing'}",
            expected_behavior="X-Permitted-Cross-Domain-Policies: none",
            observed_behavior=f"Value is '{sanitize_evidence(xpcdp)}'." if xpcdp else "Header is absent (low informational hardening item).",
            explanation_id="hdr_xpcdp",
            short_summary="X-Permitted-Cross-Domain-Policies is " + ("restrictively configured." if xpcdp in {"none", "master-only"} else "not explicitly set to 'none'."),
            recommended_remediation="Set X-Permitted-Cross-Domain-Policies: none to restrict legacy PDF/Flash cross-domain policy loading.",
            verification_instructions="Run: curl -sI <url> | grep -i x-permitted-cross-domain-policies",
            layer="Browser",
            scanner_module=mod,
            remediation_priority=None if xpcdp in {"none", "master-only"} else "Recommended Improvements",
        )
    )

    return findings
