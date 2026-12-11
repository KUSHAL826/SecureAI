"""Module 4: CORS Security — checks CORS headers, wildcard usage, and safe origin-reflection behavior."""

from __future__ import annotations

from config.constants import Category, Confidence, FindingStatus, ScanMode, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def run_cors_scan(context: ScanContext) -> list[Finding]:
    """Inspect CORS headers and (in Safe Active / Advanced modes) OPTIONS preflight & origin reflection."""
    resp = context.baseline_https or context.primary_response
    mod = "cors_scanner"
    if resp is None:
        return [
            Finding(
                id="cors_policy",
                name="CORS Policy Configuration",
                category=Category.CORS,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="CORS Headers",
                evidence="No baseline HTTP response available.",
                expected_behavior="Explicit, least-privilege CORS origin policy.",
                observed_behavior="Response unavailable.",
                explanation_id="cors_policy",
                short_summary="CORS could not be evaluated because the target did not respond.",
                recommended_remediation="Verify target availability.",
                verification_instructions="Run: curl -sI -H 'Origin: https://example.com' <url>",
                layer="API",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    acao = resp.headers.get("access-control-allow-origin", "")
    acac = resp.headers.get("access-control-allow-credentials", "").lower()
    acam = resp.headers.get("access-control-allow-methods", "")
    acah = resp.headers.get("access-control-allow-headers", "")

    # In Safe Active or Advanced modes, run safe probe with external test Origin and OPTIONS preflight
    probe_acao = ""
    probe_acac = ""
    preflight_info = ""
    test_origin = "https://securescan-origin-check.example"

    if context.config.mode in (ScanMode.SAFE_ACTIVE, ScanMode.AUTHORIZED_ADVANCED):
        try:
            probe = context.http_client.request(
                "GET",
                resp.final_url,
                headers={"Origin": test_origin},
                follow_redirects=False,
                read_body=False,
            )
            probe_acao = probe.headers.get("access-control-allow-origin", "")
            probe_acac = probe.headers.get("access-control-allow-credentials", "").lower()
        except Exception as exc:
            context.errors.append(f"CORS GET Origin probe warning: {exc}")

        try:
            preflight = context.http_client.request(
                "OPTIONS",
                resp.final_url,
                headers={
                    "Origin": test_origin,
                    "Access-Control-Request-Method": "GET",
                },
                follow_redirects=False,
                read_body=False,
            )
            preflight_info = (
                f"OPTIONS -> HTTP {preflight.status_code} | "
                f"ACAO={preflight.headers.get('access-control-allow-origin', 'unset')} | "
                f"ACAC={preflight.headers.get('access-control-allow-credentials', 'unset')} | "
                f"ACAM={preflight.headers.get('access-control-allow-methods', 'unset')} | "
                f"ACAH={preflight.headers.get('access-control-allow-headers', 'unset')}"
            )
        except Exception as exc:
            context.errors.append(f"CORS OPTIONS preflight check warning: {exc}")

    effective_acao = probe_acao or acao
    effective_acac = probe_acac or acac

    evidence_parts = [
        f"Baseline ACAO: {sanitize_evidence(acao) or 'unset'}",
        f"Baseline ACAC: {sanitize_evidence(acac) or 'unset'}",
    ]
    if acam:
        evidence_parts.append(f"ACAM: {sanitize_evidence(acam)}")
    if acah:
        evidence_parts.append(f"ACAH: {sanitize_evidence(acah)}")
    if probe_acao:
        evidence_parts.append(f"Test Origin ({test_origin}) -> ACAO: {sanitize_evidence(probe_acao)}, ACAC: {probe_acac or 'unset'}")
    if preflight_info:
        evidence_parts.append(sanitize_evidence(preflight_info, 300))
    evidence_str = " | ".join(evidence_parts)

    # Evaluate arbitrary origin reflection
    if probe_acao == test_origin and effective_acac == "true":
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Arbitrary Origin Reflection with Credentials",
                category=Category.CORS,
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_component="Access-Control-Allow-Origin / Credentials",
                evidence=evidence_str,
                expected_behavior="Allow only trusted origins via an explicit allowlist, never reflecting arbitrary Origins with credentials.",
                observed_behavior=f"Server reflected arbitrary Origin '{test_origin}' and set Access-Control-Allow-Credentials: true.",
                explanation_id="cors_policy",
                short_summary="The server reflects arbitrary Origin headers while allowing credentials, risking cross-origin data theft.",
                recommended_remediation="Validate the Origin header against an exact allowlist of trusted origins before echoing ACAO.",
                verification_instructions=f"Run: curl -sI -H 'Origin: {test_origin}' {resp.final_url}",
                layer="API",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )
    elif probe_acao == test_origin:
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Arbitrary Origin Reflection",
                category=Category.CORS,
                status=FindingStatus.WARNING,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="Access-Control-Allow-Origin",
                evidence=evidence_str,
                expected_behavior="Restrict ACAO to an explicit allowlist of trusted origins.",
                observed_behavior=f"Server reflected arbitrary Origin '{test_origin}' (without Allow-Credentials: true).",
                explanation_id="cors_policy",
                short_summary="Server dynamically reflects arbitrary Origin values; safe only for intentionally public unauthenticated data.",
                recommended_remediation="Replace dynamic Origin reflection with an explicit allowlist of trusted origins.",
                verification_instructions=f"Run: curl -sI -H 'Origin: {test_origin}' {resp.final_url}",
                layer="API",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    elif effective_acao == "*" and effective_acac == "true":
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Misconfiguration (Wildcard with Credentials)",
                category=Category.CORS,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="Access-Control-Allow-Origin",
                evidence=evidence_str,
                expected_behavior="Never pair Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
                observed_behavior="Server returns ACAO: * alongside ACAC: true (invalid per CORS spec and indicates misconfiguration).",
                explanation_id="cors_policy",
                short_summary="CORS policy combines wildcard '*' with Allow-Credentials: true.",
                recommended_remediation="Remove Allow-Credentials: true for public endpoints or use a strict origin allowlist.",
                verification_instructions=f"Run: curl -sI {resp.final_url} | grep -i access-control",
                layer="API",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    elif effective_acao == "*":
        # Per prompt: "A wildcard alone must not automatically be classified as a confirmed vulnerability."
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Wildcard Origin Policy",
                category=Category.CORS,
                status=FindingStatus.WARNING,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Access-Control-Allow-Origin",
                evidence=evidence_str,
                expected_behavior="Use wildcard '*' only for intentionally public, unauthenticated resources.",
                observed_behavior="Access-Control-Allow-Origin is '*' without Allow-Credentials: true.",
                explanation_id="cors_policy",
                short_summary="Wildcard CORS ('*') is enabled. This is safe for public assets/APIs, but verify no private data relies on it.",
                recommended_remediation="Confirm this endpoint only serves public non-sensitive content; otherwise restrict to trusted origins.",
                verification_instructions=f"Run: curl -sI {resp.final_url} | grep -i access-control",
                layer="API",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    elif effective_acao:
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Policy Configuration",
                category=Category.CORS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Access-Control-Allow-Origin",
                evidence=evidence_str,
                expected_behavior="Explicit trusted origin configured in ACAO.",
                observed_behavior=f"CORS restricts access to explicit origin: {sanitize_evidence(effective_acao)}.",
                explanation_id="cors_policy",
                short_summary=f"CORS specifies an explicit allowed origin ({sanitize_evidence(effective_acao)}).",
                recommended_remediation="Ensure every origin on your allowlist is strictly validated with exact matching.",
                verification_instructions=f"Run: curl -sI -H 'Origin: {test_origin}' {resp.final_url}",
                layer="API",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="cors_policy",
                name="CORS Policy Configuration",
                category=Category.CORS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="CORS Headers",
                evidence=evidence_str,
                expected_behavior="Browsers block cross-origin reads by default when CORS headers are absent.",
                observed_behavior="No permissive Access-Control-Allow-Origin headers observed; Same-Origin Policy applies.",
                explanation_id="cors_policy",
                short_summary="No permissive CORS headers are advertised; browser Same-Origin Policy blocks cross-origin reads.",
                recommended_remediation="If cross-origin access is needed later, add an explicit origin allowlist.",
                verification_instructions=f"Run: curl -sI -H 'Origin: {test_origin}' {resp.final_url}",
                layer="API",
                scanner_module=mod,
            )
        )

    return findings
