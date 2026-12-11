"""Module 8: HTTP Methods — safely inspects advertised methods via OPTIONS without destructive requests."""

from __future__ import annotations

from config.constants import Category, Confidence, FindingStatus, ScanMode, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_DANGEROUS_METHODS = {"TRACE", "TRACK", "CONNECT", "PUT", "DELETE"}


def run_methods_scan(context: ScanContext) -> list[Finding]:
    """Inspect advertised HTTP methods using safe OPTIONS requests."""
    resp = context.baseline_https or context.primary_response
    mod = "methods_scanner"
    if resp is None:
        return [
            Finding(
                id="http_methods",
                name="HTTP Methods Inspection",
                category=Category.HTTP_METHODS,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP OPTIONS / Allow Header",
                evidence="No baseline HTTP response available.",
                expected_behavior="Only necessary HTTP methods (e.g., GET, HEAD, POST, OPTIONS) are advertised.",
                observed_behavior="Response unavailable.",
                explanation_id="http_methods",
                short_summary="HTTP methods check could not run because the target did not respond.",
                recommended_remediation="Verify target reachability.",
                verification_instructions="Run: curl -i -X OPTIONS <url>",
                layer="Server",
                scanner_module=mod,
            )
        ]

    if context.config.mode == ScanMode.PASSIVE:
        return [
            Finding(
                id="http_methods",
                name="HTTP Methods Inspection",
                category=Category.HTTP_METHODS,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP OPTIONS / Allow Header",
                evidence="OPTIONS probe skipped in Passive Assessment mode.",
                expected_behavior="Only required HTTP methods are enabled and advertised.",
                observed_behavior="Not tested in Passive mode.",
                explanation_id="http_methods",
                short_summary="HTTP method inspection requires Safe Active or Authorized Advanced mode.",
                recommended_remediation="Run Safe Active Assessment to inspect the server's OPTIONS Allow header.",
                verification_instructions=f"Run: curl -i -X OPTIONS {resp.final_url}",
                layer="Server",
                scanner_module=mod,
            )
        ]

    try:
        opt_resp = context.http_client.request(
            "OPTIONS",
            resp.final_url,
            follow_redirects=False,
            read_body=False,
        )
    except Exception as exc:
        return [
            Finding(
                id="http_methods",
                name="HTTP Methods Inspection",
                category=Category.HTTP_METHODS,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP OPTIONS / Allow Header",
                evidence=sanitize_evidence(str(exc)),
                expected_behavior="Safe OPTIONS inspection completes.",
                observed_behavior="OPTIONS request failed.",
                explanation_id="http_methods",
                short_summary="Could not inspect HTTP methods due to a network error on OPTIONS.",
                recommended_remediation="Test OPTIONS manually using curl.",
                verification_instructions=f"Run: curl -i -X OPTIONS {resp.final_url}",
                layer="Server",
                scanner_module=mod,
            )
        ]

    allow_raw = opt_resp.headers.get("allow", "")
    acam_raw = opt_resp.headers.get("access-control-allow-methods", "")
    combined = {
        m.strip().upper()
        for src in (allow_raw, acam_raw)
        for m in src.split(",")
        if m.strip()
    }
    risky = sorted(combined & _DANGEROUS_METHODS)
    evidence = (
        f"OPTIONS {resp.final_url} -> HTTP {opt_resp.status_code} | "
        f"Allow: {sanitize_evidence(allow_raw) or 'not advertised'} | "
        f"Access-Control-Allow-Methods: {sanitize_evidence(acam_raw) or 'not set'}"
    )

    if "TRACE" in risky or "TRACK" in risky:
        return [
            Finding(
                id="http_methods",
                name="HTTP Methods Inspection",
                category=Category.HTTP_METHODS,
                status=FindingStatus.WARNING,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_component="HTTP OPTIONS / Allow Header",
                evidence=evidence,
                expected_behavior="TRACE/TRACK methods should be disabled.",
                observed_behavior=f"Server advertised potentially risky method(s): {', '.join(risky)}. (Note: advertised methods alone do not prove exploitability.)",
                explanation_id="http_methods",
                short_summary=f"Server advertised {', '.join(risky)} in OPTIONS response; TRACE/TRACK should generally be disabled.",
                recommended_remediation="Disable TRACE/TRACK in web server configuration (e.g., TraceEnable off in Apache) and restrict unused methods.",
                verification_instructions=f"Run: curl -i -X OPTIONS {resp.final_url}",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        ]

    if risky:
        return [
            Finding(
                id="http_methods",
                name="HTTP Methods Inspection",
                category=Category.HTTP_METHODS,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_component="HTTP OPTIONS / Allow Header",
                evidence=evidence,
                expected_behavior="Write/delete methods (PUT, DELETE) restricted to authorized API endpoints only.",
                observed_behavior=f"Advertised methods include: {', '.join(risky)}. Advertised methods alone do not prove unauthorized modification is possible.",
                explanation_id="http_methods",
                short_summary=f"Server advertised {', '.join(risky)}; verify these methods require strict authentication if intentionally used.",
                recommended_remediation="Confirm PUT/DELETE are protected by authentication and access control or disable them on static web roots.",
                verification_instructions=f"Run: curl -i -X OPTIONS {resp.final_url}",
                layer="API",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        ]

    return [
        Finding(
            id="http_methods",
            name="HTTP Methods Inspection",
            category=Category.HTTP_METHODS,
            status=FindingStatus.PASS,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component="HTTP OPTIONS / Allow Header",
            evidence=evidence,
            expected_behavior="No unnecessary or dangerous HTTP methods advertised.",
            observed_behavior="No risky methods (TRACE, TRACK, PUT, DELETE, CONNECT) advertised in OPTIONS response.",
            explanation_id="http_methods",
            short_summary="No risky HTTP methods were advertised in the server's OPTIONS response.",
            recommended_remediation="Keep unused HTTP methods disabled.",
            verification_instructions=f"Run: curl -i -X OPTIONS {resp.final_url}",
            layer="Server",
            scanner_module=mod,
        )
    ]
