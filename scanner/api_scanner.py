"""Module 9: API Security Indicators — inspects public API docs & configuration without claiming untested BOLA/BFLA."""

from __future__ import annotations

import json
from urllib.parse import urljoin

from config.constants import Category, Confidence, FindingStatus, SAFE_API_DOC_PATHS, ScanMode, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def run_api_scan(context: ScanContext) -> list[Finding]:
    """Assess discoverable public API documentation and observable API security posture indicators."""
    resp = context.baseline_https or context.primary_response
    mod = "api_scanner"
    if resp is None:
        return [
            Finding(
                id="api_inventory_docs",
                name="API Inventory & Public Documentation",
                category=Category.API_SECURITY,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="API Endpoints",
                evidence="No baseline HTTP response available.",
                expected_behavior="Internal/private API schemas are not publicly exposed unintentionally.",
                observed_behavior="Response unavailable.",
                explanation_id="api_security",
                short_summary="API security checks could not run because the target did not respond.",
                recommended_remediation="Verify target availability.",
                verification_instructions="Check /openapi.json and /swagger.json manually.",
                layer="API",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    base_origin = resp.final_url.split("?")[0].rstrip("/") + "/"

    if context.config.mode == ScanMode.PASSIVE:
        ctype = resp.headers.get("content-type", "").lower()
        is_json_api = "application/json" in ctype or "application/problem+json" in ctype
        findings.append(
            Finding(
                id="api_inventory_docs",
                name="API Inventory & Public Documentation",
                category=Category.API_SECURITY,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="API Endpoints & Docs",
                evidence=f"Baseline Content-Type: {ctype or 'unknown'} | Active API doc discovery skipped in Passive mode.",
                expected_behavior="Public API documentation is intentionally scoped and rate-limited.",
                observed_behavior="Active API endpoint checks not performed in Passive mode." + (" Target returned JSON." if is_json_api else ""),
                explanation_id="api_security",
                short_summary="API documentation and endpoint discovery require Safe Active or Authorized Advanced mode.",
                recommended_remediation="Run Safe Active Assessment to check for exposed OpenAPI/Swagger/GraphQL endpoints.",
                verification_instructions=f"Check {base_origin}openapi.json and {base_origin}docs",
                layer="API",
                scanner_module=mod,
            )
        )
        return findings

    discovered_docs: list[str] = []
    rate_limit_headers = [
        h for h in resp.headers
        if h in {"x-ratelimit-limit", "ratelimit-limit", "retry-after", "x-rate-limit-limit"}
    ]

    for path in SAFE_API_DOC_PATHS:
        target_url = urljoin(base_origin, path)
        try:
            probe = context.http_client.request(
                "GET",
                target_url,
                follow_redirects=False,
                max_bytes=16384,
            )
        except Exception:
            continue

        for h in probe.headers:
            if h in {"x-ratelimit-limit", "ratelimit-limit", "x-rate-limit-limit"} and h not in rate_limit_headers:
                rate_limit_headers.append(h)

        if probe.status_code != 200:
            continue

        ctype = probe.headers.get("content-type", "").lower()
        body = probe.body_text
        looks_like_spec = False
        if "json" in ctype or path.endswith(".json"):
            try:
                data = json.loads(body)
                if isinstance(data, dict) and any(k in data for k in ("openapi", "swagger", "paths", "info")):
                    looks_like_spec = True
            except Exception:
                pass
        elif "swagger" in body.lower() or "redoc" in body.lower() or "graphiql" in body.lower():
            looks_like_spec = True

        if looks_like_spec:
            discovered_docs.append(f"{path} (HTTP 200, {ctype or 'unknown'})")
            context.discovered_api_paths.append(path)

    if discovered_docs:
        findings.append(
            Finding(
                id="api_inventory_docs",
                name="API Inventory & Public Documentation Exposure",
                category=Category.API_SECURITY,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Public API Documentation Endpoints",
                evidence="Discovered API schema/docs: " + " | ".join(discovered_docs),
                expected_behavior="API docs are exposed only for intentionally public developer APIs; internal schemas require auth.",
                observed_behavior=f"Found {len(discovered_docs)} publicly accessible API documentation/schema endpoint(s).",
                explanation_id="api_security",
                short_summary="Public API schema or Swagger/GraphiQL documentation is accessible without authentication.",
                recommended_remediation="Confirm these API docs are meant to be public; otherwise restrict /openapi.json, /swagger, and /graphql IDE behind authentication.",
                verification_instructions=f"Run: curl -I {base_origin}openapi.json",
                layer="API",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="api_inventory_docs",
                name="API Inventory & Public Documentation Exposure",
                category=Category.API_SECURITY,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Public API Documentation Endpoints",
                evidence=f"Checked {len(SAFE_API_DOC_PATHS)} common API doc/schema paths; none publicly exposed.",
                expected_behavior="Unauthenticated Swagger/OpenAPI/GraphiQL endpoints are not unintentionally exposed.",
                observed_behavior="No exposed API schema endpoints detected.",
                explanation_id="api_security",
                short_summary="No unauthenticated OpenAPI, Swagger, or GraphiQL endpoints were discovered.",
                recommended_remediation="Maintain an internal API inventory and keep non-public schemas authenticated.",
                verification_instructions=f"Run: curl -I {base_origin}openapi.json",
            layer="API",
            scanner_module=mod,
            )
        )

    # Observable rate-limit header indicator (Unrestricted Resource Consumption indicator)
    if rate_limit_headers:
        findings.append(
            Finding(
                id="api_rate_limit_headers",
                name="API Rate-Limiting Header Indicators",
                category=Category.API_SECURITY,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTTP Rate-Limit Headers",
                evidence=f"Observed rate-limit header(s): {', '.join(rate_limit_headers)}",
                expected_behavior="APIs enforce and communicate rate limits to prevent abuse and resource exhaustion.",
                observed_behavior="Rate-limiting headers are present on responses.",
                explanation_id="api_rate_limit",
                short_summary="Rate-limiting response headers were observed.",
                recommended_remediation="Verify rate limits apply consistently per user/IP on sensitive endpoints.",
                verification_instructions="Inspect X-RateLimit-* / RateLimit-* headers on API responses.",
                layer="API",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="api_rate_limit_headers",
                name="API Rate-Limiting Header Indicators",
                category=Category.API_SECURITY,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP Rate-Limit Headers",
                evidence="No X-RateLimit-* or RateLimit-* headers observed (many WAFs enforce limits silently without headers).",
                expected_behavior="Endpoints enforce rate limits against abuse (OWASP API4: Unrestricted Resource Consumption).",
                observed_behavior="Rate limiting cannot be confirmed passively without sending high-volume traffic (not performed).",
                explanation_id="api_rate_limit",
                short_summary="Rate-limit headers were not observed; rate limiting cannot be confirmed without burst testing (which SecureScan AI safely avoids).",
                recommended_remediation="Verify WAF/API gateway rate-limiting rules exist on login, search, and resource-heavy endpoints.",
                verification_instructions="Review your API gateway or reverse-proxy rate-limiting configuration.",
                layer="API",
                scanner_module=mod,
            )
        )

    # Explicitly record that BOLA / BFLA / BOPLA require authorized multi-account tests
    if context.config.mode != ScanMode.AUTHORIZED_ADVANCED:
        findings.append(
            Finding(
                id="api_authz_indicators",
                name="API Authorization (BOLA / BFLA / BOPLA)",
                category=Category.API_SECURITY,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="API Authorization Controls",
                evidence="Authorized test accounts/endpoints were not configured.",
                expected_behavior="Every API object and function verifies caller ownership and role permissions.",
                observed_behavior="Object-level and function-level authorization were not tested without authorized credentials.",
                explanation_id="api_authz",
                short_summary="BOLA/BFLA/BOPLA checks are marked NOT_TESTED because they require Authorized Advanced mode with test accounts.",
                recommended_remediation="Use Authorized Advanced Assessment with dedicated non-production test accounts to evaluate access control.",
                verification_instructions="Test API endpoints with two separate low-privilege test accounts to verify object ownership checks.",
                layer="API",
                scanner_module=mod,
            )
        )

    return findings
