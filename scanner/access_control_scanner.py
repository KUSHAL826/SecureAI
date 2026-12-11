"""Module 11: Access Control Assessment — optional authorized testing using user-supplied test endpoints/tokens."""

from __future__ import annotations

from config.constants import Category, Confidence, FindingStatus, ScanMode, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence
from scanner.url_validator import validate_target_url


def run_access_control_scan(context: ScanContext) -> list[Finding]:
    """Perform safe, non-destructive access control checks ONLY when explicitly configured in Advanced mode."""
    cfg = context.config
    mod = "access_control_scanner"

    if cfg.mode != ScanMode.AUTHORIZED_ADVANCED:
        return [
            Finding(
                id="access_control_authz",
                name="Access Control & Authorization Checks",
                category=Category.ACCESS_CONTROL,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Role & Object Authorization",
                evidence=f"Current scan mode is '{cfg.mode.value}'. Access control checks run only in Authorized Advanced Assessment mode.",
                expected_behavior="Protected resources reject unauthenticated and unauthorized cross-account or cross-role requests.",
                observed_behavior="Not tested in current scan mode.",
                explanation_id="access_control",
                short_summary="Access control testing is NOT_TESTED without Authorized Advanced mode and test account configuration.",
                recommended_remediation="Use Authorized Advanced Assessment with dedicated test endpoints and test credentials on systems you own.",
                verification_instructions="Verify RBAC and object ownership checks in integration tests.",
                layer="Authentication",
                scanner_module=mod,
            )
        ]

    has_endpoint = bool((cfg.authorized_test_endpoint or "").strip() or (cfg.forbidden_test_endpoint or "").strip())
    has_auth = bool((cfg.auth_header_name or "").strip() and (cfg.auth_header_value or "").strip())

    if not has_endpoint or not has_auth:
        return [
            Finding(
                id="access_control_authz",
                name="Access Control & Authorization Checks",
                category=Category.ACCESS_CONTROL,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Role & Object Authorization",
                evidence="Authorized Advanced mode selected, but test endpoint URL or test authorization header was not supplied.",
                expected_behavior="Dedicated test account credentials and explicit test endpoints are required to verify access control.",
                observed_behavior="Missing test setup; marked NOT_TESTED instead of guessing IDs or endpoints.",
                explanation_id="access_control",
                short_summary="Access control tests were skipped (NOT_TESTED) because test endpoints or credentials were not supplied.",
                recommended_remediation="Provide an authorized test endpoint and test header in the Advanced Configuration panel.",
                verification_instructions="Configure test account headers and re-run Authorized Advanced Assessment.",
                layer="Authentication",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    auth_headers = {cfg.auth_header_name.strip(): cfg.auth_header_value.strip()}

    # 1. Check unauthenticated vs authenticated access on protected test endpoint
    if cfg.authorized_test_endpoint.strip():
        try:
            target = validate_target_url(cfg.authorized_test_endpoint.strip(), resolve_dns=True)
            unauth_resp = context.http_client.request("GET", target.normalized_url, follow_redirects=False, max_bytes=4096)
            auth_resp = context.http_client.request("GET", target.normalized_url, headers=auth_headers, follow_redirects=False, max_bytes=4096)

            if unauth_resp.status_code in {401, 403}:
                findings.append(
                    Finding(
                        id="access_control_unauth_reject",
                        name="Protected Endpoint Unauthenticated Rejection",
                        category=Category.ACCESS_CONTROL,
                        status=FindingStatus.PASS,
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        affected_component=target.normalized_url,
                        evidence=f"Unauthenticated GET -> HTTP {unauth_resp.status_code} | Authenticated GET -> HTTP {auth_resp.status_code}",
                        expected_behavior="Protected endpoint rejects unauthenticated requests with 401/403.",
                        observed_behavior=f"Unauthenticated request returned {unauth_resp.status_code}.",
                        explanation_id="access_control",
                        short_summary="Protected test endpoint properly rejected unauthenticated access.",
                        recommended_remediation="Maintain strict authentication checks on all protected routes.",
                        verification_instructions=f"Verify unauthenticated curl returns 401/403 on {target.normalized_url}",
                        layer="Authentication",
                        scanner_module=mod,
                    )
                )
            elif unauth_resp.status_code == 200:
                findings.append(
                    Finding(
                        id="access_control_unauth_reject",
                        name="Protected Endpoint Unauthenticated Access",
                        category=Category.ACCESS_CONTROL,
                        status=FindingStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        affected_component=target.normalized_url,
                        evidence=f"Unauthenticated GET returned HTTP 200 (Authenticated GET returned HTTP {auth_resp.status_code}).",
                        expected_behavior="Protected endpoint must reject unauthenticated callers with 401 or 403.",
                        observed_behavior="Endpoint returned HTTP 200 without authentication headers.",
                        explanation_id="access_control",
                        short_summary="The designated protected test endpoint responded HTTP 200 without credentials.",
                        recommended_remediation="Enforce server-side authentication middleware on this route.",
                        verification_instructions=f"Confirm unauthenticated GET to {target.normalized_url} returns 401/403.",
                        layer="Authentication",
                        scanner_module=mod,
                        remediation_priority="Immediate",
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="access_control_unauth_reject",
                        name="Protected Endpoint Access Behavior",
                        category=Category.ACCESS_CONTROL,
                        status=FindingStatus.WARNING,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        affected_component=target.normalized_url,
                        evidence=f"Unauthenticated GET -> HTTP {unauth_resp.status_code} | Authenticated GET -> HTTP {auth_resp.status_code}",
                        expected_behavior="Protected endpoint returns 401/403 when unauthenticated and 200 when authorized.",
                        observed_behavior=f"Observed status {unauth_resp.status_code} unauthenticated and {auth_resp.status_code} authenticated.",
                        explanation_id="access_control",
                        short_summary=f"Protected endpoint returned HTTP {unauth_resp.status_code} unauthenticated; review expected redirect/auth behavior.",
                        recommended_remediation="Ensure API endpoints return 401/403 rather than ambiguous responses.",
                        verification_instructions="Inspect server route handler authorization behavior.",
                        layer="Authentication",
                        scanner_module=mod,
                        remediation_priority="Medium Priority",
                    )
                )
        except Exception as exc:
            findings.append(
                Finding(
                    id="access_control_unauth_reject",
                    name="Protected Endpoint Access Behavior",
                    category=Category.ACCESS_CONTROL,
                    status=FindingStatus.ERROR,
                    severity=Severity.INFO,
                    confidence=Confidence.LOW,
                    affected_component="Authorized Test Endpoint",
                    evidence=sanitize_evidence(str(exc)),
                    expected_behavior="Authorized test endpoint is valid and reachable.",
                    observed_behavior="Test endpoint check encountered an error.",
                    explanation_id="access_control",
                    short_summary="Could not test the supplied authorized endpoint.",
                    recommended_remediation="Verify the test endpoint URL is public, valid, and matches SSRF rules.",
                    verification_instructions="Verify URL syntax and connectivity.",
                    layer="Authentication",
                    scanner_module=mod,
                )
            )

    # 2. Check vertical / forbidden endpoint with supplied test credential
    if cfg.forbidden_test_endpoint.strip():
        try:
            forb_target = validate_target_url(cfg.forbidden_test_endpoint.strip(), resolve_dns=True)
            test_hdrs = {
                cfg.auth_header_name.strip(): (cfg.secondary_auth_header_value.strip() or cfg.auth_header_value.strip())
            }
            forb_resp = context.http_client.request("GET", forb_target.normalized_url, headers=test_hdrs, follow_redirects=False, max_bytes=4096)
            if forb_resp.status_code in {401, 403}:
                findings.append(
                    Finding(
                        id="access_control_role_boundary",
                        name="Vertical / Cross-Account Access Restriction",
                        category=Category.ACCESS_CONTROL,
                        status=FindingStatus.PASS,
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        affected_component=forb_target.normalized_url,
                        evidence=f"GET with restricted test credential -> HTTP {forb_resp.status_code}",
                        expected_behavior="Unauthorized role or cross-user test account receives HTTP 403 Forbidden.",
                        observed_behavior=f"Server properly denied access with HTTP {forb_resp.status_code}.",
                        explanation_id="access_control",
                        short_summary="Forbidden test endpoint properly denied access to the restricted test account.",
                        recommended_remediation="Keep server-side RBAC/ownership enforcement active.",
                        verification_instructions="Verify role checks in automated authorization tests.",
                        layer="Authentication",
                        scanner_module=mod,
                    )
                )
            elif forb_resp.status_code == 200:
                findings.append(
                    Finding(
                        id="access_control_role_boundary",
                        name="Vertical / Cross-Account Access Control Weakness",
                        category=Category.ACCESS_CONTROL,
                        status=FindingStatus.FAIL,
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        affected_component=forb_target.normalized_url,
                        evidence=f"GET with restricted test credential returned HTTP 200 (expected 403).",
                        expected_behavior="Restricted test account must receive HTTP 403 on the designated forbidden test endpoint.",
                        observed_behavior="Endpoint returned HTTP 200 to an unauthorized test account.",
                        explanation_id="access_control",
                        short_summary="Critical: The designated forbidden test endpoint allowed access (HTTP 200) to the restricted test account.",
                        recommended_remediation="Enforce server-side role/ownership authorization checks before processing or returning data.",
                        verification_instructions="Verify authorization middleware returns HTTP 403 for the lower-privilege test account.",
                        layer="Authentication",
                        scanner_module=mod,
                        remediation_priority="Immediate",
                    )
                )
        except Exception as exc:
            context.errors.append(f"Forbidden test endpoint check error: {exc}")

    return findings
