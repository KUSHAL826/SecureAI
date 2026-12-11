"""Module 10: Authentication and Session Security — inspects login forms, HTTPS usage, and session protections."""

from __future__ import annotations

from urllib.parse import urljoin

from bs4 import BeautifulSoup

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def run_auth_scan(context: ScanContext) -> list[Finding]:
    """Inspect publicly observable authentication form and session indicators without credential testing."""
    resp = context.baseline_https or context.primary_response
    mod = "auth_scanner"
    if resp is None:
        return [
            Finding(
                id="auth_transport_and_form",
                name="Authentication & Login Transport Security",
                category=Category.AUTH_SESSION,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Authentication Surface",
                evidence="No baseline HTTP response available.",
                expected_behavior="Login forms load and submit strictly over HTTPS with secure session cookies.",
                observed_behavior="Response unavailable.",
                explanation_id="auth_security",
                short_summary="Authentication checks could not run because the target did not respond.",
                recommended_remediation="Verify target availability.",
                verification_instructions="Inspect login form <form action> and cookies in browser DevTools.",
                layer="Authentication",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    is_https = resp.final_url.startswith("https://")
    soup = BeautifulSoup(resp.body_text, "html.parser") if "text/html" in resp.headers.get("content-type", "").lower() else None

    password_inputs = soup.find_all("input", attrs={"type": lambda t: t and t.lower() == "password"}) if soup else []
    login_links = []
    if soup:
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            txt = a.get_text(" ", strip=True).lower()
            if any(k in href.lower() or k in txt for k in ("login", "signin", "sign-in", "auth")):
                login_links.append(href)

    if password_inputs:
        insecure_forms: list[str] = []
        get_forms: list[str] = []
        for pw in password_inputs:
            form = pw.find_parent("form")
            if form is None:
                continue
            method = (form.get("method") or "GET").strip().upper()
            action = (form.get("action") or "").strip()
            resolved_action = urljoin(resp.final_url, action) if action else resp.final_url
            if not resolved_action.startswith("https://"):
                insecure_forms.append(f"action={sanitize_evidence(resolved_action, 120)}")
            if method == "GET":
                get_forms.append(f"method=GET action={sanitize_evidence(action or '(self)', 100)}")

        if get_forms or insecure_forms:
            issues = []
            if insecure_forms:
                issues.append(f"submits over non-HTTPS ({', '.join(insecure_forms)})")
            if get_forms:
                issues.append(f"uses GET method ({', '.join(get_forms)})")
            findings.append(
                Finding(
                    id="auth_transport_and_form",
                    name="Authentication Form Transport & Method",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_component="HTML Login Form",
                    evidence=f"Found {len(password_inputs)} password input(s) on {resp.final_url}; issues: {'; '.join(issues)}",
                    expected_behavior="Login forms must be served over HTTPS, use method='POST', and submit to an https:// action.",
                    observed_behavior="Observed insecure login form configuration: " + "; ".join(issues) + ".",
                    explanation_id="auth_security",
                    short_summary="A login form was detected with insecure submission method (GET) or non-HTTPS transport.",
                    recommended_remediation="Serve all login pages exclusively over HTTPS and ensure <form method='POST' action='https://...'>.",
                    verification_instructions="Inspect the <form> element containing the password input in browser DevTools.",
                    layer="Authentication",
                    scanner_module=mod,
                    remediation_priority="Immediate",
                )
            )
        else:
            findings.append(
                Finding(
                    id="auth_transport_and_form",
                    name="Authentication Form Transport & Method",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.PASS if is_https else FindingStatus.FAIL,
                    severity=Severity.INFO if is_https else Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_component="HTML Login Form",
                    evidence=f"Detected {len(password_inputs)} password field(s) over HTTPS using POST submission. (Note: form presence alone does not prove backend authentication strength.)",
                    expected_behavior="Login form served and submitted via HTTPS POST.",
                    observed_behavior="Login form uses HTTPS and POST. Backend MFA, lockout, and password hashing cannot be verified externally.",
                    explanation_id="auth_security",
                    short_summary="Observed login form uses HTTPS and POST; backend controls (MFA, rate-limiting) require manual verification.",
                    recommended_remediation="Ensure MFA, brute-force rate limiting, and strong password hashing (Argon2/bcrypt) are enforced server-side.",
                    verification_instructions="Verify login flow in DevTools Network tab (POST over HTTPS) and test account lockout policy safely.",
                    layer="Authentication",
                    scanner_module=mod,
                )
            )
    elif login_links:
        findings.append(
            Finding(
                id="auth_transport_and_form",
                name="Authentication Surface Discovery",
                category=Category.AUTH_SESSION,
                status=FindingStatus.WARNING,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="Authentication Links",
                evidence=f"Detected authentication link(s): {', '.join(sanitize_evidence(l, 80) for l in login_links[:5])}",
                expected_behavior="Authentication pages enforce HTTPS, HSTS, Secure/HttpOnly cookies, and anti-CSRF protections.",
                observed_behavior="Login links were discovered on the landing page, but the login page itself was not directly scanned.",
                explanation_id="auth_security",
                short_summary="Login links were detected; scan the dedicated login URL directly to inspect its headers and form.",
                recommended_remediation="Run SecureScan AI directly against your login page URL and verify session cookie flags after login.",
                verification_instructions="Open the login page in DevTools and verify HTTPS, form method='POST', and cookie attributes.",
                layer="Authentication",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    else:
        findings.append(
            Finding(
                id="auth_transport_and_form",
                name="Authentication Surface Discovery",
                category=Category.AUTH_SESSION,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTML Document",
                evidence="No password inputs or explicit login links detected on the scanned URL.",
                expected_behavior="Authentication controls protect login and session flows.",
                observed_behavior="No login form observed on this page (may be an API, SPA, or public landing page).",
                explanation_id="auth_security",
                short_summary="No HTML login form was detected on this URL; if the site uses SPA/API auth, scan the auth endpoint directly.",
                recommended_remediation="Verify authentication endpoints and session tokens separately.",
                verification_instructions="Inspect login traffic in browser DevTools Network tab.",
                layer="Authentication",
                scanner_module=mod,
            )
        )

    # Check anti-CSRF / Cache-Control on pages with password forms
    if password_inputs:
        cc = resp.headers.get("cache-control", "").lower()
        if "no-store" in cc:
            findings.append(
                Finding(
                    id="auth_cache_control",
                    name="Authentication Page Cache-Control",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_component="Cache-Control Header",
                    evidence=f"Cache-Control: {sanitize_evidence(cc)}",
                    expected_behavior="Authentication pages include Cache-Control: no-store to prevent shared/browser caching.",
                    observed_behavior="Cache-Control includes no-store.",
                    explanation_id="web_cache_control",
                    short_summary="Authentication page prevents sensitive caching with Cache-Control: no-store.",
                    recommended_remediation="Maintain no-store on all login and account pages.",
                    verification_instructions=f"Run: curl -sI {resp.final_url} | grep -i cache-control",
                    layer="Authentication",
                    scanner_module=mod,
                )
            )
        else:
            findings.append(
                Finding(
                    id="auth_cache_control",
                    name="Authentication Page Cache-Control",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.WARNING,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_component="Cache-Control Header",
                    evidence=f"Cache-Control: {sanitize_evidence(cc) or 'unset'}",
                    expected_behavior="Authentication pages should return Cache-Control: no-store.",
                    observed_behavior="Login page does not specify Cache-Control: no-store.",
                    explanation_id="web_cache_control",
                    short_summary="Login page lacks Cache-Control: no-store, allowing potential local/proxy caching.",
                    recommended_remediation="Set Cache-Control: no-store, private on login and authenticated pages.",
                    verification_instructions=f"Run: curl -sI {resp.final_url} | grep -i cache-control",
                    layer="Authentication",
                    scanner_module=mod,
                    remediation_priority="Recommended Improvements",
                )
            )

    return findings
