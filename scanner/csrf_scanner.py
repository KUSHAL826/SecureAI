"""CSRF Security Module — non-destructive HTML form token, meta token, and SameSite/CORS correlation."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_CSRF_TOKEN_PATTERN = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|__requestverificationtoken|anti[-_]?forgery|nonce)",
    re.IGNORECASE,
)


def run_csrf_scan(context: ScanContext) -> list[Finding]:
    """Assess observable Cross-Site Request Forgery (CSRF) protections without submitting forms."""
    resp = context.baseline_https or context.primary_response
    mod = "csrf_scanner"
    if resp is None:
        return [
            Finding(
                id="csrf_forms",
                name="CSRF Protection & Form Token Indicators",
                category=Category.AUTH_SESSION,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTML Forms & CSRF Defenses",
                evidence="No baseline HTTP response available.",
                expected_behavior="State-changing forms enforce anti-CSRF tokens and SameSite cookies.",
                observed_behavior="Response unavailable.",
                explanation_id="csrf_forms",
                short_summary="CSRF inspection could not run because the target did not respond.",
                recommended_remediation="Verify target reachability.",
                verification_instructions="Inspect POST forms and cookies in browser DevTools.",
                layer="Browser",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    ctype = resp.headers.get("content-type", "").lower()
    if "text/html" not in ctype:
        findings.append(
            Finding(
                id="csrf_forms",
                name="CSRF Protection & Form Token Indicators",
                category=Category.AUTH_SESSION,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTML Forms",
                evidence=f"Response Content-Type is '{ctype or 'unknown'}' (not HTML).",
                expected_behavior="HTML POST forms include anti-CSRF tokens; JSON APIs use Bearer tokens or SameSite/Fetch-Metadata checks.",
                observed_behavior="No HTML document to inspect for form CSRF tokens.",
                explanation_id="csrf_forms",
                short_summary="HTML form CSRF check is not applicable to non-HTML responses.",
                recommended_remediation="For cookie-authenticated APIs, enforce SameSite=Lax/Strict, CSRF headers, and Sec-Fetch-Site validation.",
                verification_instructions="Verify API state-changing endpoints reject cross-site requests lacking anti-CSRF headers.",
                layer="Browser",
                scanner_module=mod,
            )
        )
        return findings

    soup = BeautifulSoup(resp.body_text, "html.parser")
    meta_csrf = any(
        _CSRF_TOKEN_PATTERN.search(str(m.get("name", "")))
        for m in soup.find_all("meta")
        if m.get("name")
    )

    post_forms = [
        f for f in soup.find_all("form")
        if (f.get("method") or "GET").strip().upper() in {"POST", "PUT", "DELETE", "PATCH"}
    ]

    if not post_forms:
        findings.append(
            Finding(
                id="csrf_forms",
                name="CSRF Protection & Form Token Indicators",
                category=Category.AUTH_SESSION,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTML POST Forms",
                evidence=f"0 state-changing HTML <form method='POST'> elements found on {resp.final_url}; meta CSRF tag present: {meta_csrf}.",
                expected_behavior="State-changing forms include anti-CSRF tokens.",
                observed_behavior="No HTML POST forms observed on the scanned page (SPA/JS fetch forms require authenticated inspection).",
                explanation_id="csrf_forms",
                short_summary="No HTML POST forms were observed on this page; verify AJAX/SPA state-changing endpoints separately.",
                recommended_remediation="Ensure all authenticated state-changing endpoints validate anti-CSRF tokens or custom headers + SameSite cookies.",
                verification_instructions="Inspect Network POST requests in browser DevTools for CSRF tokens or custom headers.",
                layer="Authentication",
                scanner_module=mod,
            )
        )
    else:
        unprotected: list[str] = []
        protected_count = 0
        for idx, form in enumerate(post_forms, start=1):
            action = sanitize_evidence(str(form.get("action") or "(self)"), 80)
            inputs = form.find_all("input")
            has_token = meta_csrf or any(
                _CSRF_TOKEN_PATTERN.search(f"{inp.get('name', '')} {inp.get('id', '')}")
                for inp in inputs
            )
            if has_token:
                protected_count += 1
            else:
                unprotected.append(f"Form #{idx} (method={form.get('method', 'POST').upper()}, action={action})")

        if unprotected:
            findings.append(
                Finding(
                    id="csrf_forms",
                    name="HTML Form Missing Anti-CSRF Token Indicator",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.WARNING,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    affected_component="HTML State-Changing Forms",
                    evidence=f"POST forms inspected: {len(post_forms)} | Missing obvious CSRF hidden token/meta tag: {'; '.join(unprotected[:5])}",
                    expected_behavior="Every state-changing HTML POST form includes an unpredictable server-validated CSRF token.",
                    observed_behavior=f"{len(unprotected)} of {len(post_forms)} POST form(s) lacked a recognizable CSRF token input or meta tag.",
                    explanation_id="csrf_forms",
                    short_summary="One or more HTML POST forms lack a recognizable anti-CSRF token field (verify whether SameSite or JS headers protect them).",
                    recommended_remediation="Include a per-session or double-submit anti-CSRF hidden token in every POST form and validate it server-side.",
                    verification_instructions="Inspect the <form> HTML for a hidden CSRF token input and verify the server rejects POST requests with a missing/invalid token.",
                    layer="Authentication",
                    scanner_module=mod,
                    remediation_priority="Medium Priority",
                )
            )
        else:
            findings.append(
                Finding(
                    id="csrf_forms",
                    name="HTML Form Anti-CSRF Token Indicators",
                    category=Category.AUTH_SESSION,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    affected_component="HTML State-Changing Forms",
                    evidence=f"All {protected_count} HTML POST form(s) include recognizable CSRF token fields or meta CSRF tokens.",
                    expected_behavior="HTML POST forms include anti-CSRF tokens.",
                    observed_behavior=f"CSRF token indicators observed on {protected_count}/{len(post_forms)} POST form(s).",
                    explanation_id="csrf_forms",
                    short_summary="HTML POST forms include anti-CSRF token fields (confirm server-side validation rejects invalid tokens).",
                    recommended_remediation="Verify server handlers strictly reject requests with missing or mismatched CSRF tokens.",
                    verification_instructions="Verify in DevTools or integration tests that modifying the CSRF token causes HTTP 403.",
                    layer="Authentication",
                    scanner_module=mod,
                )
            )

    # Correlate cookie SameSite + CORS Allow-Credentials posture for overall CSRF resilience
    raw_cookies = resp.raw_set_cookies
    samesite_weak = any("samesite=none" in c.lower() or "samesite=" not in c.lower() for c in raw_cookies)
    cors_creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"

    if raw_cookies and samesite_weak:
        findings.append(
            Finding(
                id="csrf_samesite_correlation",
                name="CSRF Cookie & Cross-Origin Defense Posture",
                category=Category.COOKIES,
                status=FindingStatus.WARNING,
                severity=Severity.MEDIUM if cors_creds else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie SameSite + CORS",
                evidence=f"Observed {len(raw_cookies)} Set-Cookie header(s) missing strict SameSite=Lax/Strict; CORS Allow-Credentials={cors_creds}.",
                expected_behavior="Cookies enforce SameSite=Lax or Strict alongside server-side CSRF validation.",
                observed_behavior="Cookies lack strict SameSite protection against ambient cross-site attachment.",
                explanation_id="cookie_samesite_attr",
                short_summary="Issued cookies lack SameSite=Lax/Strict, reducing browser-level CSRF protection.",
                recommended_remediation="Set SameSite=Lax (or Strict) on session cookies and validate anti-CSRF tokens + Sec-Fetch-Site headers server-side.",
                verification_instructions="Check SameSite column in DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )

    return findings
