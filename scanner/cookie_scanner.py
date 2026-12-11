"""Module 3: Cookie Security — inspects cookie flags without storing or exposing raw cookie values."""

from __future__ import annotations

from dataclasses import dataclass

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_SESSION_NAME_HINTS = ("sess", "sid", "auth", "token", "jwt", "csrf", "xsrf", "login", "id")


@dataclass
class _ParsedCookieMeta:
    """Safe metadata-only representation of a Set-Cookie header (never stores value)."""

    name: str
    secure: bool
    httponly: bool
    samesite: str
    domain: str
    path: str
    expires: str
    max_age: str
    looks_like_session: bool


def _parse_set_cookie_metadata(raw_header: str) -> _ParsedCookieMeta | None:
    """Parse cookie name and attributes while discarding the cookie value immediately."""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, _discarded_value = parts[0].split("=", 1)
    cookie_name = sanitize_evidence(name.strip(), max_len=80)

    secure = False
    httponly = False
    samesite = ""
    domain = ""
    path = ""
    expires = ""
    max_age = ""

    for attr in parts[1:]:
        low = attr.lower()
        if low == "secure":
            secure = True
        elif low == "httponly":
            httponly = True
        elif low.startswith("samesite="):
            samesite = attr.split("=", 1)[1].strip()
        elif low.startswith("domain="):
            domain = attr.split("=", 1)[1].strip()
        elif low.startswith("path="):
            path = attr.split("=", 1)[1].strip()
        elif low.startswith("expires="):
            expires = attr.split("=", 1)[1].strip()
        elif low.startswith("max-age="):
            max_age = attr.split("=", 1)[1].strip()

    looks_like_session = any(hint in cookie_name.lower() for hint in _SESSION_NAME_HINTS)
    return _ParsedCookieMeta(
        name=cookie_name,
        secure=secure,
        httponly=httponly,
        samesite=samesite,
        domain=domain,
        path=path,
        expires=expires,
        max_age=max_age,
        looks_like_session=looks_like_session,
    )


def run_cookie_scan(context: ScanContext) -> list[Finding]:
    """Inspect Set-Cookie attributes without ever saving or displaying raw cookie values."""
    resp = context.baseline_https or context.primary_response
    mod = "cookie_scanner"

    if resp is None:
        return [
            Finding(
                id="cookie_overview",
                name="Cookie Security Attributes",
                category=Category.COOKIES,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Set-Cookie Headers",
                evidence="No HTTP response available to inspect cookies.",
                expected_behavior="Cookies carry Secure, HttpOnly, and SameSite protections.",
                observed_behavior="Response unavailable.",
                explanation_id="cookie_security",
                short_summary="Cookie inspection failed because no HTTP response was available.",
                recommended_remediation="Verify target reachability.",
                verification_instructions="Inspect cookies via browser DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
            )
        ]

    parsed_cookies = [
        meta
        for raw in resp.raw_set_cookies
        if (meta := _parse_set_cookie_metadata(raw)) is not None
    ]

    if not parsed_cookies:
        return [
            Finding(
                id="cookie_overview",
                name="Cookie Security Attributes",
                category=Category.COOKIES,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie Headers",
                evidence="No Set-Cookie headers were returned on the unauthenticated landing request.",
                expected_behavior="If cookies are set (especially session cookies), they should include Secure, HttpOnly, and SameSite.",
                observed_behavior="0 Set-Cookie headers observed on the scanned URL.",
                explanation_id="cookie_security",
                short_summary="No cookies were issued on the initial public page; login or interactive flows may issue cookies separately.",
                recommended_remediation="Inspect authenticated responses in browser DevTools to confirm session cookies use Secure, HttpOnly, and SameSite.",
                verification_instructions="Open DevTools -> Application -> Cookies after signing in.",
                layer="Browser",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    missing_secure = [c.name for c in parsed_cookies if not c.secure]
    missing_httponly = [c.name for c in parsed_cookies if not c.httponly]
    missing_samesite = [c.name for c in parsed_cookies if not c.samesite]
    insecure_samesite_none = [c.name for c in parsed_cookies if c.samesite.lower() == "none" and not c.secure]

    summary_lines = [
        f"{c.name} [value redacted]: Secure={c.secure}, HttpOnly={c.httponly}, "
        f"SameSite={c.samesite or 'unset'}, Domain={c.domain or 'host-only'}, "
        f"Path={c.path or 'default'}, SessionHint={c.looks_like_session}"
        for c in parsed_cookies[:10]
    ]
    evidence_str = "\n".join(summary_lines)

    # 1. Secure attribute
    if missing_secure:
        has_session = any(c.looks_like_session and not c.secure for c in parsed_cookies)
        findings.append(
            Finding(
                id="cookie_secure_flag",
                name="Cookie Secure Flag",
                category=Category.COOKIES,
                status=FindingStatus.FAIL,
                severity=Severity.HIGH if has_session else Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (Secure flag)",
                evidence=evidence_str,
                expected_behavior="All cookies, especially session/auth cookies, include the Secure attribute.",
                observed_behavior=f"Cookies missing Secure flag: {', '.join(missing_secure)}",
                explanation_id="cookie_secure_flag",
                short_summary=f"{len(missing_secure)} cookie(s) lack the Secure attribute, risking exposure over plain HTTP.",
                recommended_remediation="Add the Secure attribute to every Set-Cookie header so browsers transmit cookies only over HTTPS.",
                verification_instructions="Run: curl -sI <url> | grep -i set-cookie",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="High Priority" if has_session else "Medium Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="cookie_secure_flag",
                name="Cookie Secure Flag",
                category=Category.COOKIES,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (Secure flag)",
                evidence=evidence_str,
                expected_behavior="All observed cookies include the Secure flag.",
                observed_behavior=f"All {len(parsed_cookies)} observed cookie(s) set Secure.",
                explanation_id="cookie_secure_flag",
                short_summary="All observed cookies enforce HTTPS-only transmission via the Secure flag.",
                recommended_remediation="Maintain Secure flag on all newly introduced cookies.",
                verification_instructions="Inspect Set-Cookie headers or DevTools Cookies panel.",
                layer="Browser",
                scanner_module=mod,
            )
        )

    # 2. HttpOnly attribute
    if missing_httponly:
        has_session = any(c.looks_like_session and not c.httponly for c in parsed_cookies)
        findings.append(
            Finding(
                id="cookie_httponly_flag",
                name="Cookie HttpOnly Flag",
                category=Category.COOKIES,
                status=FindingStatus.FAIL if has_session else FindingStatus.WARNING,
                severity=Severity.HIGH if has_session else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (HttpOnly flag)",
                evidence=evidence_str,
                expected_behavior="Session and sensitive cookies include HttpOnly to block JavaScript document.cookie access.",
                observed_behavior=f"Cookies missing HttpOnly: {', '.join(missing_httponly)}",
                explanation_id="cookie_httponly_flag",
                short_summary=f"{len(missing_httponly)} cookie(s) are readable by client-side JavaScript (missing HttpOnly).",
                recommended_remediation="Add HttpOnly to all cookies that do not explicitly need client-side JavaScript access.",
                verification_instructions="Check the HttpOnly column in browser DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="High Priority" if has_session else "Recommended Improvements",
            )
        )
    else:
        findings.append(
            Finding(
                id="cookie_httponly_flag",
                name="Cookie HttpOnly Flag",
                category=Category.COOKIES,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (HttpOnly flag)",
                evidence=evidence_str,
                expected_behavior="Cookies include HttpOnly.",
                observed_behavior=f"All {len(parsed_cookies)} observed cookie(s) set HttpOnly.",
                explanation_id="cookie_httponly_flag",
                short_summary="All observed cookies are protected from JavaScript access via HttpOnly.",
                recommended_remediation="Keep HttpOnly enabled on session cookies.",
                verification_instructions="Check DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
            )
        )

    # 3. SameSite attribute
    if insecure_samesite_none:
        findings.append(
            Finding(
                id="cookie_samesite_attr",
                name="Cookie SameSite Attribute",
                category=Category.COOKIES,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (SameSite)",
                evidence=evidence_str,
                expected_behavior="SameSite=Lax or Strict (and SameSite=None must always include Secure).",
                observed_behavior=f"Cookies use SameSite=None without Secure: {', '.join(insecure_samesite_none)}",
                explanation_id="cookie_samesite_attr",
                short_summary="Cookie(s) specify SameSite=None without Secure, which modern browsers reject or treat unsafely.",
                recommended_remediation="Use SameSite=Lax or Strict, or add Secure if cross-site SameSite=None is intentionally required.",
                verification_instructions="Check SameSite column in DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    elif missing_samesite:
        findings.append(
            Finding(
                id="cookie_samesite_attr",
                name="Cookie SameSite Attribute",
                category=Category.COOKIES,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (SameSite)",
                evidence=evidence_str,
                expected_behavior="Cookies explicitly specify SameSite=Lax or SameSite=Strict.",
                observed_behavior=f"Cookies missing explicit SameSite attribute: {', '.join(missing_samesite)}",
                explanation_id="cookie_samesite_attr",
                short_summary=f"{len(missing_samesite)} cookie(s) omit an explicit SameSite attribute.",
                recommended_remediation="Set SameSite=Lax (or Strict for high-sensitivity cookies) to reduce CSRF risk.",
                verification_instructions="Check SameSite column in DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="cookie_samesite_attr",
                name="Cookie SameSite Attribute",
                category=Category.COOKIES,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Set-Cookie (SameSite)",
                evidence=evidence_str,
                expected_behavior="Cookies define an explicit SameSite policy.",
                observed_behavior="All observed cookies define a SameSite policy.",
                explanation_id="cookie_samesite_attr",
                short_summary="All observed cookies specify an explicit SameSite policy.",
                recommended_remediation="Prefer SameSite=Lax or Strict wherever cross-site cookie sharing is unnecessary.",
                verification_instructions="Check DevTools -> Application -> Cookies.",
                layer="Browser",
                scanner_module=mod,
            )
        )

    return findings
