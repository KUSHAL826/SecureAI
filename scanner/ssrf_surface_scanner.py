"""SSRF Surface, Open-Redirect Parameter, Subresource Integrity (SRI), and Tabnabbing Defensive Checks."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from bs4 import BeautifulSoup

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_SSRF_REDIRECT_PARAM_HINTS = {
    "url",
    "uri",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "return",
    "return_url",
    "returnto",
    "callback",
    "webhook",
    "dest",
    "destination",
    "target",
    "proxy",
    "fetch",
    "image_url",
    "avatar_url",
    "feed",
}


def run_ssrf_surface_scan(context: ScanContext) -> list[Finding]:
    """Passively inspect HTML links/forms for SSRF/open-redirect parameter surfaces, SRI, and tabnabbing."""
    resp = context.baseline_https or context.primary_response
    mod = "ssrf_surface_scanner"
    if resp is None:
        return [
            Finding(
                id="ssrf_url_params",
                name="SSRF & Open-Redirect Parameter Surface",
                category=Category.WEB_CONFIG,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTML Links & Forms",
                evidence="No baseline HTTP response available.",
                expected_behavior="URL/redirect inputs validate strict allowlists and block private/metadata IPs.",
                observed_behavior="Response unavailable.",
                explanation_id="ssrf_url_params",
                short_summary="SSRF surface analysis could not run because the target did not respond.",
                recommended_remediation="Verify target availability.",
                verification_instructions="Audit server endpoints accepting URL or redirect parameters.",
                layer="API",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    if "text/html" not in resp.headers.get("content-type", "").lower():
        return findings

    soup = BeautifulSoup(resp.body_text, "html.parser")
    base_host = urlsplit(resp.final_url).hostname or context.config.target.hostname

    # 1. Passive SSRF / Open-Redirect parameter surface indicator
    flagged_params: list[str] = []
    for tag in soup.find_all("a", href=True):
        href = str(tag["href"])
        qs = parse_qs(urlsplit(href).query)
        for param in qs:
            if param.lower() in _SSRF_REDIRECT_PARAM_HINTS:
                flagged_params.append(f"?{param}= (in <a href>)")

    for inp in soup.find_all("input"):
        name = str(inp.get("name") or "").strip().lower()
        if name in _SSRF_REDIRECT_PARAM_HINTS:
            flagged_params.append(f"input[name={name}]")

    unique_params = list(dict.fromkeys(flagged_params))
    if unique_params:
        findings.append(
            Finding(
                id="ssrf_url_params",
                name="SSRF & Open-Redirect Parameter Surface Indicators",
                category=Category.API_SECURITY,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_component="URL / Redirect Query & Form Parameters",
                evidence="Observed URL/redirect-style parameter names requiring server-side allowlist validation: "
                + ", ".join(sanitize_evidence(p, 80) for p in unique_params[:8]),
                expected_behavior="Any endpoint accepting URLs or redirect targets enforces strict domain allowlists and blocks loopback/private/metadata IPs.",
                observed_behavior=f"Detected {len(unique_params)} URL/redirect parameter surface indicator(s) in HTML (passive surface check, not an exploit confirmation).",
                explanation_id="ssrf_url_params",
                short_summary="Observed URL or redirect parameters (?next=, ?url=, etc.); verify server-side allowlists protect against Open Redirect and SSRF.",
                recommended_remediation="Validate redirect targets as relative paths or exact domain allowlists, and enforce SSRF DNS/IP filtering on any server-side URL fetchers.",
                verification_instructions="Review backend handlers for these parameters and confirm external/private IP URLs are rejected.",
                layer="API",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="ssrf_url_params",
                name="SSRF & Open-Redirect Parameter Surface Indicators",
                category=Category.API_SECURITY,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTML Links & Forms",
                evidence="Inspected HTML <a> query strings and <input> names; 0 common URL/redirect parameter patterns observed.",
                expected_behavior="Minimize exposed URL/redirect inputs and enforce strict allowlists wherever used.",
                observed_behavior="No URL/redirect parameter indicators found in baseline HTML.",
                explanation_id="ssrf_url_params",
                short_summary="No obvious URL-fetch or open-redirect query parameters were observed on the scanned HTML page.",
                recommended_remediation="Continue validating any backend webhook, import, or redirect parameters with strict allowlists.",
                verification_instructions="Audit API routes accepting URLs or callbacks.",
                layer="API",
                scanner_module=mod,
            )
        )

    # 2. Subresource Integrity (SRI) check on external scripts & stylesheets
    missing_sri: list[str] = []
    external_checked = 0
    for tag, attr in [("script", "src"), ("link", "href")]:
        for el in soup.find_all(tag):
            if tag == "link":
                rel = " ".join(el.get("rel") or []).lower()
                if "stylesheet" not in rel:
                    continue
            src = str(el.get(attr) or "").strip()
            if not src or src.startswith(("/", "#", "data:")):
                continue
            parsed = urlsplit(src)
            if parsed.hostname and parsed.hostname.lower() != base_host.lower():
                external_checked += 1
                if not el.get("integrity"):
                    missing_sri.append(f"<{tag} {attr}=\"{sanitize_evidence(src, 90)}\">")

    if missing_sri:
        findings.append(
            Finding(
                id="sri_missing",
                name="Subresource Integrity (SRI) on External Assets",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="External <script> / <link> Tags",
                evidence=f"{len(missing_sri)} of {external_checked} third-party script/CSS include(s) lack integrity=...: " + "; ".join(missing_sri[:5]),
                expected_behavior="Static third-party scripts and stylesheets include integrity='sha384-...' and crossorigin='anonymous'.",
                observed_behavior=f"{len(missing_sri)} external asset(s) loaded without SRI hashes.",
                explanation_id="sri_missing",
                short_summary="Third-party CDN scripts or stylesheets are loaded without Subresource Integrity (SRI) hashes.",
                recommended_remediation="Add cryptographic integrity='sha384-...' and crossorigin='anonymous' attributes to version-pinned third-party CDN assets.",
                verification_instructions="Inspect <script> and <link rel='stylesheet'> tags in page source for integrity attributes.",
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    elif external_checked > 0:
        findings.append(
            Finding(
                id="sri_missing",
                name="Subresource Integrity (SRI) on External Assets",
                category=Category.SECURITY_HEADERS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="External <script> / <link> Tags",
                evidence=f"All {external_checked} external script/stylesheet tag(s) include SRI integrity hashes.",
                expected_behavior="External CDN assets include SRI integrity hashes.",
                observed_behavior="SRI attributes verified on all observed external assets.",
                explanation_id="sri_missing",
                short_summary="All observed third-party scripts and stylesheets use Subresource Integrity (SRI).",
                recommended_remediation="Keep SRI hashes updated whenever third-party library versions change.",
                verification_instructions="Inspect external <script>/<link> tags in HTML source.",
                layer="Browser",
                scanner_module=mod,
            )
        )

    # 3. Reverse Tabnabbing (target="_blank" without rel="noopener")
    unsafe_blank: list[str] = []
    blank_total = 0
    for a in soup.find_all("a", target=True):
        if str(a.get("target") or "").strip().lower() == "_blank":
            blank_total += 1
            rels = {r.lower() for r in (a.get("rel") or [])}
            if "noopener" not in rels and "noreferrer" not in rels:
                unsafe_blank.append(sanitize_evidence(str(a.get("href") or "(link)"), 70))

    if unsafe_blank:
        findings.append(
            Finding(
                id="tabnabbing_rel",
                name='External Link Isolation (target="_blank" rel="noopener")',
                category=Category.WEB_CONFIG,
                status=FindingStatus.WARNING,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component='HTML <a target="_blank"> Links',
                evidence=f"{len(unsafe_blank)} of {blank_total} target='_blank' link(s) omit rel='noopener noreferrer': {', '.join(unsafe_blank[:5])}",
                expected_behavior='All target="_blank" links include rel="noopener noreferrer" for legacy browser defense-in-depth.',
                observed_behavior="Found target='_blank' links missing explicit rel='noopener'.",
                explanation_id="tabnabbing_rel",
                short_summary='Some target="_blank" links omit rel="noopener noreferrer" (older browser reverse-tabnabbing defense).',
                recommended_remediation='Add rel="noopener noreferrer" to all <a target="_blank"> links.',
                verification_instructions='Inspect <a target="_blank"> links in HTML source.',
                layer="Browser",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )

    return findings
