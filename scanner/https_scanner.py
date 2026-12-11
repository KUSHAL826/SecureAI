"""Module 1 (HTTP/HTTPS & Mixed Content): Assesses HTTPS availability, HTTP->HTTPS redirection, and mixed content."""

from __future__ import annotations

from urllib.parse import urlunsplit

from bs4 import BeautifulSoup

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence
from scanner.url_validator import URLValidationError


def run_https_scan(context: ScanContext) -> list[Finding]:
    """Assess HTTP/HTTPS availability, HTTP-to-HTTPS redirect behavior, and mixed content."""
    findings: list[Finding] = []
    target = context.config.target
    client = context.http_client
    mod = "https_scanner"

    # 1. Fetch HTTPS baseline if not yet fetched
    https_url = urlunsplit(("https", target.hostname if target.port in (80, 443) else f"{target.hostname}:{target.port}", target.path, target.query, ""))
    if target.scheme == "https":
        https_url = target.normalized_url

    https_resp = context.baseline_https
    https_error: str | None = None
    if https_resp is None:
        try:
            https_resp = client.request("GET", https_url, follow_redirects=True)
            context.baseline_https = https_resp
            if context.primary_response is None:
                context.primary_response = https_resp
        except Exception as exc:
            https_error = str(exc)

    if https_resp is not None and https_resp.final_url.startswith("https://"):
        findings.append(
            Finding(
                id="https_availability",
                name="HTTPS Availability",
                category=Category.HTTPS_TLS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Transport Layer (HTTPS)",
                evidence=f"GET {https_url} -> HTTP {https_resp.status_code} (final URL: {https_resp.final_url})",
                expected_behavior="Website serves traffic over encrypted HTTPS.",
                observed_behavior=f"HTTPS endpoint responded with HTTP {https_resp.status_code}.",
                explanation_id="https_availability",
                short_summary="The website is reachable over encrypted HTTPS.",
                recommended_remediation="Maintain valid HTTPS enforcement across all endpoints.",
                verification_instructions=f"Run: curl -I {https_url}",
                layer="Connection",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="https_availability",
                name="HTTPS Availability",
                category=Category.HTTPS_TLS,
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_component="Transport Layer (HTTPS)",
                evidence=sanitize_evidence(https_error or f"Final URL did not remain HTTPS: {getattr(https_resp, 'final_url', 'unreachable')}"),
                expected_behavior="Website serves traffic securely over HTTPS.",
                observed_behavior="HTTPS connection could not be established or downgraded to HTTP.",
                explanation_id="https_availability",
                short_summary="The website could not be reached securely over HTTPS.",
                recommended_remediation="Configure TLS on port 443 with a valid certificate from a trusted CA (e.g., Let's Encrypt).",
                verification_instructions=f"Run: curl -Iv {https_url}",
                layer="Connection",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )

    # 2. Check HTTP-to-HTTPS redirection (on port 80)
    http_url = urlunsplit(("http", target.hostname, target.path, target.query, ""))
    try:
        http_resp = client.request("GET", http_url, follow_redirects=False)
        context.baseline_http = http_resp
        if context.primary_response is None:
            context.primary_response = http_resp

        location = http_resp.headers.get("location", "")
        if http_resp.status_code in {301, 302, 307, 308} and location.lower().startswith("https://"):
            findings.append(
                Finding(
                    id="http_to_https_redirect",
                    name="HTTP-to-HTTPS Redirection",
                    category=Category.HTTPS_TLS,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_component="Port 80 HTTP Listener",
                    evidence=f"GET {http_url} -> {http_resp.status_code} Location: {sanitize_evidence(location)}",
                    expected_behavior="Plain HTTP requests redirect immediately to HTTPS (ideally 301/308).",
                    observed_behavior=f"Server returned {http_resp.status_code} redirecting to {sanitize_evidence(location)}.",
                    explanation_id="http_to_https_redirect",
                    short_summary="Unencrypted HTTP traffic is automatically redirected to HTTPS.",
                    recommended_remediation="Ensure 301 or 308 permanent redirects are used across all paths.",
                    verification_instructions=f"Run: curl -I {http_url}",
                    layer="Connection",
                    scanner_module=mod,
                )
            )
        elif http_resp.status_code in {301, 302, 307, 308} and location:
            # Follow redirect chain once to see if it eventually lands on HTTPS
            try:
                followed = client.request("GET", http_url, follow_redirects=True)
                if followed.final_url.startswith("https://"):
                    findings.append(
                        Finding(
                            id="http_to_https_redirect",
                            name="HTTP-to-HTTPS Redirection",
                            category=Category.HTTPS_TLS,
                            status=FindingStatus.WARNING,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            affected_component="Port 80 HTTP Listener",
                            evidence=f"Redirect chain: {' | '.join(followed.redirect_chain)}",
                            expected_behavior="Initial HTTP redirect should go directly to HTTPS in a single hop.",
                            observed_behavior="HTTP redirects to another HTTP URL before eventually upgrading to HTTPS.",
                            explanation_id="http_to_https_redirect",
                            short_summary="HTTP traffic upgrades to HTTPS via multiple redirect hops, leaving the first redirect exposed.",
                            recommended_remediation="Configure the HTTP listener to redirect directly to the canonical https:// URL.",
                            verification_instructions=f"Run: curl -IL {http_url}",
                            layer="Connection",
                            scanner_module=mod,
                            remediation_priority="Recommended Improvements",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            id="http_to_https_redirect",
                            name="HTTP-to-HTTPS Redirection",
                            category=Category.HTTPS_TLS,
                            status=FindingStatus.FAIL,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            affected_component="Port 80 HTTP Listener",
                            evidence=f"Final URL after redirects: {followed.final_url}",
                            expected_behavior="Plain HTTP requests should redirect to HTTPS.",
                            observed_behavior=f"HTTP remained unencrypted at {followed.final_url}.",
                            explanation_id="http_to_https_redirect",
                            short_summary="Plain HTTP requests are not redirected to HTTPS.",
                            recommended_remediation="Add a server rule redirecting all port 80 HTTP traffic to https://.",
                            verification_instructions=f"Run: curl -I {http_url}",
                            layer="Connection",
                            scanner_module=mod,
                            remediation_priority="High Priority",
                        )
                    )
            except Exception as exc:
                findings.append(
                    Finding(
                        id="http_to_https_redirect",
                        name="HTTP-to-HTTPS Redirection",
                        category=Category.HTTPS_TLS,
                        status=FindingStatus.WARNING,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        affected_component="Port 80 HTTP Listener",
                        evidence=sanitize_evidence(str(exc)),
                        expected_behavior="Plain HTTP requests redirect to HTTPS.",
                        observed_behavior="Initial HTTP redirect did not point directly to HTTPS and chain failed validation.",
                        explanation_id="http_to_https_redirect",
                        short_summary="HTTP redirect chain could not be safely verified to reach HTTPS.",
                        recommended_remediation="Configure direct HTTP-to-HTTPS redirection on port 80.",
                        verification_instructions=f"Run: curl -I {http_url}",
                        layer="Connection",
                        scanner_module=mod,
                        remediation_priority="Medium Priority",
                    )
                )
        else:
            findings.append(
                Finding(
                    id="http_to_https_redirect",
                    name="HTTP-to-HTTPS Redirection",
                    category=Category.HTTPS_TLS,
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_component="Port 80 HTTP Listener",
                    evidence=f"GET {http_url} -> HTTP {http_resp.status_code} (no HTTPS Location redirect)",
                    expected_behavior="Plain HTTP requests should redirect to HTTPS.",
                    observed_behavior=f"Server served HTTP {http_resp.status_code} over unencrypted HTTP without redirecting.",
                    explanation_id="http_to_https_redirect",
                    short_summary="The website serves content over unencrypted HTTP instead of redirecting to HTTPS.",
                    recommended_remediation="Configure your web server or CDN to issue a 301/308 redirect from HTTP to HTTPS.",
                    verification_instructions=f"Run: curl -I {http_url}",
                    layer="Connection",
                    scanner_module=mod,
                    remediation_priority="High Priority",
                )
            )
    except URLValidationError as exc:
        findings.append(
            Finding(
                id="http_to_https_redirect",
                name="HTTP-to-HTTPS Redirection",
                category=Category.HTTPS_TLS,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Port 80 HTTP Listener",
                evidence=sanitize_evidence(str(exc)),
                expected_behavior="Plain HTTP requests redirect to HTTPS (or port 80 is closed).",
                observed_behavior="HTTP check failed validation.",
                explanation_id="http_to_https_redirect",
                short_summary="Could not verify HTTP-to-HTTPS redirect due to validation/connection error.",
                recommended_remediation="Verify port 80 redirect behavior manually.",
                verification_instructions=f"Run: curl -I {http_url}",
                layer="Connection",
                scanner_module=mod,
            )
        )
    except Exception as exc:
        # Port 80 being closed/refused when HTTPS works is common and safe, mark NOT_APPLICABLE / INFO
        findings.append(
            Finding(
                id="http_to_https_redirect",
                name="HTTP-to-HTTPS Redirection",
                category=Category.HTTPS_TLS,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="Port 80 HTTP Listener",
                evidence=f"Port 80 HTTP connection closed/unreachable ({sanitize_evidence(str(exc), 180)}).",
                expected_behavior="Port 80 either redirects to HTTPS or refuses unencrypted connections.",
                observed_behavior="Port 80 did not accept plain HTTP connections.",
                explanation_id="http_to_https_redirect",
                short_summary="Unencrypted HTTP port 80 is not accepting connections; verify whether a redirect is needed for typed URLs.",
                recommended_remediation="Consider serving a 301/308 HTTPS redirect on port 80 if users visit via http:// links.",
                verification_instructions=f"Run: curl -I {http_url}",
                layer="Connection",
                scanner_module=mod,
            )
        )

    # 3. Mixed Content Indicators in HTTPS HTML
    if https_resp and "text/html" in https_resp.headers.get("content-type", "").lower():
        soup = BeautifulSoup(https_resp.body_text, "html.parser")
        mixed_active: list[str] = []
        mixed_passive: list[str] = []

        for tag, attr, bucket in [
            ("script", "src", mixed_active),
            ("iframe", "src", mixed_active),
            ("link", "href", mixed_active),
            ("object", "data", mixed_active),
            ("form", "action", mixed_active),
            ("img", "src", mixed_passive),
            ("audio", "src", mixed_passive),
            ("video", "src", mixed_passive),
        ]:
            for el in soup.find_all(tag):
                val = (el.get(attr) or "").strip()
                if val.lower().startswith("http://"):
                    if tag == "link":
                        rel = " ".join(el.get("rel") or []).lower()
                        if "stylesheet" not in rel:
                            continue
                    bucket.append(f"<{tag} {attr}=\"{sanitize_evidence(val, 120)}\">")

        if mixed_active:
            findings.append(
                Finding(
                    id="https_mixed_content",
                    name="Mixed Content Indicators",
                    category=Category.HTTPS_TLS,
                    status=FindingStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    affected_component="HTTPS HTML Document",
                    evidence="Active http:// resources found: " + "; ".join(mixed_active[:6]),
                    expected_behavior="All scripts, stylesheets, iframes, and forms on HTTPS pages load over https://.",
                    observed_behavior=f"Found {len(mixed_active)} active insecure http:// resource references.",
                    explanation_id="https_mixed_content",
                    short_summary="The HTTPS page references active scripts, styles, or forms over unencrypted HTTP.",
                    recommended_remediation="Update all resource URLs to https:// or protocol-relative/relative paths and enforce upgrade-insecure-requests in CSP.",
                    verification_instructions="Open browser DevTools -> Console/Network and confirm zero Mixed Content warnings.",
                    layer="Connection",
                    scanner_module=mod,
                    remediation_priority="High Priority",
                )
            )
        elif mixed_passive:
            findings.append(
                Finding(
                    id="https_mixed_content",
                    name="Mixed Content Indicators",
                    category=Category.HTTPS_TLS,
                    status=FindingStatus.WARNING,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_component="HTTPS HTML Document",
                    evidence="Passive http:// media found: " + "; ".join(mixed_passive[:6]),
                    expected_behavior="All media resources on HTTPS pages load over https://.",
                    observed_behavior=f"Found {len(mixed_passive)} passive http:// media references.",
                    explanation_id="https_mixed_content",
                    short_summary="The HTTPS page loads images or media over unencrypted HTTP.",
                    recommended_remediation="Update image/media URLs to https:// so browsers do not downgrade or block content.",
                    verification_instructions="Inspect HTML source or DevTools Security tab for passive mixed content.",
                    layer="Connection",
                    scanner_module=mod,
                    remediation_priority="Recommended Improvements",
                )
            )
        else:
            findings.append(
                Finding(
                    id="https_mixed_content",
                    name="Mixed Content Indicators",
                    category=Category.HTTPS_TLS,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_component="HTTPS HTML Document",
                    evidence="Inspected HTML tags (<script>, <link>, <iframe>, <form>, <img>); 0 http:// references found.",
                    expected_behavior="All resources on HTTPS pages use https:// or relative URLs.",
                    observed_behavior="No insecure http:// resource references observed in static HTML.",
                    explanation_id="https_mixed_content",
                    short_summary="No mixed content (insecure HTTP resources on an HTTPS page) was found in HTML.",
                    recommended_remediation="Continue enforcing HTTPS for all subresources.",
                    verification_instructions="Check browser DevTools Security panel on key pages.",
                    layer="Connection",
                    scanner_module=mod,
                )
            )
    else:
        findings.append(
            Finding(
                id="https_mixed_content",
                name="Mixed Content Indicators",
                category=Category.HTTPS_TLS,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTTPS HTML Document",
                evidence="HTTPS HTML document unavailable or response Content-Type is not text/html.",
                expected_behavior="HTML documents served over HTTPS do not reference http:// subresources.",
                observed_behavior="Mixed content HTML check not applicable to this response.",
                explanation_id="https_mixed_content",
                short_summary="Mixed content check was skipped because no HTTPS HTML page was returned.",
                recommended_remediation="Ensure HTML pages are served over HTTPS without http:// asset links.",
                verification_instructions="Inspect page source over HTTPS.",
                layer="Connection",
                scanner_module=mod,
            )
        )

    return findings
