"""Module 12: Web Configuration — checks directory listing, default pages, debug flags, redirects, and caching."""

from __future__ import annotations

import re

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_DIR_LISTING_PATTERNS = [
    re.compile(r"<title>\s*Index of /", re.IGNORECASE),
    re.compile(r"<h1>\s*Index of /", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]", re.IGNORECASE),
]

_DEFAULT_PAGE_MARKERS = [
    ("Nginx Default Page", re.compile(r"Welcome to nginx!", re.IGNORECASE)),
    ("Apache2 Default Page", re.compile(r"Apache2 (?:Ubuntu|Debian) Default Page|It works!</h1>", re.IGNORECASE)),
    ("IIS Default Page", re.compile(r"IIS Windows Server", re.IGNORECASE)),
]

_DEBUG_MARKERS = [
    ("Django Debug Mode", re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>", re.IGNORECASE)),
    ("Werkzeug Debugger", re.compile(r"Werkzeug Debugger", re.IGNORECASE)),
    ("Laravel Ignition/Whoops", re.compile(r"Whoops! There was an error|Ignition", re.IGNORECASE)),
]


def run_config_scan(context: ScanContext) -> list[Finding]:
    """Evaluate observable web server configuration indicators."""
    resp = context.baseline_https or context.primary_response
    mod = "config_scanner"
    if resp is None:
        return [
            Finding(
                id="web_config_general",
                name="Web Server Configuration Indicators",
                category=Category.WEB_CONFIG,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Web Server Configuration",
                evidence="No baseline HTTP response available.",
                expected_behavior="Hardened production web configuration.",
                observed_behavior="Response unavailable.",
                explanation_id="web_config",
                short_summary="Web configuration checks could not run because the target did not respond.",
                recommended_remediation="Verify target reachability.",
                verification_instructions="Inspect server config and response headers.",
                layer="Server",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    body = resp.body_text

    # 1. Directory Listing
    dir_listing = any(p.search(body) for p in _DIR_LISTING_PATTERNS)
    if dir_listing:
        findings.append(
            Finding(
                id="web_directory_listing",
                name="Directory Listing Enabled",
                category=Category.WEB_CONFIG,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="Web Server Directory Index",
                evidence=f"Detected 'Index of /' directory listing markup at {resp.final_url}.",
                expected_behavior="Directory indexing disabled (Options -Indexes / autoindex off).",
                observed_behavior="Server returned an open directory listing.",
                explanation_id="web_directory_listing",
                short_summary="Directory listing is enabled, exposing file names and folder structure.",
                recommended_remediation="Disable directory indexing in Nginx (autoindex off;) or Apache (Options -Indexes).",
                verification_instructions=f"Visit {resp.final_url} and confirm a 403/404 or index page is returned instead of file listings.",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="web_directory_listing",
                name="Directory Listing Disabled",
                category=Category.WEB_CONFIG,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Web Server Directory Index",
                evidence="No 'Index of /' directory listing patterns detected on scanned URL.",
                expected_behavior="Directory browsing is disabled.",
                observed_behavior="No directory listing observed.",
                explanation_id="web_directory_listing",
                short_summary="No open directory listing was detected on the scanned path.",
                recommended_remediation="Ensure autoindex/directory browsing is also disabled on asset subdirectories (/assets/, /uploads/).",
                verification_instructions="Verify static directories return 403/404 when accessed without a filename.",
                layer="Server",
                scanner_module=mod,
            )
        )

    # 2. Debug Mode & Default Server Pages
    matched_debug = [name for name, pat in _DEBUG_MARKERS if pat.search(body)]
    matched_default = [name for name, pat in _DEFAULT_PAGE_MARKERS if pat.search(body)]

    if matched_debug:
        findings.append(
            Finding(
                id="web_debug_default",
                name="Debug Mode Exposure",
                category=Category.WEB_CONFIG,
                status=FindingStatus.FAIL,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                affected_component="Application Debug Handler",
                evidence=f"Detected debug indicator(s): {', '.join(matched_debug)}",
                expected_behavior="Debug mode disabled in production environments.",
                observed_behavior=f"Framework debug output observed ({', '.join(matched_debug)}).",
                explanation_id="web_debug_default",
                short_summary="Application debug mode appears enabled in production, risking internal config/code exposure.",
                recommended_remediation="Set DEBUG=False / APP_DEBUG=false in production configuration immediately.",
                verification_instructions="Trigger a 404 or inspect response and confirm generic error pages are shown.",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )
    elif matched_default:
        findings.append(
            Finding(
                id="web_debug_default",
                name="Default Web Server Page Exposed",
                category=Category.WEB_CONFIG,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="Web Server Root",
                evidence=f"Detected default landing page: {', '.join(matched_default)}",
                expected_behavior="Production sites replace default server installation pages.",
                observed_behavior=f"Observed {', '.join(matched_default)}.",
                explanation_id="web_debug_default",
                short_summary="A default web server installation page is visible (manual check if unconfigured host).",
                recommended_remediation="Remove default server welcome pages and configure your intended application or return 404 for unknown hosts.",
                verification_instructions=f"Run: curl -s {resp.final_url} | head -n 20",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    else:
        findings.append(
            Finding(
                id="web_debug_default",
                name="Debug & Default Page Indicators",
                category=Category.WEB_CONFIG,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Application & Server Root",
                evidence="No framework debug screens or default Nginx/Apache/IIS landing pages observed.",
                expected_behavior="Production responses show application content without debug screens or default server pages.",
                observed_behavior="Clean production-style response observed.",
                explanation_id="web_debug_default",
                short_summary="No framework debug screens or default server pages were detected.",
                recommended_remediation="Ensure debug mode remains disabled across all environments.",
                verification_instructions="Verify production environment variables.",
                layer="Server",
                scanner_module=mod,
            )
        )

    # 3. Redirect chain & Cache-Control inspection
    if len(resp.redirect_chain) > 2:
        findings.append(
            Finding(
                id="web_redirect_cache",
                name="Excessive Redirect Chain",
                category=Category.WEB_CONFIG,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="HTTP Routing",
                evidence=" -> ".join(resp.redirect_chain),
                expected_behavior="At most 1–2 direct redirects (e.g., HTTP->HTTPS or apex->www).",
                observed_behavior=f"Observed {len(resp.redirect_chain)} redirects before final response.",
                explanation_id="web_config",
                short_summary=f"URL went through {len(resp.redirect_chain)} redirects, slowing load and complicating HSTS/header policies.",
                recommended_remediation="Consolidate redirect rules into a single direct 301/308 hop to the canonical URL.",
                verification_instructions=f"Run: curl -IL {resp.url}",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    else:
        cc = resp.headers.get("cache-control", "")
        findings.append(
            Finding(
                id="web_redirect_cache",
                name="Routing & Cache-Control Configuration",
                category=Category.WEB_CONFIG,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTTP Routing & Caching",
                evidence=f"Redirects: {len(resp.redirect_chain)} | Cache-Control: {sanitize_evidence(cc) or 'default'}",
                expected_behavior="Minimal redirect hops and intentional Cache-Control headers.",
                observed_behavior=f"{len(resp.redirect_chain)} redirect hop(s) observed.",
                explanation_id="web_cache_control",
                short_summary="Redirect count is minimal; ensure sensitive pages use Cache-Control: no-store.",
                recommended_remediation="Use Cache-Control: no-store on user-specific or authenticated responses.",
                verification_instructions=f"Run: curl -sIL {resp.url} | grep -iE 'location|cache-control'",
                layer="Server",
                scanner_module=mod,
            )
        )

    return findings
