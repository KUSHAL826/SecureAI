"""Module 6: Information Disclosure — inspects server banners, technology headers, debug traces, and error indicators."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_TECH_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-shopify-stage",
]

_STACK_TRACE_PATTERNS = [
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("PHP Fatal/Warning", re.compile(r"(?:Fatal error|Parse error|Warning):\s+.+?\sin\s+/.+?\.php\son\sline\s\d+")),
    ("Java/.NET Stack Trace", re.compile(r"(?:Exception in thread|System\.[A-Za-z]+Exception:|at [a-zA-Z0-9_.]+\([^)]*:\d+\))")),
    ("SQL Error Leakage", re.compile(r"(?:SQLSTATE\[|You have an error in your SQL syntax|ORA-\d{5}|PG::SyntaxError)")),
]


def run_disclosure_scan(context: ScanContext) -> list[Finding]:
    """Check HTTP headers and HTML body for verbose technology or error disclosure indicators."""
    resp = context.baseline_https or context.primary_response
    mod = "disclosure_scanner"
    if resp is None:
        return [
            Finding(
                id="info_tech_headers",
                name="Technology & Server Header Disclosure",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="HTTP Response Headers",
                evidence="No HTTP response available.",
                expected_behavior="Minimal server banner exposure without detailed version strings.",
                observed_behavior="Response unavailable.",
                explanation_id="info_tech_headers",
                short_summary="Information disclosure checks could not run because no HTTP response was returned.",
                recommended_remediation="Verify target availability.",
                verification_instructions="Run: curl -sI <url>",
                layer="Server",
                scanner_module=mod,
            )
        ]

    findings: list[Finding] = []
    disclosed: list[str] = []
    versioned_disclosed: list[str] = []

    for h in _TECH_HEADERS:
        val = resp.headers.get(h, "")
        if val:
            entry = f"{h}: {sanitize_evidence(val, 120)}"
            disclosed.append(entry)
            if re.search(r"\d+\.\d+", val):
                versioned_disclosed.append(entry)

    # Check HTML <meta name="generator">
    if "text/html" in resp.headers.get("content-type", "").lower():
        soup = BeautifulSoup(resp.body_text, "html.parser")
        gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
        if gen and gen.get("content"):
            disclosed.append(f"meta[name=generator]: {sanitize_evidence(str(gen['content']), 100)}")

    if versioned_disclosed:
        findings.append(
            Finding(
                id="info_tech_headers",
                name="Technology & Version Banner Disclosure",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Headers / HTML Meta",
                evidence=" | ".join(disclosed),
                expected_behavior="Suppress specific software versions in Server, X-Powered-By, and generator tags.",
                observed_behavior=f"Detailed version strings exposed: {', '.join(versioned_disclosed)}.",
                explanation_id="info_tech_headers",
                short_summary="Server headers or meta tags disclose specific software version numbers (hardening indicator, not a direct exploit).",
                recommended_remediation="Disable X-Powered-By and configure your web server (e.g., server_tokens off in Nginx) to hide version numbers.",
                verification_instructions=f"Run: curl -sI {resp.final_url} | grep -iE 'server|x-powered-by|x-aspnet'",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    elif disclosed:
        findings.append(
            Finding(
                id="info_tech_headers",
                name="Technology & Server Header Disclosure",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.WARNING,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Headers / HTML Meta",
                evidence=" | ".join(disclosed),
                expected_behavior="Minimize unnecessary technology fingerprinting headers.",
                observed_behavior="Generic server/framework headers observed without exact version numbers.",
                explanation_id="info_tech_headers",
                short_summary="Generic technology or CDN headers were observed (low informational exposure).",
                recommended_remediation="Remove non-essential headers like X-Powered-By where possible.",
                verification_instructions=f"Run: curl -sI {resp.final_url}",
                layer="Server",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )
    else:
        findings.append(
            Finding(
                id="info_tech_headers",
                name="Technology & Server Header Disclosure",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Headers / HTML Meta",
                evidence="No Server, X-Powered-By, X-AspNet-Version, or meta generator banners observed.",
                expected_behavior="Minimal server banner exposure.",
                observed_behavior="Technology fingerprinting headers are suppressed.",
                explanation_id="info_tech_headers",
                short_summary="Server and framework fingerprinting headers are hidden.",
                recommended_remediation="Keep server signature suppression enabled.",
                verification_instructions=f"Run: curl -sI {resp.final_url}",
                layer="Server",
                scanner_module=mod,
            )
        )

    # Verbose errors / stack traces in baseline response
    matched_traces = [label for label, pat in _STACK_TRACE_PATTERNS if pat.search(resp.body_text)]
    if matched_traces:
        findings.append(
            Finding(
                id="info_verbose_errors",
                name="Verbose Error & Stack Trace Indicators",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component="HTTP Response Body",
                evidence=f"Detected error pattern(s): {', '.join(matched_traces)}",
                expected_behavior="Generic user-friendly error pages without internal stack traces or SQL messages.",
                observed_behavior=f"Response body contains verbose error indicators ({', '.join(matched_traces)}).",
                explanation_id="info_verbose_errors",
                short_summary="The application appears to expose internal stack traces or database error details in responses.",
                recommended_remediation="Disable debug/development error pages in production and log detailed tracebacks server-side only.",
                verification_instructions=f"Inspect {resp.final_url} response body and verify custom error handlers are active.",
                layer="Data Exposure",
                scanner_module=mod,
                remediation_priority="High Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="info_verbose_errors",
                name="Verbose Error & Stack Trace Indicators",
                category=Category.INFO_DISCLOSURE,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                affected_component="HTTP Response Body",
                evidence="Scanned baseline HTTP body for common stack-trace, PHP, Java/.NET, and SQL error signatures; none matched.",
                expected_behavior="No internal stack traces or debug error output exposed.",
                observed_behavior="No verbose error traces observed on the scanned endpoint.",
                explanation_id="info_verbose_errors",
                short_summary="No stack traces or verbose server error leaks were observed on the baseline page.",
                recommended_remediation="Ensure custom 404/500 handlers are also verified on non-existent routes.",
                verification_instructions="Request a non-existent path and confirm a generic 404 error page is returned.",
                layer="Data Exposure",
                scanner_module=mod,
            )
        )

    return findings
