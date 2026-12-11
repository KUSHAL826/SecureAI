"""Module 7: Sensitive File Exposure — strictly bounded allowlist checks, never storing secret contents."""

from __future__ import annotations

import re
from urllib.parse import urljoin

from config.constants import Category, Confidence, FindingStatus, SAFE_SENSITIVE_PATHS, ScanMode, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence

_NON_PUBLIC_SENSITIVE_PATHS = {
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/config.json",
    "/config.yml",
    "/backup.zip",
    "/backup.sql",
    "/phpinfo.php",
    "/server-status",
    "/debug",
    "/actuator/env",
}

_CONTENT_SIGNATURES: dict[str, re.Pattern[str]] = {
    "/.env": re.compile(r"^[A-Z0-9_]{2,}\s*=", re.MULTILINE),
    "/.git/config": re.compile(r"\[core\]|\[remote\s+\"", re.IGNORECASE),
    "/.git/HEAD": re.compile(r"^ref:\s*refs/", re.MULTILINE),
    "/phpinfo.php": re.compile(r"PHP Version|phpinfo\(\)", re.IGNORECASE),
    "/actuator/env": re.compile(r"activeProfiles|propertySources", re.IGNORECASE),
}


def run_file_exposure_scan(context: ScanContext) -> list[Finding]:
    """Safely check a restricted list of well-known paths without downloading or displaying secrets."""
    resp = context.baseline_https or context.primary_response
    mod = "file_exposure_scanner"
    if resp is None:
        return [
            Finding(
                id="file_sensitive_exposure",
                name="Sensitive File & Endpoint Exposure",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.ERROR,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Public Web Paths",
                evidence="No baseline HTTP response available.",
                expected_behavior="Sensitive configuration, VCS, and backup files are inaccessible.",
                observed_behavior="Response unavailable.",
                explanation_id="file_sensitive_exposure",
                short_summary="Sensitive file checks could not run because the target did not respond.",
                recommended_remediation="Verify target reachability.",
                verification_instructions="Verify manually with curl -I <url>/.env",
                layer="Data Exposure",
                scanner_module=mod,
            )
        ]

    base_origin = resp.final_url.split("?")[0].rstrip("/") + "/"
    findings: list[Finding] = []

    # Check security.txt (safe passive well-known check)
    try:
        sec_txt = context.http_client.request(
            "GET",
            urljoin(base_origin, "/.well-known/security.txt"),
            follow_redirects=False,
            max_bytes=4096,
        )
        has_sec_txt = sec_txt.status_code == 200 and "contact:" in sec_txt.body_text.lower()
        findings.append(
            Finding(
                id="file_security_txt",
                name="security.txt Disclosure Policy",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.PASS if has_sec_txt else FindingStatus.WARNING,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="/.well-known/security.txt",
                evidence=f"GET /.well-known/security.txt -> HTTP {sec_txt.status_code}",
                expected_behavior="Optional RFC 9116 security.txt file providing vulnerability disclosure contact details.",
                observed_behavior="Valid security.txt found." if has_sec_txt else "No security.txt found (informational best practice).",
                explanation_id="file_security_txt",
                short_summary="RFC 9116 security.txt is " + ("present." if has_sec_txt else "not published (optional best practice)."),
                recommended_remediation="Publish /.well-known/security.txt with Contact and Expires fields so researchers can report issues safely.",
                verification_instructions=f"Run: curl -s {base_origin}.well-known/security.txt",
                layer="Data Exposure",
                scanner_module=mod,
                remediation_priority=None if has_sec_txt else "Recommended Improvements",
            )
        )
    except Exception:
        pass

    # Check /robots.txt passively for sensitive Disallow hints (never auto-crawls disallowed paths)
    try:
        robots = context.http_client.request(
            "GET",
            urljoin(base_origin, "/robots.txt"),
            follow_redirects=False,
            max_bytes=8192,
        )
        if robots.status_code == 200 and "disallow:" in robots.body_text.lower():
            disallows = [
                line.split(":", 1)[1].strip()
                for line in robots.body_text.splitlines()
                if line.lower().strip().startswith("disallow:") and line.split(":", 1)[1].strip()
            ]
            sensitive_hints = [
                d for d in disallows
                if any(k in d.lower() for k in ("admin", "backup", "config", "secret", "private", "internal", "debug", "staging", "db", "env"))
            ]
            if sensitive_hints:
                findings.append(
                    Finding(
                        id="file_robots_txt",
                        name="robots.txt Sensitive Path Hints",
                        category=Category.INFO_DISCLOSURE,
                        status=FindingStatus.WARNING,
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        affected_component="/robots.txt",
                        evidence="Disallowed sensitive-looking entries in public robots.txt: " + ", ".join(sanitize_evidence(s, 60) for s in sensitive_hints[:8]),
                        expected_behavior="robots.txt should not advertise sensitive admin/backup/internal routes; protect them with authentication instead.",
                        observed_behavior=f"Found {len(sensitive_hints)} sensitive-looking Disallow path(s) in public robots.txt.",
                        explanation_id="file_robots_txt",
                        short_summary="Public robots.txt lists admin/internal/backup paths (informational hint; robots.txt does not block access).",
                        recommended_remediation="Ensure every sensitive path listed in robots.txt enforces strict authentication/IP controls rather than relying on crawler exclusion.",
                        verification_instructions=f"Run: curl -s {base_origin}robots.txt",
                        layer="Data Exposure",
                        scanner_module=mod,
                        remediation_priority="Recommended Improvements",
                    )
                )
    except Exception:
        pass

    if context.config.mode == ScanMode.PASSIVE:
        findings.append(
            Finding(
                id="file_sensitive_exposure",
                name="Sensitive File & Backup Exposure",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component="Selected Public Paths (/.env, /.git/config, backups)",
                evidence="Skipped in Passive Assessment mode to avoid extra HTTP probes.",
                expected_behavior="Sensitive configuration, source-control, and backup paths return 403/404.",
                observed_behavior="Not tested in Passive mode.",
                explanation_id="file_sensitive_exposure",
                short_summary="Sensitive file probing requires Safe Active or Authorized Advanced mode.",
                recommended_remediation="Run Safe Active Assessment on an authorized target to verify /.env, /.git/config, and debug paths are blocked.",
                verification_instructions="Check web server rules blocking dotfiles (e.g., .env, .git).",
                layer="Data Exposure",
                scanner_module=mod,
            )
        )
        return findings

    exposed_confirmed: list[str] = []
    exposed_suspicious: list[str] = []
    checked_count = 0

    for path in SAFE_SENSITIVE_PATHS:
        if path in {"/.well-known/security.txt", "/robots.txt"}:
            continue
        checked_count += 1
        target_url = urljoin(base_origin, path)
        try:
            # Strict 4 KB cap; never save or display raw file contents
            probe = context.http_client.request(
                "GET",
                target_url,
                follow_redirects=False,
                max_bytes=4096,
            )
        except Exception:
            continue

        if probe.status_code != 200:
            continue

        ctype = probe.headers.get("content-type", "").lower()
        body = probe.body_text
        # Ignore soft-404 HTML pages unless path is /debug or /phpinfo.php
        is_html = "text/html" in ctype or "<html" in body[:200].lower()

        sig = _CONTENT_SIGNATURES.get(path)
        if sig and sig.search(body):
            exposed_confirmed.append(f"{path} (HTTP 200, {ctype or 'unknown type'}, signature matched — content redacted)")
        elif path in _NON_PUBLIC_SENSITIVE_PATHS and not is_html and len(body.strip()) > 0:
            exposed_suspicious.append(f"{path} (HTTP 200, {ctype or 'unknown type'}, non-HTML response — verify manually)")

    if exposed_confirmed:
        findings.append(
            Finding(
                id="file_sensitive_exposure",
                name="Sensitive File & Backup Exposure",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.FAIL,
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                affected_component="Publicly Accessible Sensitive Paths",
                evidence="Confirmed sensitive path exposure (contents NEVER stored/displayed): " + " | ".join(exposed_confirmed),
                expected_behavior="All sensitive config, VCS (.git), environment (.env), and debug paths return HTTP 403 or 404.",
                observed_behavior=f"Detected {len(exposed_confirmed)} accessible sensitive file(s).",
                explanation_id="file_sensitive_exposure",
                short_summary="Critical: Sensitive configuration or repository metadata appears publicly accessible.",
                recommended_remediation="Immediately remove or deny web access to dotfiles (.env, .git), rotate any exposed credentials, and block backup/debug files in server rules.",
                verification_instructions=f"Run: curl -I {base_origin}.env && curl -I {base_origin}.git/config (expect 403 or 404).",
                layer="Data Exposure",
                scanner_module=mod,
                remediation_priority="Immediate",
            )
        )
    elif exposed_suspicious:
        findings.append(
            Finding(
                id="file_sensitive_exposure",
                name="Sensitive File & Backup Exposure",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.WARNING,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                affected_component="Publicly Accessible Paths",
                evidence="Non-HTML HTTP 200 responses requiring verification: " + " | ".join(exposed_suspicious),
                expected_behavior="Non-public config/backup/debug paths return 403 or 404.",
                observed_behavior=f"Found {len(exposed_suspicious)} path(s) returning HTTP 200 non-HTML content.",
                explanation_id="file_sensitive_exposure",
                short_summary="One or more sensitive-looking paths returned HTTP 200 non-HTML responses; manual verification recommended.",
                recommended_remediation="Ensure configuration, actuator, and backup paths are restricted or return 404.",
                verification_instructions="Inspect the flagged path status and content-type in your server config.",
                layer="Data Exposure",
                scanner_module=mod,
                remediation_priority="High Priority",
            )
        )
    else:
        findings.append(
            Finding(
                id="file_sensitive_exposure",
                name="Sensitive File & Backup Exposure",
                category=Category.SENSITIVE_FILES,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="Selected Public Paths",
                evidence=f"Safely checked {checked_count} well-known sensitive paths (/.env, /.git/config, backups, debug/actuator); none exposed.",
                expected_behavior="Checked sensitive paths return non-200 or do not expose sensitive signatures.",
                observed_behavior="None of the checked sensitive paths exposed configuration or repository data.",
                explanation_id="file_sensitive_exposure",
                short_summary=f"All {checked_count} checked sensitive file paths were properly blocked or absent.",
                recommended_remediation="Keep server deny rules for dotfiles and backups in place.",
                verification_instructions=f"Run: curl -I {base_origin}.env",
                layer="Data Exposure",
                scanner_module=mod,
            )
        )

    return findings
