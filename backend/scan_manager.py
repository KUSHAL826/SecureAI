"""Scan orchestration manager executing all 12 security modules safely."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from backend.finding_classifier import ClassificationSummary, normalize_and_classify
from backend.scoring_engine import ScoreSummary, calculate_security_score
from config.constants import ScanMode
from scanner.access_control_scanner import run_access_control_scan
from scanner.api_scanner import run_api_scan
from scanner.auth_scanner import run_auth_scan
from scanner.base import Finding, SafeHttpClient, ScanConfig, ScanContext
from scanner.config_scanner import run_config_scan
from scanner.cookie_scanner import run_cookie_scan
from scanner.cors_scanner import run_cors_scan
from scanner.csrf_scanner import run_csrf_scan
from scanner.curl_scanner import run_curl_scan
from scanner.disclosure_scanner import run_disclosure_scan
from scanner.dns_scanner import run_dns_scan
from scanner.file_exposure_scanner import run_file_exposure_scan
from scanner.header_scanner import run_header_scan
from scanner.https_scanner import run_https_scan
from scanner.methods_scanner import run_methods_scan
from scanner.ssl_scanner import run_ssl_scan
from scanner.ssrf_surface_scanner import run_ssrf_surface_scan


@dataclass
class ScanResult:
    """Complete immutable snapshot of a single assessment run held in session state."""

    scan_id: str
    target_url: str
    normalized_url: str
    hostname: str
    resolved_ips: tuple[str, ...]
    mode: ScanMode
    timestamp_utc: str
    duration_seconds: float
    findings: list[Finding]
    score_summary: ScoreSummary
    classification_summary: ClassificationSummary
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    response_status_code: int | None = None
    final_url: str = ""


SCANNER_PIPELINE: list[tuple[str, Callable[[ScanContext], list[Finding]]]] = [
    ("HTTPS & Mixed Content", run_https_scan),
    ("SSL/TLS Certificate & Protocol", run_ssl_scan),
    ("Curl Raw Wire & Protocol Check", run_curl_scan),
    ("HTTP Security Headers & CSP", run_header_scan),
    ("Cookie Security", run_cookie_scan),
    ("CORS Configuration", run_cors_scan),
    ("CSRF Protection & Forms", run_csrf_scan),
    ("DNS, SPF, DMARC, CAA & DNSSEC", run_dns_scan),
    ("Information Disclosure", run_disclosure_scan),
    ("Sensitive File Exposure", run_file_exposure_scan),
    ("HTTP Methods", run_methods_scan),
    ("API Security Indicators", run_api_scan),
    ("SSRF Surface, SRI & Link Hygiene", run_ssrf_surface_scan),
    ("Authentication & Session", run_auth_scan),
    ("Access Control Assessment", run_access_control_scan),
    ("Web Configuration", run_config_scan),
]


def _build_limitations(config: ScanConfig, context: ScanContext) -> list[str]:
    limitations = [
        "Assessment reflects only the provided URL and bounded allowlisted checks; it is not an exhaustive crawl or full source-code audit.",
        "Non-destructive safety policy: no exploit payloads, brute-force attacks, or denial-of-service probes were executed.",
        "Cipher suite enumeration and server-internal business logic checks are outside external black-box header/handshake inspection.",
    ]
    if config.mode == ScanMode.PASSIVE:
        limitations.append(
            "Passive Assessment mode skipped active probes (OPTIONS method check, sensitive path probing, API doc discovery, CORS origin reflection)."
        )
    if config.mode != ScanMode.AUTHORIZED_ADVANCED:
        limitations.append(
            "Authenticated access control (BOLA/BFLA/RBAC) checks were not executed; Authorized Advanced mode with dedicated test accounts is required."
        )
    if not (config.dkim_selector or "").strip():
        limitations.append("DKIM was not evaluated because no domain-specific DKIM selector was provided.")
    if context.errors:
        limitations.append(f"{len(context.errors)} non-fatal network/module warning(s) occurred during scanning.")
    return limitations


def execute_scan(
    config: ScanConfig,
    *,
    request_timeout: float | None = None,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> ScanResult:
    """Execute the full security assessment pipeline for an authorized, SSRF-validated target."""
    start = time.perf_counter()
    http_client = SafeHttpClient(timeout=request_timeout) if request_timeout else SafeHttpClient()
    context = ScanContext(
        config=config,
        http_client=http_client,
        progress_callback=progress_callback,
    )

    all_findings: list[Finding] = []
    total_steps = len(SCANNER_PIPELINE)

    for idx, (label, runner) in enumerate(SCANNER_PIPELINE, start=1):
        if progress_callback:
            progress_callback(label, idx - 1, total_steps)
        try:
            mod_findings = runner(context)
            all_findings.extend(mod_findings)
        except Exception as exc:
            context.errors.append(f"{label} failed unexpectedly: {exc}")
        if progress_callback:
            progress_callback(label, idx, total_steps)

    normalized_findings, class_summary = normalize_and_classify(all_findings)
    score_summary = calculate_security_score(normalized_findings)
    duration = round(time.perf_counter() - start, 2)

    resp = context.baseline_https or context.primary_response
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target_url=config.target.original_url,
        normalized_url=config.target.normalized_url,
        hostname=config.target.hostname,
        resolved_ips=config.target.resolved_ips,
        mode=config.mode,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        duration_seconds=duration,
        findings=normalized_findings,
        score_summary=score_summary,
        classification_summary=class_summary,
        errors=context.errors,
        limitations=_build_limitations(config, context),
        response_status_code=resp.status_code if resp else None,
        final_url=resp.final_url if resp else config.target.normalized_url,
    )
