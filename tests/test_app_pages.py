"""Tests verifying Gemini key redaction and all 9 Streamlit page renderers."""

from unittest.mock import patch

import streamlit as st

from ai.gemini_service import GeminiAdvisorService, _redact_api_key_from_error
from backend.finding_classifier import normalize_and_classify
from backend.scan_manager import ScanResult
from backend.scoring_engine import calculate_security_score
from config.constants import PAGES, ScanMode
from config.settings import AppSettings
from frontend.ai_advisor import render_ai_advisor_page
from frontend.assessment import render_assessment_page
from frontend.dashboard import render_overview_page
from frontend.learning_center import render_learning_center_page
from frontend.new_scan import render_new_scan_page
from frontend.reports import render_reports_page
from frontend.roadmap import render_roadmap_page
from frontend.settings import render_settings_page
from frontend.vulnerabilities import render_vulnerabilities_page
from scanner.base import HttpResponseData, SafeHttpClient, ScanConfig, ScanContext
from scanner.header_scanner import run_header_scan
from scanner.url_validator import ValidatedTarget


def _sample_scan() -> ScanResult:
    target = ValidatedTarget(
        original_url="https://example.com",
        normalized_url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        path="/",
        query="",
        resolved_ips=("93.184.216.34",),
    )
    resp = HttpResponseData(
        url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        headers={"content-type": "text/html", "x-content-type-options": "nosniff"},
        raw_set_cookies=[],
        body_text="<html><body>ok</body></html>",
        body_truncated=False,
        redirect_chain=[],
        elapsed_ms=15.0,
    )
    ctx = ScanContext(
        config=ScanConfig(target=target, mode=ScanMode.PASSIVE, authorization_confirmed=True),
        http_client=SafeHttpClient(),
        baseline_https=resp,
        primary_response=resp,
    )
    findings, cls = normalize_and_classify(run_header_scan(ctx))
    score = calculate_security_score(findings)
    return ScanResult(
        scan_id="scan001",
        target_url="https://example.com",
        normalized_url="https://example.com/",
        hostname="example.com",
        resolved_ips=("93.184.216.34",),
        mode=ScanMode.PASSIVE,
        timestamp_utc="2026-01-01 00:00:00 UTC",
        duration_seconds=0.3,
        findings=findings,
        score_summary=score,
        classification_summary=cls,
    )


def test_gemini_error_redacts_api_key_and_handles_quota(monkeypatch):
    fake_key = "AIzaSySecretKeyNeverExpose12345"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)

    redacted = _redact_api_key_from_error(f"Error with key={fake_key}", fake_key)
    assert fake_key not in redacted

    quota_msg = _redact_api_key_from_error("429 RESOURCE_EXHAUSTED quota exceeded", fake_key)
    assert "quota" in quota_msg.lower()
    assert fake_key not in quota_msg

    settings = AppSettings(enable_ai=True)
    assert settings.masked_key_status() == "Configured (****2345)"
    assert fake_key not in settings.masked_key_status()

    advisor = GeminiAdvisorService(settings)
    with patch("ai.gemini_service.run_executive_assessment_chain", side_effect=RuntimeError("429 quota exceeded")):
        resp = advisor.generate_executive_assessment(_sample_scan())
        assert resp.source == "fallback"
        assert "quota" in resp.notice.lower()
        assert fake_key not in resp.notice


def test_all_nine_pages_render_with_and_without_scan():
    from pathlib import Path
    from streamlit.testing.v1 import AppTest

    assert len(PAGES) == 9
    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=90)
    at.run(timeout=90)
    assert not at.exception, at.exception

    # Seed a verified scan in session_state and step through all 9 pages cleanly
    at.session_state["current_scan"] = _sample_scan()
    for page in PAGES:
        at.session_state["current_page"] = page
        at.run(timeout=60)
        assert not at.exception, f"Exception on page {page}: {at.exception}"
