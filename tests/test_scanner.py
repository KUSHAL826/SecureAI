"""Unit tests for security scanner modules, AI fallback, and PDF/JSON report safety."""

from unittest.mock import MagicMock

from ai.gemini_service import GeminiAdvisorService
from backend.finding_classifier import normalize_and_classify
from backend.report_manager import export_json_string
from backend.scan_manager import ScanResult
from backend.scoring_engine import calculate_security_score
from config.constants import FindingStatus, ScanMode, Severity
from config.settings import AppSettings
from reports.pdf_generator import generate_pdf_report
from scanner.access_control_scanner import run_access_control_scan
from scanner.base import HttpResponseData, SafeHttpClient, ScanConfig, ScanContext
from scanner.cookie_scanner import run_cookie_scan
from scanner.cors_scanner import run_cors_scan
from scanner.file_exposure_scanner import run_file_exposure_scan
from scanner.header_scanner import run_header_scan
from scanner.url_validator import ValidatedTarget


def _dummy_target() -> ValidatedTarget:
    return ValidatedTarget(
        original_url="https://example.com",
        normalized_url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        path="/",
        query="",
        resolved_ips=("93.184.216.34",),
    )


def _dummy_context(
    mode: ScanMode = ScanMode.PASSIVE,
    headers: dict[str, str] | None = None,
    raw_cookies: list[str] | None = None,
    body: str = "<html><body>Hello</body></html>",
) -> ScanContext:
    resp = HttpResponseData(
        url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        headers=headers or {"content-type": "text/html"},
        raw_set_cookies=raw_cookies or [],
        body_text=body,
        body_truncated=False,
        redirect_chain=[],
        elapsed_ms=25.0,
    )
    cfg = ScanConfig(target=_dummy_target(), mode=mode, authorization_confirmed=True)
    ctx = ScanContext(config=cfg, http_client=SafeHttpClient(), baseline_https=resp, primary_response=resp)
    return ctx


def test_header_scanner_evaluates_weak_csp_and_missing_headers():
    ctx = _dummy_context(
        headers={
            "content-type": "text/html",
            "content-security-policy": "default-src * 'unsafe-inline'",
            "strict-transport-security": "max-age=0",
        }
    )
    findings = {f.id: f for f in run_header_scan(ctx)}
    assert findings["hdr_csp"].status == FindingStatus.WARNING
    assert "unsafe-inline" in findings["hdr_csp"].observed_behavior
    assert findings["hdr_hsts"].status == FindingStatus.FAIL
    assert findings["hdr_xcto"].status == FindingStatus.FAIL


def test_cookie_scanner_never_stores_raw_cookie_values():
    secret_token = "SUPER_SECRET_SESSION_VALUE_987654"
    ctx = _dummy_context(
        raw_cookies=[f"session_id={secret_token}; Path=/"]
    )
    findings = run_cookie_scan(ctx)
    assert any(f.id == "cookie_secure_flag" and f.status == FindingStatus.FAIL for f in findings)
    assert any(f.id == "cookie_httponly_flag" and f.status == FindingStatus.FAIL for f in findings)
    for f in findings:
        assert secret_token not in f.evidence
        assert secret_token not in f.observed_behavior


def test_cors_wildcard_alone_is_not_classified_as_fail():
    ctx = _dummy_context(
        mode=ScanMode.PASSIVE,
        headers={"content-type": "application/json", "access-control-allow-origin": "*"},
    )
    findings = run_cors_scan(ctx)
    assert len(findings) == 1
    assert findings[0].status == FindingStatus.WARNING
    assert findings[0].severity == Severity.INFO


def test_cors_reflected_origin_with_credentials_is_high_fail():
    ctx = _dummy_context(mode=ScanMode.SAFE_ACTIVE)
    mock_probe = HttpResponseData(
        url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        headers={
            "access-control-allow-origin": "https://securescan-origin-check.example",
            "access-control-allow-credentials": "true",
        },
        raw_set_cookies=[],
        body_text="",
        body_truncated=False,
        redirect_chain=[],
        elapsed_ms=10.0,
    )
    ctx.http_client = MagicMock()
    ctx.http_client.request.return_value = mock_probe
    findings = run_cors_scan(ctx)
    assert findings[0].status == FindingStatus.FAIL
    assert findings[0].severity == Severity.HIGH


def test_file_exposure_passive_mode_skips_active_probes():
    ctx = _dummy_context(mode=ScanMode.PASSIVE)
    ctx.http_client = MagicMock()
    ctx.http_client.request.side_effect = Exception("skip security.txt")
    findings = run_file_exposure_scan(ctx)
    assert any(f.id == "file_sensitive_exposure" and f.status == FindingStatus.NOT_TESTED for f in findings)


def test_access_control_returns_not_tested_without_advanced_setup():
    ctx = _dummy_context(mode=ScanMode.SAFE_ACTIVE)
    findings = run_access_control_scan(ctx)
    assert findings[0].status == FindingStatus.NOT_TESTED


def test_gemini_fallback_and_reports_generation(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    ctx = _dummy_context(
        headers={"content-type": "text/html", "x-powered-by": "Express"}
    )
    findings = run_header_scan(ctx)
    norm, cls = normalize_and_classify(findings)
    score = calculate_security_score(norm)
    scan = ScanResult(
        scan_id="test1234",
        target_url="https://example.com",
        normalized_url="https://example.com/",
        hostname="example.com",
        resolved_ips=("93.184.216.34",),
        mode=ScanMode.PASSIVE,
        timestamp_utc="2026-01-01 00:00:00 UTC",
        duration_seconds=0.5,
        findings=norm,
        score_summary=score,
        classification_summary=cls,
    )

    settings = AppSettings(enable_ai=True)
    advisor = GeminiAdvisorService(settings)
    exec_resp = advisor.generate_executive_assessment(scan)
    assert exec_resp.source == "fallback"
    assert "example.com" in exec_resp.data.executive_summary

    qa_resp = advisor.answer_question(scan, "Why is CSP important?")
    assert qa_resp.source == "fallback"
    assert qa_resp.data.answer

    json_out = export_json_string(scan, ai_advice=exec_resp.data.model_dump())
    assert '"hostname": "example.com"' in json_out

    pdf_bytes = generate_pdf_report(scan, ai_summary=exec_resp.data.model_dump())
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1500
