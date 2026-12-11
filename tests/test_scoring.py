"""Unit tests for deterministic scoring engine, weights, coverage, and finding classification."""

from backend.finding_classifier import normalize_and_classify
from backend.scoring_engine import calculate_security_score
from config.constants import CATEGORY_WEIGHTS, Category, Confidence, FindingStatus, Severity
from scanner.base import Finding


def _make_finding(
    fid: str,
    cat: Category,
    status: FindingStatus,
    severity: Severity = Severity.INFO,
) -> Finding:
    return Finding(
        id=fid,
        name=fid,
        category=cat,
        status=status,
        severity=severity,
        confidence=Confidence.HIGH,
        affected_component="Test",
        evidence="Evidence",
        expected_behavior="Expected",
        observed_behavior="Observed",
        explanation_id="hdr_csp",
        short_summary="Summary",
        recommended_remediation="Fix",
        verification_instructions="Verify",
        layer="Browser",
        scanner_module="test",
    )


def test_category_weights_sum_to_100():
    assert sum(CATEGORY_WEIGHTS.values()) == 100


def test_untested_and_errored_never_count_as_passing():
    findings = [
        _make_finding("f1", Category.HTTPS_TLS, FindingStatus.PASS),
        _make_finding("f2", Category.ACCESS_CONTROL, FindingStatus.NOT_TESTED),
        _make_finding("f3", Category.CORS, FindingStatus.ERROR),
        _make_finding("f4", Category.COOKIES, FindingStatus.NOT_APPLICABLE),
    ]
    _, cls = normalize_and_classify(findings)
    assert cls.passed_count == 1
    assert cls.not_tested_count == 1
    assert cls.error_count == 1
    assert cls.not_applicable_count == 1

    score = calculate_security_score(findings)
    # Only HTTPS_TLS (weight 15) has a tested & applicable check
    assert score.overall_score == 100.0
    assert score.weight_coverage_pct == 15.0
    # Applicable checks = 4 total - 1 NOT_APPLICABLE = 3; tested = 1
    assert score.tested_checks == 1
    assert score.applicable_checks == 3
    assert score.check_coverage_pct == 33.3

    by_cat = {c.category: c for c in score.category_scores}
    assert by_cat[Category.ACCESS_CONTROL.value].score is None
    assert by_cat[Category.CORS.value].score is None
    assert by_cat[Category.COOKIES.value].score is None


def test_zero_tested_checks_returns_unassessed():
    findings = [
        _make_finding("f1", Category.ACCESS_CONTROL, FindingStatus.NOT_TESTED),
    ]
    score = calculate_security_score(findings)
    assert score.overall_score == 0.0
    assert score.security_status == "Unassessed"


def test_failures_reduce_category_and_overall_score():
    findings = [
        _make_finding("h1", Category.HTTPS_TLS, FindingStatus.PASS),
        _make_finding("c1", Category.SECURITY_HEADERS, FindingStatus.FAIL, Severity.CRITICAL),
    ]
    score = calculate_security_score(findings)
    # HTTPS_TLS=100 (weight 15), SECURITY_HEADERS=0 (weight 15) -> average 50.0
    assert score.overall_score == 50.0
    assert score.weight_coverage_pct == 30.0
