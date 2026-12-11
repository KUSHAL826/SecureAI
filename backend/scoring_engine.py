"""Deterministic security scoring and assessment coverage engine for SecureScan AI."""

from __future__ import annotations

from dataclasses import dataclass

from config.constants import CATEGORY_WEIGHTS, FindingStatus, Severity
from scanner.base import Finding

SCORING_DISCLAIMER = (
    "This score is an internal website security posture indicator derived strictly from "
    "the checks executed in this session. It is NOT a guarantee that a website is free "
    "from vulnerabilities, and untested/unauthenticated areas are excluded from the score."
)

_TESTED_STATUSES = {FindingStatus.PASS, FindingStatus.WARNING, FindingStatus.FAIL}


@dataclass
class CategoryScore:
    """Score and coverage metrics for a single security category."""

    category: str
    weight: int
    score: float | None  # None when 0 tested & applicable checks exist
    tested_count: int
    total_count: int
    passed_count: int
    warning_count: int
    failed_count: int
    not_tested_count: int
    not_applicable_count: int
    error_count: int


@dataclass
class ScoreSummary:
    """Overall posture score, coverage indicators, and category breakdown."""

    overall_score: float
    security_status: str
    status_color: str
    check_coverage_pct: float
    weight_coverage_pct: float
    tested_checks: int
    applicable_checks: int
    total_checks: int
    category_scores: list[CategoryScore]
    methodology_explanation: str
    disclaimer: str = SCORING_DISCLAIMER


def _check_credit(finding: Finding) -> float:
    """Return deterministic credit in [0.0, 1.0] for an actually tested finding."""
    if finding.status == FindingStatus.PASS:
        return 1.0
    if finding.status == FindingStatus.WARNING:
        if finding.severity == Severity.CRITICAL:
            return 0.15
        if finding.severity == Severity.HIGH:
            return 0.30
        if finding.severity == Severity.MEDIUM:
            return 0.50
        if finding.severity == Severity.LOW:
            return 0.70
        return 0.85  # Informational warning
    if finding.status == FindingStatus.FAIL:
        if finding.severity == Severity.CRITICAL:
            return 0.0
        if finding.severity == Severity.HIGH:
            return 0.05
        if finding.severity == Severity.MEDIUM:
            return 0.20
        if finding.severity == Severity.LOW:
            return 0.40
        return 0.50
    return 0.0


def _classify_posture(score: float, tested_checks: int) -> tuple[str, str]:
    if tested_checks == 0:
        return "Unassessed", "#64748B"
    if score >= 85:
        return "Strong Posture", "#10B981"
    if score >= 65:
        return "Moderate Posture", "#06B6D4"
    if score >= 45:
        return "Needs Attention", "#F59E0B"
    return "High Risk Posture", "#EF4444"


def calculate_security_score(findings: list[Finding]) -> ScoreSummary:
    """Calculate deterministic category scores, weighted overall score, and assessment coverage.

    Never counts NOT_TESTED, NOT_APPLICABLE, or ERROR checks as passing.
    """
    by_cat: dict[str, list[Finding]] = {cat: [] for cat in CATEGORY_WEIGHTS}
    for f in findings:
        by_cat.setdefault(f.category.value, []).append(f)

    category_scores: list[CategoryScore] = []
    weighted_sum = 0.0
    tested_weight_sum = 0

    total_tested = 0
    total_applicable = 0

    for cat_name, weight in CATEGORY_WEIGHTS.items():
        cat_findings = by_cat.get(cat_name, [])
        tested = [f for f in cat_findings if f.status in _TESTED_STATUSES]
        passed = sum(1 for f in cat_findings if f.status == FindingStatus.PASS)
        warning = sum(1 for f in cat_findings if f.status == FindingStatus.WARNING)
        failed = sum(1 for f in cat_findings if f.status == FindingStatus.FAIL)
        not_tested = sum(1 for f in cat_findings if f.status == FindingStatus.NOT_TESTED)
        not_applicable = sum(1 for f in cat_findings if f.status == FindingStatus.NOT_APPLICABLE)
        error = sum(1 for f in cat_findings if f.status == FindingStatus.ERROR)

        applicable_in_cat = len(cat_findings) - not_applicable
        total_tested += len(tested)
        total_applicable += applicable_in_cat

        if tested:
            raw_avg = sum(_check_credit(f) for f in tested) / len(tested)
            cat_score = round(raw_avg * 100.0, 1)
            weighted_sum += cat_score * weight
            tested_weight_sum += weight
        else:
            cat_score = None

        category_scores.append(
            CategoryScore(
                category=cat_name,
                weight=weight,
                score=cat_score,
                tested_count=len(tested),
                total_count=len(cat_findings),
                passed_count=passed,
                warning_count=warning,
                failed_count=failed,
                not_tested_count=not_tested,
                not_applicable_count=not_applicable,
                error_count=error,
            )
        )

    overall_score = round(weighted_sum / tested_weight_sum, 1) if tested_weight_sum > 0 else 0.0
    check_coverage = round((total_tested / total_applicable) * 100.0, 1) if total_applicable > 0 else 0.0
    weight_coverage = round(float(tested_weight_sum), 1)
    status_label, status_color = _classify_posture(overall_score, total_tested)

    methodology = (
        f"Score ({overall_score}/100) is the weighted average of the {tested_weight_sum}% category weight "
        f"that had tested & applicable checks ({total_tested} of {total_applicable} applicable checks). "
        "Untested, Not Applicable, and Errored checks are never counted as passing."
    )

    return ScoreSummary(
        overall_score=overall_score,
        security_status=status_label,
        status_color=status_color,
        check_coverage_pct=check_coverage,
        weight_coverage_pct=weight_coverage,
        tested_checks=total_tested,
        applicable_checks=total_applicable,
        total_checks=len(findings),
        category_scores=category_scores,
        methodology_explanation=methodology,
    )
