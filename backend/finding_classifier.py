"""Standardized finding classification, validation, and remediation grouping."""

from __future__ import annotations

from dataclasses import dataclass

from config.constants import FindingStatus, Severity
from scanner.base import Finding

PRIORITY_BUCKETS = [
    "Immediate",
    "High Priority",
    "Medium Priority",
    "Recommended Improvements",
]


@dataclass
class ClassificationSummary:
    """Aggregated counts and grouped remediation items for a scan."""

    total_checks: int
    passed_count: int
    warning_count: int
    failed_count: int
    not_tested_count: int
    not_applicable_count: int
    error_count: int
    risk_severity_counts: dict[str, int]
    remediation_groups: dict[str, list[Finding]]


def _infer_priority(finding: Finding) -> str:
    if finding.remediation_priority in PRIORITY_BUCKETS:
        return finding.remediation_priority
    if finding.severity == Severity.CRITICAL:
        return "Immediate"
    if finding.severity == Severity.HIGH:
        return "High Priority"
    if finding.severity == Severity.MEDIUM:
        return "Medium Priority"
    return "Recommended Improvements"


def normalize_and_classify(findings: list[Finding]) -> tuple[list[Finding], ClassificationSummary]:
    """Validate finding invariants (never classify NOT_TESTED/ERROR/NOT_APPLICABLE as PASS) and summarize."""
    passed = 0
    warning = 0
    failed = 0
    not_tested = 0
    not_applicable = 0
    error = 0

    risk_counts = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    }

    remediation_groups: dict[str, list[Finding]] = {b: [] for b in PRIORITY_BUCKETS}

    for f in findings:
        # Enforce strict status/priority consistency
        if f.status == FindingStatus.PASS:
            passed += 1
            f.remediation_priority = None
        elif f.status == FindingStatus.WARNING:
            warning += 1
            risk_counts[f.severity.value] = risk_counts.get(f.severity.value, 0) + 1
            prio = _infer_priority(f)
            f.remediation_priority = prio
            remediation_groups[prio].append(f)
        elif f.status == FindingStatus.FAIL:
            failed += 1
            risk_counts[f.severity.value] = risk_counts.get(f.severity.value, 0) + 1
            prio = _infer_priority(f)
            f.remediation_priority = prio
            remediation_groups[prio].append(f)
        elif f.status == FindingStatus.NOT_TESTED:
            not_tested += 1
            f.remediation_priority = None
        elif f.status == FindingStatus.NOT_APPLICABLE:
            not_applicable += 1
            f.remediation_priority = None
        elif f.status == FindingStatus.ERROR:
            error += 1
            f.remediation_priority = None

    summary = ClassificationSummary(
        total_checks=len(findings),
        passed_count=passed,
        warning_count=warning,
        failed_count=failed,
        not_tested_count=not_tested,
        not_applicable_count=not_applicable,
        error_count=error,
        risk_severity_counts=risk_counts,
        remediation_groups=remediation_groups,
    )
    return findings, summary
