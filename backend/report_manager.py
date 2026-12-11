"""Report formatting and sanitized JSON export manager for SecureScan AI."""

from __future__ import annotations

import json
from typing import Any

from backend.scan_manager import ScanResult
from config.constants import APP_NAME, APP_VERSION


def build_json_report_dict(
    scan: ScanResult,
    ai_advice: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a sanitized, structured JSON report dictionary from a ScanResult.

    Never includes API keys, credentials, raw cookie values, session tokens, or secret file contents.
    """
    score = scan.score_summary
    cls = scan.classification_summary

    payload: dict[str, Any] = {
        "report_metadata": {
            "platform": APP_NAME,
            "version": APP_VERSION,
            "scan_id": scan.scan_id,
            "generated_at_utc": scan.timestamp_utc,
            "scan_duration_seconds": scan.duration_seconds,
        },
        "target": {
            "submitted_url": scan.target_url,
            "normalized_url": scan.normalized_url,
            "final_url": scan.final_url,
            "hostname": scan.hostname,
            "resolved_public_ips": list(scan.resolved_ips),
            "scan_mode": scan.mode.value,
            "http_status_code": scan.response_status_code,
        },
        "posture_summary": {
            "overall_security_score": score.overall_score,
            "security_status": score.security_status,
            "check_coverage_pct": score.check_coverage_pct,
            "weight_coverage_pct": score.weight_coverage_pct,
            "tested_checks": score.tested_checks,
            "applicable_checks": score.applicable_checks,
            "total_checks": score.total_checks,
            "counts_by_status": {
                "passed": cls.passed_count,
                "warning": cls.warning_count,
                "failed": cls.failed_count,
                "not_tested": cls.not_tested_count,
                "not_applicable": cls.not_applicable_count,
                "error": cls.error_count,
            },
            "risk_severity_counts": cls.risk_severity_counts,
            "methodology": score.methodology_explanation,
            "disclaimer": score.disclaimer,
        },
        "category_scores": [
            {
                "category": c.category,
                "weight": c.weight,
                "score": c.score,
                "tested_count": c.tested_count,
                "total_count": c.total_count,
                "passed_count": c.passed_count,
                "warning_count": c.warning_count,
                "failed_count": c.failed_count,
                "not_tested_count": c.not_tested_count,
                "not_applicable_count": c.not_applicable_count,
                "error_count": c.error_count,
            }
            for c in score.category_scores
        ],
        "findings": [f.to_dict() for f in scan.findings],
        "limitations": scan.limitations,
        "non_fatal_warnings": scan.errors,
    }

    if ai_advice:
        payload["ai_advisor_summary"] = ai_advice

    return payload


def export_json_string(scan: ScanResult, ai_advice: dict[str, Any] | None = None) -> str:
    """Serialize sanitized scan report to formatted JSON."""
    return json.dumps(build_json_report_dict(scan, ai_advice=ai_advice), indent=2)
