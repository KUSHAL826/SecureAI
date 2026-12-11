"""Deterministic local fallback explanations when Gemini API is unavailable or quota-limited."""

from __future__ import annotations

from ai.schemas import (
    AdvisorAnswerAI,
    ExecutiveAssessmentAI,
    FindingExplanationAI,
    RoadmapItemAI,
)
from backend.scan_manager import ScanResult
from config.constants import FindingStatus
from knowledge.remediation import build_educational_guide
from scanner.base import Finding


def fallback_finding_explanation(finding: Finding) -> FindingExplanationAI:
    """Generate structured FindingExplanationAI purely from verified local knowledge + scanner evidence."""
    beg = build_educational_guide(finding, expert_mode=False)
    exp = build_educational_guide(finding, expert_mode=True)

    return FindingExplanationAI(
        finding_id=finding.id,
        beginner_explanation=(
            f"{beg.what_is_it} {beg.why_exists} "
            f"Scanner result: {beg.what_scanner_found}"
        ),
        real_world_analogy=beg.why_introduced,
        technical_explanation=(
            f"{exp.what_is_it} {exp.how_it_works} "
            f"Observed: {finding.observed_behavior}"
        ),
        security_impact=f"Beginner view: {beg.security_impact} | Technical view: {exp.security_impact}",
        step_by_step_remediation=beg.step_by_step_remediation,
        config_example=beg.config_example or "# Review server configuration for this control.",
        verification_steps=[finding.verification_instructions],
        learn_next=beg.learn_next,
    )


def fallback_executive_assessment(scan: ScanResult) -> ExecutiveAssessmentAI:
    """Generate a factual executive summary and roadmap from scanner results without Gemini."""
    score = scan.score_summary
    cls = scan.classification_summary

    passed = [f.name for f in scan.findings if f.status == FindingStatus.PASS]
    issues = [
        f for f in scan.findings
        if f.status in (FindingStatus.FAIL, FindingStatus.WARNING)
    ]
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    issues.sort(key=lambda item: (0 if item.status == FindingStatus.FAIL else 1, sev_order.get(item.severity.value, 9)))

    summary = (
        f"SecureScan AI assessed {scan.hostname} in {scan.mode.value} mode, achieving an internal "
        f"posture indicator of {score.overall_score}/100 ({score.security_status}) across "
        f"{score.check_coverage_pct}% of applicable checks ({score.tested_checks}/{score.applicable_checks} tested). "
        f"Out of {cls.total_checks} total checks: {cls.passed_count} passed, {cls.warning_count} produced warnings, "
        f"{cls.failed_count} failed, and {cls.not_tested_count} were not tested in this mode."
    )

    relationships: list[str] = []
    by_id = {f.id: f for f in scan.findings}
    if by_id.get("hdr_hsts") and by_id.get("http_to_https_redirect"):
        relationships.append(
            "Transport security connects HTTP-to-HTTPS redirection, HSTS, and Cookie Secure flags: "
            "redirects upgrade initial visits while HSTS instructs browsers to skip unencrypted HTTP altogether."
        )
    if by_id.get("hdr_csp") and by_id.get("cookie_httponly_flag"):
        relationships.append(
            "XSS defense-in-depth pairs Content-Security-Policy (restricting unauthorized script execution) "
            "with HttpOnly cookies (preventing scripts from reading session tokens)."
        )
    if by_id.get("dns_spf") and by_id.get("dns_dmarc"):
        relationships.append(
            "Email anti-spoofing works as a chain: SPF authorizes sending servers while DMARC tells receivers "
            "to quarantine or reject unaligned spoofed messages."
        )
    if not relationships:
        relationships.append(
            "Defense-in-depth layers (Transport, Headers, Cookies, DNS, and Server Hygiene) reinforce one another "
            "so a weakness in one layer is mitigated by controls in the next."
        )

    roadmap: list[RoadmapItemAI] = []
    for f in issues[:12]:
        guide = build_educational_guide(f, expert_mode=False)
        roadmap.append(
            RoadmapItemAI(
                priority_tier=f.remediation_priority or "Recommended Improvements",
                finding_name=f.name,
                why_it_matters=guide.security_impact,
                steps_to_fix=guide.step_by_step_remediation,
                verification=f.verification_instructions,
                expected_outcome=f.expected_behavior,
            )
        )

    return ExecutiveAssessmentAI(
        executive_summary=summary,
        key_strengths=passed[:8] if passed else ["No passing controls recorded in this run."],
        top_weaknesses=[
            f"{f.name} ({f.status.value} / {f.severity.value}): {f.short_summary}"
            for f in issues[:6]
        ] or ["No failed or warning checks were detected among the executed tests."],
        finding_relationships=" ".join(relationships),
        prioritized_roadmap=roadmap,
        assessment_caveat=" ".join(scan.limitations[:2]),
    )


def fallback_advisor_answer(scan: ScanResult, question: str) -> AdvisorAnswerAI:
    """Answer user questions deterministically using verified scan findings + educational knowledge."""
    q_low = question.lower()
    matched: list[Finding] = []
    for f in scan.findings:
        haystack = f"{f.name} {f.category.value} {f.short_summary} {f.id}".lower()
        if any(word in haystack for word in q_low.split() if len(word) >= 3):
            matched.append(f)

    if not matched:
        matched = [
            f for f in scan.findings
            if f.status in (FindingStatus.FAIL, FindingStatus.WARNING)
        ][:3] or scan.findings[:3]

    top = matched[:4]
    parts = [
        f"Based strictly on the current scan of {scan.hostname} (Score: {scan.score_summary.overall_score}/100, {scan.mode.value}):"
    ]
    next_steps: list[str] = []
    for f in top:
        guide = build_educational_guide(f, expert_mode=False)
        parts.append(
            f"- **{f.name}** [{f.status.value} | {f.severity.value}]: {f.short_summary} "
            f"Why it matters: {guide.security_impact}"
        )
        next_steps.append(f"{f.name}: {f.recommended_remediation}")

    return AdvisorAnswerAI(
        answer="\n\n".join(parts),
        referenced_findings=[f.name for f in top],
        recommended_next_steps=next_steps[:5],
    )
