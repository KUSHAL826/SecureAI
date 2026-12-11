"""Unified 15-point educational guide builder merging knowledge base entries with live scanner findings."""

from __future__ import annotations

from dataclasses import dataclass

from knowledge.security_headers import HEADER_AND_TLS_KNOWLEDGE
from knowledge.vulnerabilities import VULNERABILITY_KNOWLEDGE
from scanner.base import Finding


ALL_KNOWLEDGE: dict[str, dict] = {
    **HEADER_AND_TLS_KNOWLEDGE,
    **VULNERABILITY_KNOWLEDGE,
}


@dataclass
class EducationalGuide:
    """Complete 15-section educational breakdown tailored to Beginner or Expert mode."""

    title: str
    mode: str  # "beginner" or "expert"
    what_is_it: str
    why_introduced: str
    why_exists: str
    how_it_works: str
    why_implement: str
    if_missing: str
    if_misconfigured: str
    what_scanner_found: str
    supporting_evidence: str
    expected_vs_observed: str
    security_impact: str
    how_to_fix: str
    step_by_step_remediation: list[str]
    verification_instructions: str
    config_example: str
    learn_next: str


def build_educational_guide(finding: Finding, *, expert_mode: bool = False) -> EducationalGuide:
    """Build all 15 required educational sections combining knowledge base + live scanner evidence."""
    mode_key = "expert" if expert_mode else "beginner"
    entry = ALL_KNOWLEDGE.get(finding.explanation_id)

    if entry is None:
        return EducationalGuide(
            title=finding.name,
            mode=mode_key,
            what_is_it=finding.short_summary,
            why_introduced="Introduced as a defensive web security control.",
            why_exists="Protects users and applications against common configuration weaknesses.",
            how_it_works=finding.expected_behavior,
            why_implement="Reduces exposure and strengthens overall security posture.",
            if_missing=finding.expected_behavior,
            if_misconfigured=finding.observed_behavior,
            what_scanner_found=f"[{finding.status.value}] {finding.short_summary}",
            supporting_evidence=finding.evidence or "No additional evidence recorded.",
            expected_vs_observed=f"Expected: {finding.expected_behavior}\nObserved: {finding.observed_behavior}",
            security_impact=f"Severity: {finding.severity.value} | Confidence: {finding.confidence.value}",
            how_to_fix=finding.recommended_remediation,
            step_by_step_remediation=[finding.recommended_remediation],
            verification_instructions=finding.verification_instructions,
            config_example="# Review server/application documentation for this control.",
            learn_next="OWASP Web Security Testing Guide.",
        )

    section = entry[mode_key]
    return EducationalGuide(
        title=entry["title"],
        mode=mode_key,
        what_is_it=section["what_is_it"],
        why_introduced=section["why_introduced"],
        why_exists=section["why_exists"],
        how_it_works=section["how_it_works"],
        why_implement=section["why_implement"],
        if_missing=section["if_missing"],
        if_misconfigured=section["if_misconfigured"],
        what_scanner_found=f"[{finding.status.value} • {finding.severity.value} • Confidence: {finding.confidence.value}] {finding.short_summary}",
        supporting_evidence=finding.evidence or "No extra evidence recorded.",
        expected_vs_observed=f"Expected: {finding.expected_behavior}\nObserved: {finding.observed_behavior}",
        security_impact=section["impact"],
        how_to_fix=finding.recommended_remediation,
        step_by_step_remediation=list(section["fix_steps"]),
        verification_instructions=finding.verification_instructions,
        config_example=entry.get("config_example", ""),
        learn_next=section["learn_next"],
    )
