"""Pydantic schemas for structured Gemini AI responses in SecureScan AI."""

from __future__ import annotations

from pydantic import BaseModel, Field


class FindingExplanationAI(BaseModel):
    """Structured beginner + technical explanation generated for a verified scanner finding."""

    finding_id: str = Field(description="Exact finding ID from the scanner output.")
    beginner_explanation: str = Field(
        description="Clear, jargon-free explanation understandable by someone with no cybersecurity background."
    )
    real_world_analogy: str = Field(
        description="Relatable everyday analogy explaining why this control matters."
    )
    technical_explanation: str = Field(
        description="Accurate technical explanation referencing the observed evidence and expected behavior."
    )
    security_impact: str = Field(
        description="Concrete consequences if missing or misconfigured, without exaggerating or inventing unproven exploits."
    )
    step_by_step_remediation: list[str] = Field(
        description="Ordered, actionable steps to fix or harden the configuration."
    )
    config_example: str = Field(
        description="Safe configuration snippet or header example illustrating the fix."
    )
    verification_steps: list[str] = Field(
        description="Commands or browser DevTools steps to verify the fix."
    )
    learn_next: str = Field(
        description="Recommended next security concept for the developer to study."
    )


class RoadmapItemAI(BaseModel):
    """Single prioritized remediation action."""

    priority_tier: str = Field(
        description="One of: Immediate, High Priority, Medium Priority, Recommended Improvements"
    )
    finding_name: str = Field(description="Exact finding name from the scanner results.")
    why_it_matters: str = Field(description="Short plain-English explanation of business/security impact.")
    steps_to_fix: list[str] = Field(description="Concrete steps to remediate.")
    verification: str = Field(description="How to verify the fix worked.")
    expected_outcome: str = Field(description="Security posture improvement after fixing.")


class ExecutiveAssessmentAI(BaseModel):
    """Structured overall scan summary, cross-finding analysis, and prioritized roadmap."""

    executive_summary: str = Field(
        description="Concise plain-English summary of the scanned website's posture based strictly on verified findings."
    )
    key_strengths: list[str] = Field(
        description="Controls that passed verification in the current scan."
    )
    top_weaknesses: list[str] = Field(
        description="Most important failed or warning findings actually observed by the scanner."
    )
    finding_relationships: str = Field(
        description="How observed findings interact (e.g., HTTP redirect + HSTS + Secure cookies, or CSP + HttpOnly cookies)."
    )
    prioritized_roadmap: list[RoadmapItemAI] = Field(
        description="Prioritized remediation items derived strictly from FAIL and WARNING findings."
    )
    assessment_caveat: str = Field(
        description="Clear reminder of scan limitations and untested areas."
    )


class AdvisorAnswerAI(BaseModel):
    """Structured response to a user's interactive question on the AI Security Advisor page."""

    answer: str = Field(
        description="Clear, educational answer grounded strictly in the current scan results and security best practices."
    )
    referenced_findings: list[str] = Field(
        description="Exact names of scanner findings referenced in the answer."
    )
    recommended_next_steps: list[str] = Field(
        description="Practical next actions for the user."
    )
