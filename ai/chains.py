"""LangChain structured output chains for SecureScan AI."""

from __future__ import annotations

from langchain_core.prompts import ChatPromptTemplate

from ai.prompts import (
    SYSTEM_GUARDRAILS,
    serialize_finding_for_prompt,
    serialize_scan_for_prompt,
)
from ai.schemas import (
    AdvisorAnswerAI,
    ExecutiveAssessmentAI,
    FindingExplanationAI,
)
from backend.scan_manager import ScanResult
from scanner.base import Finding


def run_finding_explanation_chain(llm: object, finding: Finding, target_hostname: str) -> FindingExplanationAI:
    """Invoke LangChain structured output chain to explain a single verified finding."""
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", SYSTEM_GUARDRAILS),
            (
                "human",
                "Explain the following verified scanner finding for both a beginner and a technical developer. "
                "Keep finding_id equal to '{finding_id}'.\n\n{finding_payload}",
            ),
        ]
    )
    structured_llm = llm.with_structured_output(FindingExplanationAI)
    chain = prompt | structured_llm
    return chain.invoke(
        {
            "finding_id": finding.id,
            "finding_payload": serialize_finding_for_prompt(finding, target_hostname),
        }
    )


def run_executive_assessment_chain(llm: object, scan: ScanResult) -> ExecutiveAssessmentAI:
    """Invoke LangChain structured output chain for scan summary, finding relationships, and roadmap."""
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", SYSTEM_GUARDRAILS),
            (
                "human",
                "Generate an executive security summary, explain relationships between findings, "
                "and produce a prioritized remediation roadmap strictly from these verified scan results:\n\n{scan_payload}",
            ),
        ]
    )
    structured_llm = llm.with_structured_output(ExecutiveAssessmentAI)
    chain = prompt | structured_llm
    return chain.invoke({"scan_payload": serialize_scan_for_prompt(scan)})


def run_advisor_qa_chain(llm: object, scan: ScanResult, question: str) -> AdvisorAnswerAI:
    """Invoke LangChain structured output chain to answer a user's question grounded in scan results."""
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", SYSTEM_GUARDRAILS),
            (
                "human",
                "Verified scan data:\n{scan_payload}\n\n"
                "User question (answer clearly and accurately without inventing findings): {question}",
            ),
        ]
    )
    structured_llm = llm.with_structured_output(AdvisorAnswerAI)
    chain = prompt | structured_llm
    return chain.invoke(
        {
            "scan_payload": serialize_scan_for_prompt(scan),
            "question": question.strip()[:1000],
        }
    )
