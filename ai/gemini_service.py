"""Google Gemini API wrapper with graceful quota/network fallback and secret-safe error handling."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, TypeVar

from ai.chains import (
    run_advisor_qa_chain,
    run_executive_assessment_chain,
    run_finding_explanation_chain,
)
from ai.fallback import (
    fallback_advisor_answer,
    fallback_executive_assessment,
    fallback_finding_explanation,
)
from ai.schemas import (
    AdvisorAnswerAI,
    ExecutiveAssessmentAI,
    FindingExplanationAI,
)
from backend.scan_manager import ScanResult
from config.settings import AppSettings
from scanner.base import Finding

T = TypeVar("T")


@dataclass
class AIResponse(Generic[T]):
    """Wrapper indicating whether output came from live Gemini or local fallback."""

    data: T
    source: str  # "gemini" or "fallback"
    model_used: str
    notice: str = ""


def _redact_api_key_from_error(err_msg: str, api_key: str) -> str:
    """Ensure an API key can never leak inside an exception string shown to the UI."""
    cleaned = str(err_msg)
    if api_key and api_key in cleaned:
        cleaned = cleaned.replace(api_key, "[REDACTED_KEY]")
    if "quota" in cleaned.lower() or "429" in cleaned or "resource_exhausted" in cleaned.lower():
        return "Gemini API quota limit reached — showing deterministic local security explanations instead."
    if "api_key" in cleaned.lower() or "permission" in cleaned.lower() or "403" in cleaned or "401" in cleaned:
        return "Gemini API authentication failed — verify GEMINI_API_KEY in Streamlit secrets or environment."
    return f"Gemini AI temporarily unavailable ({cleaned[:140]}) — using local educational fallback."


class GeminiAdvisorService:
    """High-level AI service used by Streamlit pages without ever leaking keys or repeating calls."""

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings

    def _build_llm(self) -> tuple[object | None, str]:
        if not self.settings.enable_ai:
            return None, "AI explanations disabled in Settings — using local educational knowledge base."

        api_key = self.settings.get_gemini_api_key()
        if not api_key:
            return None, "GEMINI_API_KEY not configured — using local educational knowledge base."

        try:
            from langchain_google_genai import ChatGoogleGenerativeAI

            llm = ChatGoogleGenerativeAI(
                model=self.settings.gemini_model,
                google_api_key=api_key,
                temperature=0.2,
                max_retries=1,
                timeout=30,
            )
            return llm, ""
        except Exception as exc:
            return None, _redact_api_key_from_error(str(exc), api_key)

    def explain_finding(self, finding: Finding, target_hostname: str) -> AIResponse[FindingExplanationAI]:
        llm, reason = self._build_llm()
        if llm is None:
            return AIResponse(
                data=fallback_finding_explanation(finding),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=reason,
            )

        api_key = self.settings.get_gemini_api_key()
        try:
            result = run_finding_explanation_chain(llm, finding, target_hostname)
            return AIResponse(
                data=result,
                source="gemini",
                model_used=self.settings.gemini_model,
            )
        except Exception as exc:
            return AIResponse(
                data=fallback_finding_explanation(finding),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=_redact_api_key_from_error(str(exc), api_key),
            )

    def generate_executive_assessment(self, scan: ScanResult) -> AIResponse[ExecutiveAssessmentAI]:
        llm, reason = self._build_llm()
        if llm is None:
            return AIResponse(
                data=fallback_executive_assessment(scan),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=reason,
            )

        api_key = self.settings.get_gemini_api_key()
        try:
            result = run_executive_assessment_chain(llm, scan)
            return AIResponse(
                data=result,
                source="gemini",
                model_used=self.settings.gemini_model,
            )
        except Exception as exc:
            return AIResponse(
                data=fallback_executive_assessment(scan),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=_redact_api_key_from_error(str(exc), api_key),
            )

    def answer_question(self, scan: ScanResult, question: str) -> AIResponse[AdvisorAnswerAI]:
        llm, reason = self._build_llm()
        if llm is None:
            return AIResponse(
                data=fallback_advisor_answer(scan, question),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=reason,
            )

        api_key = self.settings.get_gemini_api_key()
        try:
            result = run_advisor_qa_chain(llm, scan, question)
            return AIResponse(
                data=result,
                source="gemini",
                model_used=self.settings.gemini_model,
            )
        except Exception as exc:
            return AIResponse(
                data=fallback_advisor_answer(scan, question),
                source="fallback",
                model_used="local-knowledge-engine",
                notice=_redact_api_key_from_error(str(exc), api_key),
            )
