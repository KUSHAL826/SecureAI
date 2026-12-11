"""Finding card component with badges, evidence, and expandable 15-point explanations."""

from __future__ import annotations

import html
import streamlit as st

from components.explanation_cards import render_educational_explanation
from components.security_cards import severity_badge_html, status_badge_html
from scanner.base import Finding


def render_finding_card(finding: Finding, *, target_hostname: str, key_prefix: str = "card") -> None:
    """Render a structured cybersecurity finding card with expandable educational breakdown."""
    badges = f"{status_badge_html(finding.status.value)} {severity_badge_html(finding.severity.value)}"
    st.markdown(
        f"""
        <div class="sec-card">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:0.5rem;">
                <div>
                    <div style="font-size: 1.03rem; font-weight: 700; color: #F8FAFC;">
                        {html.escape(finding.name)}
                    </div>
                    <div style="font-size: 0.8rem; color: #94A3B8; margin-top: 0.15rem;">
                        {html.escape(finding.category.value)} • Component: {html.escape(finding.affected_component)} • Confidence: <b>{html.escape(finding.confidence.value)}</b>
                    </div>
                </div>
                <div>{badges}</div>
            </div>
            <div style="margin-top: 0.65rem; font-size: 0.92rem; color: #CBD5E1;">
                {html.escape(finding.short_summary)}
            </div>
            <div style="margin-top: 0.5rem; font-size: 0.83rem; color: #38BDF8;">
                <b>Recommended Action:</b> {html.escape(finding.recommended_remediation)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander(f"📖 View Full Evidence & 15-Point Explanation — {finding.name}", expanded=False):
        render_educational_explanation(finding, target_hostname=target_hostname, key_prefix=key_prefix)
