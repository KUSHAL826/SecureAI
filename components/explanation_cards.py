"""Detailed 15-section Beginner/Expert educational explanation component + optional on-demand Gemini enrichment."""

from __future__ import annotations

import html
import streamlit as st

from ai.gemini_service import GeminiAdvisorService
from config.settings import AppSettings
from knowledge.remediation import build_educational_guide
from scanner.base import Finding


def render_educational_explanation(finding: Finding, *, target_hostname: str, key_prefix: str = "") -> None:
    """Render all 15 educational sections in Beginner or Expert mode, plus optional Gemini deep-dive."""
    expert_mode = bool(st.session_state.get("expert_mode", False))
    guide = build_educational_guide(finding, expert_mode=expert_mode)
    mode_label = "Expert Technical Mode" if expert_mode else "Beginner Plain-English Mode"

    st.markdown(f"<span class='mode-pill'>📘 {mode_label}</span>", unsafe_allow_html=True)
    st.markdown("")

    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("**1. What is it?**")
        st.write(guide.what_is_it)
        st.markdown("**2. Why was it introduced?**")
        st.write(guide.why_introduced)
        st.markdown("**3. Why does it exist?**")
        st.write(guide.why_exists)
        st.markdown("**4. How does it work?**")
        st.write(guide.how_it_works)
        st.markdown("**5. Why should a website implement it?**")
        st.write(guide.why_implement)

    with col_b:
        st.markdown("**6. What happens if it is missing?**")
        st.write(guide.if_missing)
        st.markdown("**7. What happens if it is incorrectly configured?**")
        st.write(guide.if_misconfigured)
        st.markdown("**8. What did the scanner actually find?**")
        st.info(guide.what_scanner_found)
        st.markdown("**11. Possible security impact**")
        st.write(guide.security_impact)
        st.markdown("**15. What to learn next**")
        st.caption(guide.learn_next)

    st.markdown("**9. Supporting Evidence**")
    st.markdown(f"<div class='evidence-box'>{html.escape(guide.supporting_evidence)}</div>", unsafe_allow_html=True)

    st.markdown("**10. Expected vs. Observed Behavior**")
    ec1, ec2 = st.columns(2)
    with ec1:
        st.success(f"**Expected:** {finding.expected_behavior}")
    with ec2:
        st.warning(f"**Observed:** {finding.observed_behavior}")

    st.markdown("**12 & 13. How to Fix & Step-by-Step Remediation**")
    st.write(guide.how_to_fix)
    for idx, step in enumerate(guide.step_by_step_remediation, start=1):
        st.markdown(f"{idx}. {step}")

    if guide.config_example:
        st.code(guide.config_example, language="nginx")

    st.markdown("**14. How to Verify the Fix**")
    st.code(guide.verification_instructions, language="bash")

    # On-demand Gemini explanation cached per finding + model so Streamlit reruns never duplicate calls
    settings: AppSettings = st.session_state.get("app_settings", AppSettings())
    cache: dict = st.session_state.setdefault("ai_cache", {})
    scan = st.session_state.get("current_scan")
    scan_id = scan.scan_id if scan else "none"
    cache_key = f"explain::{scan_id}::{finding.id}::{settings.gemini_model}"

    if st.button("✨ Generate AI Tailored Deep-Dive", key=f"ai_btn_{key_prefix}_{finding.id}"):
        service = GeminiAdvisorService(settings)
        with st.spinner("Consulting SecureScan AI Advisor..."):
            cache[cache_key] = service.explain_finding(finding, target_hostname)

    if cache_key in cache:
        ai_resp = cache[cache_key]
        if ai_resp.notice:
            st.warning(ai_resp.notice)
        data = ai_resp.data
        with st.container(border=True):
            st.markdown(f"**🤖 AI Deep-Dive** (`{ai_resp.model_used}` • Source: `{ai_resp.source}`)")
            if expert_mode:
                st.write(data.technical_explanation)
            else:
                st.write(data.beginner_explanation)
                st.info(f"**Analogy:** {data.real_world_analogy}")
            st.markdown("**Impact:** " + data.security_impact)
            if data.config_example:
                st.code(data.config_example)
            st.markdown("**Verification:**")
            for v in data.verification_steps:
                st.markdown(f"- `{v}`")
