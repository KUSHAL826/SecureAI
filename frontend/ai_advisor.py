"""AI Security Advisor page powered by LangChain + Google Gemini with graceful local fallback."""

from __future__ import annotations

import streamlit as st

from ai.gemini_service import GeminiAdvisorService
from components.security_cards import render_hero
from config.settings import AppSettings


def render_ai_advisor_page() -> None:
    render_hero(
        "AI Security Advisor",
        "Get a tailored executive summary, understand how findings interact, and ask questions grounded strictly in your verified scan.",
    )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.warning("Run a website scan first so the AI Security Advisor has verified findings to analyze.")
        if st.button("Go to New Website Scan", type="primary"):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
        return

    settings: AppSettings = st.session_state.get("app_settings", AppSettings())
    service = GeminiAdvisorService(settings)
    cache: dict = st.session_state.setdefault("ai_cache", {})
    exec_key = f"exec::{scan.scan_id}::{settings.gemini_model}"

    col_info, col_btn = st.columns([3.5, 1.5])
    with col_info:
        if settings.is_gemini_configured() and settings.enable_ai:
            st.success(f"Gemini AI ready (Model: `{settings.gemini_model}`). Only sanitized scanner findings are sent.")
        else:
            st.info(
                "Gemini API key is not configured (or AI is disabled in Settings). "
                "Using SecureScan AI's deterministic local security advisor."
            )
    with col_btn:
        if st.button("✨ Generate Executive Analysis", type="primary", use_container_width=True):
            with st.spinner("Analyzing verified scan findings..."):
                cache[exec_key] = service.generate_executive_assessment(scan)

    # Auto-populate fallback or cached analysis cleanly without hitting Gemini unrequested on every rerun
    if exec_key in cache:
        ai_resp = cache[exec_key]
        if ai_resp.notice:
            st.warning(ai_resp.notice)
        data = ai_resp.data

        st.markdown(f"#### Executive Summary (`{ai_resp.model_used}` • `{ai_resp.source}`)")
        st.write(data.executive_summary)

        c1, c2 = st.columns(2)
        with c1:
            with st.container(border=True):
                st.markdown("##### ✅ Key Strengths")
                for s in data.key_strengths:
                    st.markdown(f"- {s}")
        with c2:
            with st.container(border=True):
                st.markdown("##### ⚠️ Top Observed Weaknesses")
                for w in data.top_weaknesses:
                    st.markdown(f"- {w}")

        with st.container(border=True):
            st.markdown("##### 🔗 How Findings Connect (Defense-in-Depth)")
            st.write(data.finding_relationships)
            st.caption(data.assessment_caveat)

    st.markdown("---")
    st.markdown("#### 💬 Ask Questions About This Scan")
    st.caption("Examples: 'What should I fix first and why?', 'Explain my CSP finding simply', 'How do I fix HSTS in Nginx?'")

    chat_history: list[dict] = st.session_state.setdefault("advisor_chat", [])
    for msg in chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("meta"):
                st.caption(msg["meta"])

    user_q = st.chat_input("Ask the AI Security Advisor about your scan results...")
    if user_q:
        chat_history.append({"role": "user", "content": user_q})
        with st.chat_message("user"):
            st.markdown(user_q)

        with st.chat_message("assistant"):
            with st.spinner("Analyzing your scan findings..."):
                ans_resp = service.answer_question(scan, user_q)
            if ans_resp.notice:
                st.warning(ans_resp.notice)
            ans = ans_resp.data
            body_md = ans.answer
            if ans.recommended_next_steps:
                body_md += "\n\n**Recommended Next Steps:**\n" + "\n".join(
                    f"- {step}" for step in ans.recommended_next_steps
                )
            st.markdown(body_md)
            meta_str = f"Source: {ans_resp.source} ({ans_resp.model_used}) | Referenced: {', '.join(ans.referenced_findings) or 'General scan'}"
            st.caption(meta_str)
            chat_history.append({"role": "assistant", "content": body_md, "meta": meta_str})
