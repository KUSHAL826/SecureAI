"""Scan Report page with live PDF and sanitized JSON report downloads."""

from __future__ import annotations

import streamlit as st

from backend.report_manager import export_json_string
from components.security_cards import render_hero, render_metric_card
from config.settings import AppSettings
from reports.pdf_generator import generate_pdf_report


def render_reports_page() -> None:
    render_hero(
        "Scan Report & Export",
        "Download a complete executive & technical PDF report or structured JSON export generated strictly from verified scan results.",
    )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.warning("No scan available in the current session to export.")
        if st.button("Go to New Website Scan", type="primary"):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
        return

    score = scan.score_summary
    cls = scan.classification_summary

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        render_metric_card("Target", scan.hostname, scan.mode.value)
    with m2:
        render_metric_card("Overall Score", f"{score.overall_score}/100", score.security_status, accent=score.status_color)
    with m3:
        render_metric_card("Coverage", f"{score.check_coverage_pct}%", f"{score.tested_checks}/{score.applicable_checks} tested", accent="#38BDF8")
    with m4:
        render_metric_card("Total Findings", str(cls.total_checks), f"{cls.failed_count} failed • {cls.warning_count} warnings")

    # Include cached executive summary in report if already generated
    settings: AppSettings = st.session_state.get("app_settings", AppSettings())
    cache: dict = st.session_state.get("ai_cache", {})
    exec_key = f"exec::{scan.scan_id}::{settings.gemini_model}"
    ai_summary_dict = None
    if exec_key in cache:
        ai_summary_dict = cache[exec_key].data.model_dump()

    st.markdown("### Download Reports")
    st.caption(
        "Security guarantee: Reports never include API keys, credentials, session tokens, raw cookies, or secret file contents."
    )

    json_str = export_json_string(scan, ai_advice=ai_summary_dict)
    pdf_bytes = generate_pdf_report(scan, ai_summary=ai_summary_dict)

    d1, d2 = st.columns(2)
    safe_host = scan.hostname.replace(":", "_").replace("/", "_")
    with d1:
        st.download_button(
            label="📥 Download PDF Report",
            data=pdf_bytes,
            file_name=f"securescan_{safe_host}_{scan.scan_id}.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
        )
    with d2:
        st.download_button(
            label="📥 Download JSON Report",
            data=json_str.encode("utf-8"),
            file_name=f"securescan_{safe_host}_{scan.scan_id}.json",
            mime="application/json",
            use_container_width=True,
        )

    with st.expander("Preview Sanitized JSON Export", expanded=False):
        st.code(json_str[:12000] + ("\n... (truncated preview; download for full file)" if len(json_str) > 12000 else ""), language="json")
