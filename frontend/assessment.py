"""Security Assessment page: deterministic scoring breakdown, category matrix, and interactive Health Map."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from components.health_map import render_security_health_map
from components.risk_charts import build_category_bar_chart, build_risk_donut
from components.score_gauge import build_score_gauge
from components.security_cards import render_hero, render_metric_card


def render_assessment_page() -> None:
    render_hero(
        "Security Assessment & Health Map",
        "Inspect deterministic category scores, assessment coverage, and interactive security layers.",
    )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.warning("No scan available in the current session. Start a scan first.")
        if st.button("Go to New Website Scan", type="primary"):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
        return

    score = scan.score_summary
    cls = scan.classification_summary

    c1, c2, c3 = st.columns([1.3, 1.3, 1.4])
    with c1:
        with st.container(border=True):
            st.plotly_chart(build_score_gauge(score), use_container_width=True, config={"displayModeBar": False})
    with c2:
        with st.container(border=True):
            st.plotly_chart(build_risk_donut(cls), use_container_width=True, config={"displayModeBar": False})
    with c3:
        render_metric_card(
            "Check Coverage",
            f"{score.check_coverage_pct}%",
            f"{score.tested_checks} tested out of {score.applicable_checks} applicable checks",
            accent="#38BDF8",
        )
        st.markdown("<div style='height:0.6rem;'></div>", unsafe_allow_html=True)
        render_metric_card(
            "Weighted Category Coverage",
            f"{score.weight_coverage_pct}%",
            "Percentage of the 100-point rubric actually assessed",
            accent="#A78BFA",
        )

    st.info(f"**How the score is calculated:** {score.methodology_explanation}\n\n{score.disclaimer}")

    tab_map, tab_cat, tab_limits = st.tabs(
        ["🗺️ Interactive Security Health Map", "📊 Category Scores & Weights", "⚠️ Scan Limitations"]
    )

    with tab_map:
        st.markdown("Select any architecture layer below to inspect its verified findings and educational breakdowns.")
        render_security_health_map(scan)

    with tab_cat:
        st.plotly_chart(build_category_bar_chart(score), use_container_width=True, config={"displayModeBar": False})
        rows = [
            {
                "Category": c.category,
                "Weight (%)": c.weight,
                "Score": f"{c.score}/100" if c.score is not None else "Not Assessed",
                "Tested": c.tested_count,
                "Passed": c.passed_count,
                "Warnings": c.warning_count,
                "Failed": c.failed_count,
                "Not Tested": c.not_tested_count,
                "N/A": c.not_applicable_count,
                "Errors": c.error_count,
            }
            for c in score.category_scores
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    with tab_limits:
        st.markdown("#### Assessment Scope & Limitations")
        for lim in scan.limitations:
            st.markdown(f"- {lim}")
        if scan.errors:
            st.markdown("#### Non-Fatal Module Notices")
            for err in scan.errors:
                st.warning(err)
