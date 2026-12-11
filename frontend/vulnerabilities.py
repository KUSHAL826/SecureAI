"""Vulnerability Explorer page with multi-facet filtering and detailed 15-point explanations."""

from __future__ import annotations

import streamlit as st

from components.finding_cards import render_finding_card
from components.security_cards import render_hero
from config.constants import Category, FindingStatus, Severity


def render_vulnerabilities_page() -> None:
    render_hero(
        "Vulnerability & Findings Explorer",
        "Filter verified checks by status, severity, or category, inspect raw evidence, and read Beginner or Expert explanations.",
    )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.warning("No scan results in this session yet.")
        if st.button("Start a Website Scan", type="primary"):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
        return

    f1, f2, f3, f4 = st.columns([1.2, 1.2, 1.4, 1.4])
    with f1:
        status_opts = [s.value for s in FindingStatus]
        sel_statuses = st.multiselect(
            "Status",
            options=status_opts,
            default=[FindingStatus.FAIL.value, FindingStatus.WARNING.value, FindingStatus.PASS.value, FindingStatus.NOT_TESTED.value],
        )
    with f2:
        sev_opts = [s.value for s in Severity]
        sel_sevs = st.multiselect("Severity", options=sev_opts, default=sev_opts)
    with f3:
        cat_opts = ["All Categories"] + [c.value for c in Category]
        sel_cat = st.selectbox("Category", options=cat_opts)
    with f4:
        search_q = st.text_input("Search findings", placeholder="e.g., CSP, cookie, TLS, DMARC")

    filtered = []
    for f in scan.findings:
        if sel_statuses and f.status.value not in sel_statuses:
            continue
        if sel_sevs and f.severity.value not in sel_sevs:
            continue
        if sel_cat != "All Categories" and f.category.value != sel_cat:
            continue
        if search_q.strip():
            q = search_q.strip().lower()
            hay = f"{f.name} {f.short_summary} {f.evidence} {f.category.value} {f.affected_component}".lower()
            if q not in hay:
                continue
        filtered.append(f)

    # Sort FAIL first, then WARNING, then others, ordered by severity
    status_rank = {"FAIL": 0, "WARNING": 1, "ERROR": 2, "NOT_TESTED": 3, "PASS": 4, "NOT_APPLICABLE": 5}
    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    filtered.sort(key=lambda item: (status_rank.get(item.status.value, 9), sev_rank.get(item.severity.value, 9)))

    st.caption(f"Displaying **{len(filtered)}** of **{len(scan.findings)}** total findings for `{scan.hostname}`.")

    if not filtered:
        st.info("No findings match the selected filters.")
        return

    for f in filtered:
        render_finding_card(f, target_hostname=scan.hostname, key_prefix="explorer")
