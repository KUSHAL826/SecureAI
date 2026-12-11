"""Prioritized Remediation Roadmap page with ephemeral session completion tracking."""

from __future__ import annotations

import streamlit as st

from backend.finding_classifier import PRIORITY_BUCKETS
from components.security_cards import render_hero, severity_badge_html
from knowledge.remediation import build_educational_guide


def render_roadmap_page() -> None:
    render_hero(
        "Remediation Roadmap",
        "Actionable fixes grouped by priority with step-by-step instructions, example configs, and session progress tracking.",
    )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.warning("No active scan in session. Run a scan to generate a prioritized remediation roadmap.")
        if st.button("Go to New Website Scan", type="primary"):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
        return

    expert_mode = bool(st.session_state.get("expert_mode", False))
    groups = scan.classification_summary.remediation_groups
    all_items = [f for bucket in PRIORITY_BUCKETS for f in groups.get(bucket, [])]

    if not all_items:
        st.success("🎉 Zero failed or warning findings were detected in this scan! Review NOT_TESTED items in Security Assessment for full coverage.")
        return

    completed_set: set[str] = st.session_state.setdefault("completed_remediations", set())
    done_count = sum(1 for f in all_items if f.id in completed_set)
    pct = int((done_count / len(all_items)) * 100)

    c1, c2 = st.columns([3, 1])
    with c1:
        st.progress(pct)
        st.caption(f"Session remediation progress: **{done_count} / {len(all_items)}** items marked completed ({pct}%). Stored in session state only.")
    with c2:
        if st.button("Reset Checklist", use_container_width=True):
            st.session_state["completed_remediations"] = set()
            st.rerun()

    bucket_icons = {
        "Immediate": "🚨",
        "High Priority": "🔴",
        "Medium Priority": "🟠",
        "Recommended Improvements": "🔵",
    }

    for bucket in PRIORITY_BUCKETS:
        items = groups.get(bucket, [])
        if not items:
            continue
        st.markdown(f"### {bucket_icons.get(bucket, '•')} {bucket} ({len(items)})")
        for f in items:
            guide = build_educational_guide(f, expert_mode=expert_mode)
            is_done = f.id in completed_set

            with st.container(border=True):
                h_left, h_right = st.columns([4, 1.2])
                with h_left:
                    title_style = "text-decoration: line-through; color: #64748B;" if is_done else "color: #F8FAFC;"
                    st.markdown(
                        f"<div style='font-size:1.02rem; font-weight:700; {title_style}'>{f.name}</div>"
                        f"<div style='margin-top:0.2rem;'>{severity_badge_html(f.severity.value)} "
                        f"<span style='color:#94A3B8; font-size:0.8rem;'>{f.category.value}</span></div>",
                        unsafe_allow_html=True,
                    )
                with h_right:
                    checked = st.checkbox(
                        "Completed",
                        value=is_done,
                        key=f"rem_done_{scan.scan_id}_{f.id}",
                    )
                    if checked and f.id not in completed_set:
                        completed_set.add(f.id)
                        st.rerun()
                    elif not checked and f.id in completed_set:
                        completed_set.discard(f.id)
                        st.rerun()

                st.markdown(f"**Why it matters:** {guide.security_impact}")
                st.markdown("**Steps to fix:**")
                for idx, step in enumerate(guide.step_by_step_remediation, start=1):
                    st.markdown(f"{idx}. {step}")

                if guide.config_example:
                    with st.expander("Example Configuration & Verification"):
                        st.code(guide.config_example, language="nginx")
                        st.markdown(f"**How to verify:** `{f.verification_instructions}`")
                        st.markdown(f"**Expected outcome:** {f.expected_behavior}")
                else:
                    st.markdown(f"**How to verify:** `{f.verification_instructions}`")
                    st.markdown(f"**Expected outcome:** {f.expected_behavior}")
