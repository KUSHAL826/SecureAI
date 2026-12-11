"""Security Learning Center page — interactive educational curriculum in Beginner and Expert modes."""

from __future__ import annotations

import streamlit as st

from components.security_cards import render_hero
from knowledge.learning_content import LEARNING_TOPICS, get_topic_entries


def render_learning_center_page() -> None:
    expert_mode = bool(st.session_state.get("expert_mode", False))
    mode_key = "expert" if expert_mode else "beginner"
    mode_label = "Expert Technical Mode" if expert_mode else "Beginner Plain-English Mode"

    render_hero(
        "Security Learning Center",
        "Learn why every web security control exists, what breaks when it is missing, and how to configure and verify it.",
    )
    st.markdown(f"<span class='mode-pill'>🎓 Viewing in: {mode_label} (switch in sidebar)</span>", unsafe_allow_html=True)
    st.markdown("")

    topic_titles = [t["title"] for t in LEARNING_TOPICS]
    selected_title = st.selectbox("Choose a Security Curriculum Module", options=topic_titles)
    topic = next(t for t in LEARNING_TOPICS if t["title"] == selected_title)

    st.markdown(
        f"""
        <div class="sec-card">
            <div style="font-size:0.75rem; text-transform:uppercase; color:#38BDF8; font-weight:700;">
                Level: {topic['level']}
            </div>
            <div style="font-size:1.15rem; font-weight:700; color:#F8FAFC; margin: 0.2rem 0;">
                {topic['title']}
            </div>
            <div style="color:#CBD5E1; font-size:0.92rem;">
                {topic['summary']}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    entries = get_topic_entries(topic["knowledge_ids"])
    for kid, entry in entries:
        sec = entry[mode_key]
        with st.expander(f"📘 {entry['title']}", expanded=(len(entries) == 1)):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**What is it?**")
                st.write(sec["what_is_it"])
                st.markdown("**Why was it introduced & why does it exist?**")
                st.write(f"{sec['why_introduced']} {sec['why_exists']}")
                st.markdown("**How does it work?**")
                st.write(sec["how_it_works"])
            with c2:
                st.markdown("**Why implement it?**")
                st.write(sec["why_implement"])
                st.markdown("**What happens if missing?**")
                st.write(sec["if_missing"])
                st.markdown("**What happens if misconfigured?**")
                st.write(sec["if_misconfigured"])

            st.markdown("**Step-by-Step Implementation Guidance:**")
            for idx, step in enumerate(sec["fix_steps"], start=1):
                st.markdown(f"{idx}. {step}")

            if entry.get("config_example"):
                st.markdown("**Example Configuration:**")
                st.code(entry["config_example"], language="nginx")

            st.caption(f"Next recommended topic: {sec['learn_next']}")
