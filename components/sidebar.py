"""Sidebar navigation, Beginner/Expert mode toggle, and session posture status."""

from __future__ import annotations

import streamlit as st

from config.constants import APP_NAME, APP_TAGLINE, APP_VERSION, PAGES


def render_sidebar() -> str:
    """Render the dark cybersecurity sidebar and return the active page name."""
    with st.sidebar:
        st.markdown(
            f"""
            <div style="padding: 0.4rem 0 0.9rem 0; border-bottom: 1px solid #1E2D4A; margin-bottom: 1rem;">
                <div style="font-size: 1.35rem; font-weight: 800; letter-spacing: -0.02em;
                            background: linear-gradient(90deg, #38BDF8, #06B6D4, #A78BFA);
                            -webkit-background-clip: text; -webkit-text-fill-color: transparent;">
                    🛡️ {APP_NAME}
                </div>
                <div style="font-size: 0.78rem; color: #94A3B8; margin-top: 0.2rem;">
                    {APP_TAGLINE}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Beginner vs Expert educational mode toggle
        mode_choice = st.radio(
            "Explanation Depth",
            options=["Beginner Mode", "Expert Mode"],
            index=1 if st.session_state.get("expert_mode", False) else 0,
            horizontal=True,
            help="Switch every explanation between plain English with analogies (Beginner) and technical details + headers (Expert).",
        )
        st.session_state["expert_mode"] = mode_choice == "Expert Mode"

        st.markdown("<div style='height: 0.4rem;'></div>", unsafe_allow_html=True)

        current_page = st.session_state.get("current_page", "Overview")
        page_icons = {
            "Overview": "🏠",
            "New Website Scan": "🔍",
            "Security Assessment": "📊",
            "Vulnerability Explorer": "🔎",
            "AI Security Advisor": "🤖",
            "Security Learning Center": "🎓",
            "Remediation Roadmap": "🗺️",
            "Scan Report": "📄",
            "Settings": "⚙️",
        }

        for page in PAGES:
            icon = page_icons.get(page, "•")
            is_active = page == current_page
            if st.button(
                f"{icon}  {page}",
                key=f"nav_{page}",
                use_container_width=True,
                type="primary" if is_active else "secondary",
            ):
                st.session_state["current_page"] = page
                st.rerun()

        st.markdown("---")

        scan = st.session_state.get("current_scan")
        if scan is not None:
            st.markdown(
                f"""
                <div class="sec-card" style="padding: 0.85rem; margin-bottom: 0.6rem;">
                    <div style="font-size: 0.7rem; text-transform: uppercase; color: #94A3B8; font-weight: 700;">
                        Active Session Scan
                    </div>
                    <div style="font-size: 0.9rem; font-weight: 700; color: #F1F5F9; word-break: break-all; margin: 0.2rem 0;">
                        {scan.hostname}
                    </div>
                    <div style="font-size: 0.78rem; color: #38BDF8;">
                        Score: {scan.score_summary.overall_score}/100 • {scan.score_summary.check_coverage_pct}% coverage
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.caption("No scan in current session.")

        settings = st.session_state.get("app_settings")
        if settings:
            ai_status = "Gemini Active" if settings.is_gemini_configured() and settings.enable_ai else "Local Knowledge Fallback"
            st.caption(f"AI Engine: **{ai_status}**")
        st.caption(f"v{APP_VERSION} • Ephemeral Session Only")

    return st.session_state.get("current_page", "Overview")
