"""Main Streamlit application entry point for SecureScan AI (`streamlit run app.py`)."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from components.sidebar import render_sidebar
from config.constants import APP_NAME, APP_TAGLINE
from config.settings import AppSettings
from frontend.ai_advisor import render_ai_advisor_page
from frontend.assessment import render_assessment_page
from frontend.dashboard import render_overview_page
from frontend.learning_center import render_learning_center_page
from frontend.new_scan import render_new_scan_page
from frontend.reports import render_reports_page
from frontend.roadmap import render_roadmap_page
from frontend.settings import render_settings_page
from frontend.vulnerabilities import render_vulnerabilities_page

st.set_page_config(
    page_title=f"{APP_NAME} — {APP_TAGLINE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _inject_custom_css() -> None:
    css_path = Path(__file__).parent / "styles" / "custom.css"
    if css_path.exists():
        st.markdown(f"<style>{css_path.read_text(encoding='utf-8')}</style>", unsafe_allow_html=True)


def _init_session_state() -> None:
    if "app_settings" not in st.session_state:
        st.session_state["app_settings"] = AppSettings()
    st.session_state.setdefault("current_page", "Overview")
    st.session_state.setdefault("current_scan", None)
    st.session_state.setdefault("expert_mode", False)
    st.session_state.setdefault("scan_in_progress", False)
    st.session_state.setdefault("completed_remediations", set())
    st.session_state.setdefault("ai_cache", {})
    st.session_state.setdefault("advisor_chat", [])


def main() -> None:
    _inject_custom_css()
    _init_session_state()

    active_page = render_sidebar()

    page_router = {
        "Overview": render_overview_page,
        "New Website Scan": render_new_scan_page,
        "Security Assessment": render_assessment_page,
        "Vulnerability Explorer": render_vulnerabilities_page,
        "AI Security Advisor": render_ai_advisor_page,
        "Security Learning Center": render_learning_center_page,
        "Remediation Roadmap": render_roadmap_page,
        "Scan Report": render_reports_page,
        "Settings": render_settings_page,
    }

    handler = page_router.get(active_page, render_overview_page)
    handler()


if __name__ == "__main__":
    main()
