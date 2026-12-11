"""Settings page for configuring Gemini model, safe network parameters, and session reset."""

from __future__ import annotations

import streamlit as st

from components.security_cards import render_hero
from config.constants import RECOMMENDED_GEMINI_MODELS
from config.settings import AppSettings


def render_settings_page() -> None:
    render_hero(
        "Settings & Configuration",
        "Manage Gemini AI model selection, safe scanner timeouts, and ephemeral session state.",
    )

    settings: AppSettings = st.session_state.setdefault("app_settings", AppSettings())

    with st.container(border=True):
        st.markdown("#### 🤖 Google Gemini AI Configuration")
        st.markdown(
            f"**API Key Status:** `{settings.masked_key_status()}`  \n"
            "Configure `GEMINI_API_KEY` via `.streamlit/secrets.toml` or the `GEMINI_API_KEY` environment variable. "
            "SecureScan AI never displays, logs, or exports your API key."
        )

        enable_ai = st.toggle("Enable Gemini AI Enrichment", value=settings.enable_ai)
        settings.enable_ai = enable_ai

        model_options = list(dict.fromkeys(RECOMMENDED_GEMINI_MODELS + [settings.gemini_model]))
        selected_model = st.selectbox(
            "Gemini Model",
            options=model_options,
            index=model_options.index(settings.gemini_model),
            help="Select a supported Google Gemini model compatible with your configured API key.",
        )
        custom_model = st.text_input(
            "Or enter a custom Gemini model ID (optional)",
            value="",
            placeholder="e.g., gemini-2.5-flash",
        )
        settings.gemini_model = custom_model.strip() or selected_model

    with st.container(border=True):
        st.markdown("#### 🛡️ Scanner Safety Boundaries")
        timeout_val = st.slider(
            "HTTP Request Timeout (seconds)",
            min_value=3.0,
            max_value=20.0,
            value=float(settings.request_timeout),
            step=1.0,
        )
        settings.request_timeout = timeout_val
        st.caption(
            f"Fixed SSRF protections active: Private/Loopback/Link-Local/Metadata IPs blocked • "
            f"Max redirects: {settings.max_redirects} (each hop revalidated) • "
            f"Max response body: {settings.max_response_bytes // (1024 * 1024)} MB"
        )

    with st.container(border=True):
        st.markdown("#### 🧹 Session Data Management")
        st.caption("SecureScan AI uses zero databases. All scan data exists strictly in your browser session.")
        if st.button("Clear Current Session Scan & AI Cache", type="secondary"):
            st.session_state["current_scan"] = None
            st.session_state["ai_cache"] = {}
            st.session_state["advisor_chat"] = []
            st.session_state["completed_remediations"] = set()
            st.success("Session scan data cleared.")
