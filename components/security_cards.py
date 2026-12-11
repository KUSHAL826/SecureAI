"""Metric and badge UI card helpers."""

from __future__ import annotations

import html
import streamlit as st


def render_hero(title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="sec-hero">
            <div class="sec-hero-title">{html.escape(title)}</div>
            <p class="sec-hero-sub">{html.escape(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metric_card(label: str, value: str, sub: str = "", accent: str = "#F1F5F9") -> None:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-label">{html.escape(label)}</div>
            <div class="metric-value" style="color: {accent};">{html.escape(value)}</div>
            <div class="metric-sub">{html.escape(sub)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def status_badge_html(status: str) -> str:
    cls = f"badge-{status.lower()}"
    return f'<span class="badge {cls}">{html.escape(status)}</span>'


def severity_badge_html(severity: str) -> str:
    cls = f"sev-{severity.lower()}"
    return f'<span class="badge {cls}">{html.escape(severity)}</span>'
