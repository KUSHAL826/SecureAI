"""Overview page for SecureScan AI."""

from __future__ import annotations

import streamlit as st

from components.risk_charts import build_category_bar_chart, build_risk_donut
from components.score_gauge import build_score_gauge
from components.security_cards import render_hero, render_metric_card
from config.constants import APP_NAME, APP_TAGLINE, Severity


def render_overview_page() -> None:
    render_hero(
        f"{APP_NAME} — {APP_TAGLINE}",
        "Assess website security configuration safely, inspect real technical evidence, and learn every control in plain English or expert detail.",
    )

    c_btn, c_info = st.columns([1.2, 3.8])
    with c_btn:
        if st.button("🚀 Start New Website Scan", type="primary", use_container_width=True):
            st.session_state["current_page"] = "New Website Scan"
            st.rerun()
    with c_info:
        st.caption(
            "Non-destructive, SSRF-protected assessment covering HTTPS/TLS, Security Headers, Cookies, CORS, DNS, "
            "Information Disclosure, Sensitive Files, HTTP Methods, API Indicators, Authentication, Access Control, and Web Configuration."
        )

    scan = st.session_state.get("current_scan")
    if scan is None:
        st.markdown("---")
        st.markdown(
            """
            <div class="sec-card" style="text-align:center; padding: 2.2rem 1.5rem;">
                <div style="font-size: 2.2rem; margin-bottom: 0.5rem;">🛡️</div>
                <div style="font-size: 1.25rem; font-weight: 700; color: #F8FAFC;">
                    No Security Assessment Run in This Session Yet
                </div>
                <p style="color: #94A3B8; max-width: 640px; margin: 0.6rem auto 1.2rem auto; font-size: 0.94rem;">
                    SecureScan AI never shows fabricated scores or sample vulnerabilities.
                    Enter a website you own or have permission to assess on the <b>New Website Scan</b> page
                    to generate real findings, visual posture charts, and interactive explanations.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown(
                """
                <div class="sec-card">
                    <div style="font-weight:700; color:#38BDF8;">1. Real Evidence Only</div>
                    <p style="color:#94A3B8; font-size:0.86rem; margin-top:0.35rem;">
                        Every check inspects live TLS handshakes, HTTP headers, DNS records, and safe endpoints. Untested checks are clearly labeled NOT_TESTED.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col2:
            st.markdown(
                """
                <div class="sec-card">
                    <div style="font-weight:700; color:#A78BFA;">2. Beginner & Expert Modes</div>
                    <p style="color:#94A3B8; font-size:0.86rem; margin-top:0.35rem;">
                        Toggle anytime in the sidebar between plain-English analogies and RFC-level technical analysis powered by Google Gemini + local knowledge.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col3:
            st.markdown(
                """
                <div class="sec-card">
                    <div style="font-weight:700; color:#10B981;">3. Responsible & Ephemeral</div>
                    <p style="color:#94A3B8; font-size:0.86rem; margin-top:0.35rem;">
                        Strict SSRF protections block private IPs/localhost. No database stores your scan data, and raw cookies or secrets are never saved.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )

        if st.button("🎓 Explore the Security Learning Center While You Wait", use_container_width=False):
            st.session_state["current_page"] = "Security Learning Center"
            st.rerun()
        return

    # --- LIVE SCAN SUMMARY ---
    score = scan.score_summary
    cls = scan.classification_summary
    sev = cls.risk_severity_counts

    st.markdown(f"### Latest Session Assessment: `{scan.normalized_url}`")
    st.caption(
        f"Scan ID: `{scan.scan_id}` • Mode: **{scan.mode.value}** • Timestamp: {scan.timestamp_utc} • Duration: {scan.duration_seconds}s"
    )

    m1, m2, m3, m4, m5 = st.columns(5)
    with m1:
        render_metric_card("Security Score", f"{score.overall_score}/100", score.security_status, accent=score.status_color)
    with m2:
        render_metric_card("Assessment Coverage", f"{score.check_coverage_pct}%", f"{score.tested_checks}/{score.applicable_checks} applicable checks", accent="#38BDF8")
    with m3:
        render_metric_card("Passed Checks", str(cls.passed_count), f"of {cls.total_checks} total checks", accent="#10B981")
    with m4:
        render_metric_card("Warnings", str(cls.warning_count), f"Not Tested: {cls.not_tested_count}", accent="#F59E0B")
    with m5:
        render_metric_card("Failed Checks", str(cls.failed_count), f"Errors: {cls.error_count}", accent="#EF4444")

    st.markdown("<div style='height:0.6rem;'></div>", unsafe_allow_html=True)

    s1, s2, s3, s4 = st.columns(4)
    with s1:
        render_metric_card("Critical Findings", str(sev.get(Severity.CRITICAL.value, 0)), "Immediate action", accent="#EF4444")
    with s2:
        render_metric_card("High Findings", str(sev.get(Severity.HIGH.value, 0)), "High priority", accent="#F97316")
    with s3:
        render_metric_card("Medium Findings", str(sev.get(Severity.MEDIUM.value, 0)), "Plan remediation", accent="#F59E0B")
    with s4:
        render_metric_card("Low Findings", str(sev.get(Severity.LOW.value, 0)), "Hardening items", accent="#38BDF8")

    st.markdown("<div style='height:0.8rem;'></div>", unsafe_allow_html=True)

    c_left, c_right = st.columns(2)
    with c_left:
        with st.container(border=True):
            st.markdown("#### Overall Security Posture")
            st.plotly_chart(build_score_gauge(score), use_container_width=True, config={"displayModeBar": False})
    with c_right:
        with st.container(border=True):
            st.markdown("#### Risk Distribution (Fail & Warning)")
            st.plotly_chart(build_risk_donut(cls), use_container_width=True, config={"displayModeBar": False})

    with st.container(border=True):
        st.markdown("#### Security Category Overview")
        st.plotly_chart(build_category_bar_chart(score), use_container_width=True, config={"displayModeBar": False})

    st.info(f"**Posture Note:** {score.disclaimer}")
