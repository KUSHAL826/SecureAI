"""New Website Scan page with strict URL validation, authorization gate, scan modes, and progress tracking."""

from __future__ import annotations

import streamlit as st

from backend.scan_manager import SCANNER_PIPELINE, execute_scan
from components.progress import ScanProgressWidget
from components.security_cards import render_hero
from config.constants import ScanMode
from scanner.base import ScanConfig
from scanner.url_validator import SSRFBlockedError, URLValidationError, validate_target_url


def render_new_scan_page() -> None:
    render_hero(
        "New Website Security Scan",
        "Validate your target URL, confirm testing authorization, choose a non-destructive scan mode, and run live security checks.",
    )

    url_input = st.text_input(
        "Website URL",
        value=st.session_state.get("last_url_input", ""),
        placeholder="https://example.com",
        help="Only public http:// and https:// targets are allowed. Localhost, private IPs, and cloud metadata endpoints are blocked.",
    )
    st.session_state["last_url_input"] = url_input

    if url_input.strip():
        try:
            preview = validate_target_url(url_input, resolve_dns=False)
            st.caption(f"Normalized target: `{preview.normalized_url}` (Port {preview.port})")
        except URLValidationError as exc:
            st.error(f"URL Validation: {exc}")

    mode_options = [m.value for m in ScanMode]
    selected_mode_label = st.radio(
        "Select Scan Mode",
        options=mode_options,
        index=1,
        help="Choose the depth of non-destructive checks.",
    )
    selected_mode = ScanMode(selected_mode_label)

    mode_descriptions = {
        ScanMode.PASSIVE: "**Passive Assessment:** Inspects publicly observable HTTPS/TLS, baseline headers, cookies, DNS/SPF/DMARC, HTML forms, and configuration without active probing.",
        ScanMode.SAFE_ACTIVE: "**Safe Active Assessment:** Includes all passive checks plus safe OPTIONS method inspection, CORS origin-reflection/preflight checks, public API schema discovery, and bounded sensitive-file checks.",
        ScanMode.AUTHORIZED_ADVANCED: "**Authorized Advanced Assessment:** Includes all Safe Active checks plus optional access-control validation using dedicated test endpoints and test account headers you supply below.",
    }
    st.info(mode_descriptions[selected_mode])

    with st.expander("Optional DNS & Advanced Configuration", expanded=(selected_mode == ScanMode.AUTHORIZED_ADVANCED)):
        dkim_selector = st.text_input(
            "DKIM Selector (optional)",
            value="",
            placeholder="e.g., google, selector1, default",
            help="Only provide if you know your mail provider's selector. Without a selector, DKIM is accurately marked NOT_TESTED.",
        )

        auth_header_name = ""
        auth_header_value = ""
        secondary_auth_header_value = ""
        authorized_test_endpoint = ""
        forbidden_test_endpoint = ""

        if selected_mode == ScanMode.AUTHORIZED_ADVANCED:
            st.markdown("##### Authorized Access-Control Test Configuration (Ephemeral — Never Stored)")
            c1, c2 = st.columns(2)
            with c1:
                authorized_test_endpoint = st.text_input(
                    "Protected Test Endpoint URL",
                    placeholder="https://example.com/api/test-profile",
                )
                auth_header_name = st.text_input(
                    "Test Auth Header Name",
                    placeholder="Authorization",
                )
                auth_header_value = st.text_input(
                    "Primary Test Credential Header Value",
                    type="password",
                    placeholder="Bearer <dedicated-test-token>",
                )
            with c2:
                forbidden_test_endpoint = st.text_input(
                    "Forbidden / Admin Test Endpoint URL (optional)",
                    placeholder="https://example.com/api/admin-test",
                )
                secondary_auth_header_value = st.text_input(
                    "Lower-Privilege Test Credential (optional)",
                    type="password",
                    placeholder="Bearer <low-priv-test-token>",
                )

    auth_confirmed = st.checkbox(
        "I confirm that I own this website or have explicit authorization from the owner to perform this non-destructive security assessment.",
        value=False,
    )

    is_running = bool(st.session_state.get("scan_in_progress", False))
    start_clicked = st.button(
        "🔍 Start Security Scan",
        type="primary",
        disabled=is_running,
        use_container_width=True,
    )

    if start_clicked:
        if not auth_confirmed:
            st.error("Authorization confirmation is required before running any security assessment.")
            return

        if not url_input.strip():
            st.error("Please enter a website URL.")
            return

        # Guard against duplicate execution across Streamlit reruns
        st.session_state["scan_in_progress"] = True
        try:
            with st.spinner("Validating URL and resolving DNS safely (SSRF protection)..."):
                validated = validate_target_url(url_input, resolve_dns=True)

            config = ScanConfig(
                target=validated,
                mode=selected_mode,
                authorization_confirmed=True,
                dkim_selector=dkim_selector.strip(),
                auth_header_name=auth_header_name.strip(),
                auth_header_value=auth_header_value.strip(),
                secondary_auth_header_value=secondary_auth_header_value.strip(),
                authorized_test_endpoint=authorized_test_endpoint.strip(),
                forbidden_test_endpoint=forbidden_test_endpoint.strip(),
            )

            st.markdown("---")
            st.subheader(f"Scanning `{validated.normalized_url}`")
            st.caption(f"Validated public IP(s): {', '.join(validated.resolved_ips)}")

            progress_widget = ScanProgressWidget(total_steps=len(SCANNER_PIPELINE))
            app_settings = st.session_state.get("app_settings")
            timeout_val = app_settings.request_timeout if app_settings else None
            result = execute_scan(
                config,
                request_timeout=timeout_val,
                progress_callback=progress_widget.update,
            )
            progress_widget.complete(result.duration_seconds, result.errors)

            # Replace session scan state cleanly
            st.session_state["current_scan"] = result
            st.session_state["completed_remediations"] = set()
            st.session_state["advisor_chat"] = []
            st.session_state["ai_cache"] = {}

            st.success(
                f"Assessment finished! Overall Posture Score: **{result.score_summary.overall_score}/100** "
                f"({result.score_summary.security_status}) • Coverage: **{result.score_summary.check_coverage_pct}%**"
            )

            b1, b2, b3 = st.columns(3)
            with b1:
                if st.button("📊 Open Security Assessment", use_container_width=True):
                    st.session_state["current_page"] = "Security Assessment"
                    st.rerun()
            with b2:
                if st.button("🔎 Explore Findings", use_container_width=True):
                    st.session_state["current_page"] = "Vulnerability Explorer"
                    st.rerun()
            with b3:
                if st.button("🤖 Ask AI Security Advisor", use_container_width=True):
                    st.session_state["current_page"] = "AI Security Advisor"
                    st.rerun()

        except SSRFBlockedError as exc:
            st.error(f"Blocked by SSRF Security Policy: {exc}")
        except URLValidationError as exc:
            st.error(f"Invalid Target URL: {exc}")
        except Exception as exc:
            st.error(f"Scan encountered an unexpected error: {exc}")
        finally:
            st.session_state["scan_in_progress"] = False
