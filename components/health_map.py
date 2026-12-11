"""Interactive 7-layer Security Health Map component."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from backend.scan_manager import ScanResult
from components.finding_cards import render_finding_card
from config.constants import FindingStatus, HEALTH_MAP_LAYERS


def _layer_status(scan: ScanResult, layer_name: str) -> tuple[str, str, int]:
    """Compute layer posture color, status text, and matching finding count."""
    layer_findings = [
        f for f in scan.findings
        if f.layer == layer_name or f.category.value in HEALTH_MAP_LAYERS.get(layer_name, [])
    ]
    if not layer_findings:
        return "#64748B", "No Checks", 0

    has_fail = any(f.status == FindingStatus.FAIL for f in layer_findings)
    has_warn = any(f.status == FindingStatus.WARNING for f in layer_findings)
    has_pass = any(f.status == FindingStatus.PASS for f in layer_findings)

    if has_fail:
        return "#EF4444", "Action Needed", len(layer_findings)
    if has_warn:
        return "#F59E0B", "Warnings", len(layer_findings)
    if has_pass:
        return "#10B981", "Healthy", len(layer_findings)
    return "#64748B", "Not Tested", len(layer_findings)


def render_security_health_map(scan: ScanResult) -> None:
    """Render an interactive 7-layer architecture map and allow clicking/selecting a layer to inspect checks."""
    layers = list(HEALTH_MAP_LAYERS.keys())
    statuses = [_layer_status(scan, layer) for layer in layers]

    # Visual Plotly architecture node diagram
    x_positions = list(range(len(layers)))
    y_positions = [1, 1.35, 1, 1.35, 1, 1.35, 1]

    fig = go.Figure()
    # Connecting lines
    fig.add_trace(
        go.Scatter(
            x=x_positions,
            y=y_positions,
            mode="lines",
            line={"color": "#1E2D4A", "width": 2, "dash": "dot"},
            hoverinfo="skip",
            showlegend=False,
        )
    )
    # Layer nodes
    fig.add_trace(
        go.Scatter(
            x=x_positions,
            y=y_positions,
            mode="markers+text",
            marker={
                "size": 44,
                "color": [s[0] for s in statuses],
                "line": {"color": "#0F172A", "width": 3},
            },
            text=[f"<b>{layer}</b><br>{s[1]}" for layer, s in zip(layers, statuses)],
            textposition="bottom center",
            textfont={"color": "#E2E8F0", "size": 11},
            hovertemplate="%{text}<extra></extra>",
            showlegend=False,
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis={"visible": False, "range": [-0.7, len(layers) - 0.3]},
        yaxis={"visible": False, "range": [0.45, 1.8]},
        margin=dict(l=8, r=8, t=8, b=8),
        height=230,
    )
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    selected_layer = st.radio(
        "Select a Security Layer to Inspect",
        options=layers,
        horizontal=True,
        key="health_map_layer_select",
    )

    matching = [
        f for f in scan.findings
        if f.layer == selected_layer or f.category.value in HEALTH_MAP_LAYERS.get(selected_layer, [])
    ]
    st.caption(f"Showing **{len(matching)}** check(s) mapped to the **{selected_layer}** layer:")
    for f in matching:
        render_finding_card(f, target_hostname=scan.hostname, key_prefix=f"hmap_{selected_layer}")
