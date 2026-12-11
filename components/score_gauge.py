"""Plotly security score gauge and coverage visualizations."""

from __future__ import annotations

import plotly.graph_objects as go

from backend.scoring_engine import ScoreSummary


def build_score_gauge(score_summary: ScoreSummary) -> go.Figure:
    """Render an interactive Plotly gauge for the Overall Security Posture Score (0-100)."""
    score = score_summary.overall_score
    bar_color = score_summary.status_color

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"size": 36, "color": "#F1F5F9", "family": "Inter"}},
            title={
                "text": f"<b>{score_summary.security_status}</b><br><span style='font-size:12px;color:#94A3B8;'>Coverage: {score_summary.check_coverage_pct}% of applicable checks</span>",
                "font": {"size": 15, "color": "#E2E8F0"},
            },
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#334155", "tickfont": {"color": "#94A3B8"}},
                "bar": {"color": bar_color, "thickness": 0.28},
                "bgcolor": "#0E1628",
                "borderwidth": 1,
                "bordercolor": "#1E2D4A",
                "steps": [
                    {"range": [0, 45], "color": "rgba(239, 68, 68, 0.14)"},
                    {"range": [45, 65], "color": "rgba(245, 158, 11, 0.14)"},
                    {"range": [65, 85], "color": "rgba(6, 182, 212, 0.14)"},
                    {"range": [85, 100], "color": "rgba(16, 185, 129, 0.14)"},
                ],
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=24, r=24, t=48, b=16),
        height=270,
    )
    return fig
