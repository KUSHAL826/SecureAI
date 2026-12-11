"""Plotly charts for risk distribution and category-wise assessment scores."""

from __future__ import annotations

import plotly.graph_objects as go

from backend.finding_classifier import ClassificationSummary
from backend.scoring_engine import ScoreSummary
from config.constants import SEVERITY_COLORS


def build_risk_donut(cls_summary: ClassificationSummary) -> go.Figure:
    """Create a donut chart of detected FAIL + WARNING findings by severity."""
    labels = list(cls_summary.risk_severity_counts.keys())
    values = [cls_summary.risk_severity_counts[k] for k in labels]
    total_issues = sum(values)

    if total_issues == 0:
        fig = go.Figure(
            go.Pie(
                labels=["No Issues Observed"],
                values=[1],
                hole=0.66,
                marker={"colors": ["#10B981"]},
                textinfo="none",
                hoverinfo="label",
            )
        )
        center_text = "<b>0</b><br><span style='font-size:11px;color:#94A3B8;'>Issues</span>"
    else:
        fig = go.Figure(
            go.Pie(
                labels=labels,
                values=values,
                hole=0.66,
                marker={"colors": [SEVERITY_COLORS.get(lbl, "#64748B") for lbl in labels], "line": {"color": "#070B14", "width": 2}},
                textinfo="label+value",
                textfont={"color": "#F1F5F9", "size": 11},
                sort=False,
            )
        )
        center_text = f"<b>{total_issues}</b><br><span style='font-size:11px;color:#94A3B8;'>Issues</span>"

    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        showlegend=True,
        legend={"font": {"color": "#CBD5E1", "size": 11}, "orientation": "h", "y": -0.12},
        annotations=[{"text": center_text, "x": 0.5, "y": 0.5, "font": {"size": 18, "color": "#F1F5F9"}, "showarrow": False}],
        margin=dict(l=16, r=16, t=24, b=32),
        height=270,
    )
    return fig


def build_category_bar_chart(score_summary: ScoreSummary) -> go.Figure:
    """Create a horizontal bar chart showing all 12 category scores (distinguishing Not Assessed)."""
    cats = list(reversed(score_summary.category_scores))
    names = [f"{c.category} ({c.weight}%)" for c in cats]
    scores = [c.score if c.score is not None else 0.0 for c in cats]
    colors = []
    texts = []
    for c in cats:
        if c.score is None:
            colors.append("#334155")
            texts.append("Not Assessed")
        elif c.score >= 85:
            colors.append("#10B981")
            texts.append(f"{c.score:.0f}/100")
        elif c.score >= 65:
            colors.append("#06B6D4")
            texts.append(f"{c.score:.0f}/100")
        elif c.score >= 45:
            colors.append("#F59E0B")
            texts.append(f"{c.score:.0f}/100")
        else:
            colors.append("#EF4444")
            texts.append(f"{c.score:.0f}/100")

    fig = go.Figure(
        go.Bar(
            x=scores,
            y=names,
            orientation="h",
            marker={"color": colors, "line": {"color": "#0F172A", "width": 1}},
            text=texts,
            textposition="outside",
            textfont={"color": "#E2E8F0", "size": 11},
            hovertemplate="%{y}: %{text}<extra></extra>",
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis={"range": [0, 114], "gridcolor": "#1E2D4A", "tickfont": {"color": "#94A3B8"}},
        yaxis={"tickfont": {"color": "#E2E8F0", "size": 11}},
        margin=dict(l=10, r=24, t=12, b=16),
        height=410,
    )
    return fig
