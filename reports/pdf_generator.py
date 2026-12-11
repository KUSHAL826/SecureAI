"""ReportLab PDF security assessment report generator for SecureScan AI."""

from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.scan_manager import ScanResult
from config.constants import APP_NAME, APP_TAGLINE, APP_VERSION
from knowledge.remediation import build_educational_guide
from scanner.base import sanitize_evidence


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    safe = escape(sanitize_evidence(text or "", max_len=2500)).replace("\n", "<br/>")
    return Paragraph(safe, style)


def generate_pdf_report(scan: ScanResult, ai_summary: dict[str, Any] | None = None) -> bytes:
    """Generate a comprehensive, sanitized PDF report from a verified ScanResult."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title=f"{APP_NAME} Report - {scan.hostname}",
        author=APP_NAME,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=26,
        leading=32,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    tagline_style = ParagraphStyle(
        "CoverTag",
        parent=styles["Normal"],
        fontSize=12,
        textColor=colors.HexColor("#0284C7"),
        spaceAfter=20,
    )
    h1_style = ParagraphStyle(
        "SectionH1",
        parent=styles["Heading1"],
        fontSize=15,
        leading=20,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=4,
    )
    mono_style = ParagraphStyle(
        "Mono",
        parent=styles["Code"],
        fontSize=8.0,
        leading=11,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        leftIndent=6,
        rightIndent=6,
        spaceBefore=3,
        spaceAfter=5,
    )

    story: list[Any] = []
    score = scan.score_summary
    cls = scan.classification_summary

    # --- COVER PAGE ---
    story.append(Spacer(1, 0.8 * inch))
    story.append(_p(APP_NAME, title_style))
    story.append(_p(APP_TAGLINE, tagline_style))
    story.append(_p("Authorized Website Security Assessment Report", h1_style))
    story.append(Spacer(1, 0.2 * inch))

    meta_rows = [
        ["Target URL", scan.normalized_url],
        ["Hostname", scan.hostname],
        ["Resolved Public IP(s)", ", ".join(scan.resolved_ips) or "N/A"],
        ["Scan Date & Time", scan.timestamp_utc],
        ["Scan Mode", scan.mode.value],
        ["Scan Duration", f"{scan.duration_seconds}s"],
        ["Overall Security Score", f"{score.overall_score} / 100 ({score.security_status})"],
        ["Assessment Coverage", f"{score.check_coverage_pct}% of applicable checks ({score.tested_checks}/{score.applicable_checks})"],
        ["Platform Version", f"{APP_NAME} v{APP_VERSION}"],
    ]
    meta_table = Table(meta_rows, colWidths=[2.1 * inch, 4.9 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E2E8F0")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 0.3 * inch))
    story.append(_p("Posture Indicator Disclaimer", h2_style))
    story.append(_p(score.disclaimer, body_style))
    story.append(PageBreak())

    # --- SUMMARY & RISK DISTRIBUTION ---
    story.append(_p("1. Executive & Risk Summary", h1_style))
    story.append(_p(score.methodology_explanation, body_style))
    if ai_summary and ai_summary.get("executive_summary"):
        story.append(_p("AI / Advisor Executive Summary:", h2_style))
        story.append(_p(str(ai_summary["executive_summary"]), body_style))

    status_rows = [
        ["Passed", "Warnings", "Failed", "Not Tested", "Not Applicable", "Errors"],
        [
            str(cls.passed_count),
            str(cls.warning_count),
            str(cls.failed_count),
            str(cls.not_tested_count),
            str(cls.not_applicable_count),
            str(cls.error_count),
        ],
    ]
    status_tbl = Table(status_rows, colWidths=[1.16 * inch] * 6)
    status_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(Spacer(1, 0.1 * inch))
    story.append(status_tbl)
    story.append(Spacer(1, 0.15 * inch))

    story.append(_p("Risk Distribution (Detected Fail & Warning Issues)", h2_style))
    sev_rows = [["Severity", "Count"]] + [
        [sev, str(cnt)] for sev, cnt in cls.risk_severity_counts.items()
    ]
    sev_tbl = Table(sev_rows, colWidths=[3.0 * inch, 1.5 * inch])
    sev_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_tbl)

    # --- CATEGORY ASSESSMENT ---
    story.append(Spacer(1, 0.2 * inch))
    story.append(_p("2. Category-Wise Security Assessment", h1_style))
    cat_rows = [["Category", "Weight", "Score", "Pass", "Warn", "Fail", "Not Tested"]]
    for c in score.category_scores:
        cat_rows.append(
            [
                c.category,
                f"{c.weight}%",
                f"{c.score}/100" if c.score is not None else "Not Assessed",
                str(c.passed_count),
                str(c.warning_count),
                str(c.failed_count),
                str(c.not_tested_count),
            ]
        )
    cat_tbl = Table(cat_rows, colWidths=[2.1 * inch, 0.7 * inch, 1.1 * inch, 0.65 * inch, 0.65 * inch, 0.65 * inch, 1.15 * inch])
    cat_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.3),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(cat_tbl)
    story.append(PageBreak())

    # --- DETAILED FINDINGS ---
    story.append(_p("3. Detailed Findings & Educational Explanations", h1_style))
    for idx, f in enumerate(scan.findings, start=1):
        beg = build_educational_guide(f, expert_mode=False)
        exp = build_educational_guide(f, expert_mode=True)

        story.append(
            _p(
                f"{idx}. {f.name} [{f.status.value} | Severity: {f.severity.value} | Confidence: {f.confidence.value}]",
                h2_style,
            )
        )
        story.append(_p(f"Category: {f.category.value} | Component: {f.affected_component}", body_style))
        story.append(_p(f"Expected: {f.expected_behavior}", body_style))
        story.append(_p(f"Observed: {f.observed_behavior}", body_style))
        story.append(_p(f"Evidence: {f.evidence}", mono_style))
        story.append(_p(f"Beginner Explanation: {beg.what_is_it} {beg.why_exists}", body_style))
        story.append(_p(f"Technical Explanation: {exp.what_is_it} {exp.how_it_works}", body_style))
        story.append(_p(f"Remediation: {f.recommended_remediation}", body_style))
        story.append(_p(f"Verification: {f.verification_instructions}", body_style))
        story.append(Spacer(1, 0.08 * inch))

    # --- LIMITATIONS ---
    story.append(_p("4. Assessment Limitations & Responsible Testing Scope", h1_style))
    for lim in scan.limitations:
        story.append(_p(f"• {lim}", body_style))

    doc.build(story)
    return buffer.getvalue()
