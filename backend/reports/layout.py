"""Shared ReportLab page layout, styles, and page decoration."""

from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate


BRAND_ORANGE = colors.HexColor("#E8732A")
DARK_BG = colors.HexColor("#14161A")
CARD_BG = colors.HexColor("#1C1F26")
BORDER_COLOR = colors.HexColor("#2A2D35")
TEXT_PRIMARY = colors.HexColor("#E8E9EC")
TEXT_SECONDARY = colors.HexColor("#9CA0AB")
TEXT_MUTED = colors.HexColor("#6B7080")

SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#EF4444"),
    "HIGH": colors.HexColor("#F59E0B"),
    "MEDIUM": colors.HexColor("#3B82F6"),
    "LOW": colors.HexColor("#6B7280"),
    "INFO": colors.HexColor("#6B7280"),
}


def create_document(buffer, case_id):
    return SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        title=f"Cyber Triage Report — {case_id}",
        author="Cyber Triage Tool",
        subject="Digital Forensic Investigation Report",
    )


def _build_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=28,
        leading=34,
        textColor=BRAND_ORANGE,
        alignment=TA_CENTER,
        spaceAfter=12,
    ))
    styles.add(ParagraphStyle(
        "CoverSub",
        parent=styles["Normal"],
        fontSize=14,
        leading=18,
        textColor=TEXT_SECONDARY,
        alignment=TA_CENTER,
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=16,
        leading=20,
        textColor=BRAND_ORANGE,
        spaceBefore=18,
        spaceAfter=8,
        borderWidth=0,
    ))
    styles.add(ParagraphStyle(
        "SubHeading",
        parent=styles["Heading3"],
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#555555"),
        spaceBefore=10,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        "BodyText2",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#333333"),
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "SmallMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#555555"),
    ))
    styles.add(ParagraphStyle(
        "FindingTitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#1a1a1a"),
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        "CellText",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#333333"),
    ))

    return styles


def _header_footer(canvas, doc):
    canvas.saveState()
    # Header line
    canvas.setStrokeColor(BRAND_ORANGE)
    canvas.setLineWidth(0.5)
    canvas.line(2 * cm, A4[1] - 1.5 * cm, A4[0] - 2 * cm, A4[1] - 1.5 * cm)

    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#888888"))
    canvas.drawString(2 * cm, A4[1] - 1.3 * cm, "CYBER TRIAGE — Digital Forensic Investigation Report")
    canvas.drawRightString(A4[0] - 2 * cm, A4[1] - 1.3 * cm, f"Page {doc.page}")

    # Footer
    canvas.setStrokeColor(colors.HexColor("#CCCCCC"))
    canvas.line(2 * cm, 1.5 * cm, A4[0] - 2 * cm, 1.5 * cm)
    canvas.setFont("Helvetica", 6)
    canvas.drawString(2 * cm, 1.0 * cm, "CONFIDENTIAL — For authorised investigative use only")
    canvas.drawRightString(
        A4[0] - 2 * cm, 1.0 * cm,
        f"Generated {datetime.now(timezone.utc).strftime('%d %b %Y, %H:%M UTC')}",
    )
    canvas.restoreState()
