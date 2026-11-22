"""
PDF report generator for Cyber Triage case records.

Uses ReportLab to produce a professional forensic triage report containing:
  1. Cover page with case ID and generation metadata
  2. Case summary (title, description, status, key facts)
  3. Threat assessment (score composition, artifact priorities)
  4. Priority findings table
  5. Recommended actions
  6. Evidence status
  7. Activity log

The generator accepts a case record dict (the same shape stored in MongoDB /
returned by the ``GET /api/cases/:caseId`` endpoint) and returns a PDF byte
stream ready to be served over HTTP.
"""

import io
from html import escape
import logging
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

logger = logging.getLogger(__name__)


def event_report_context(db, case_id):
    """Aggregate all saved events; never infer population counts from top findings."""
    query = {'case_id': case_id, 'artifact_type': 'system_log'}
    total = db.artifacts.count_documents(query)
    if not total:
        return None
    groups = list(db.artifacts.aggregate([
        {'$match': query}, {'$group': {'_id': {'event_id':'$EventID', 'provider':'$Provider'},
            'count':{'$sum':1}, 'first':{'$min':'$TimeCreated'}, 'last':{'$max':'$TimeCreated'}}},
        {'$sort':{'count':-1, '_id.provider':1, '_id.event_id':1}}, {'$limit':61}]))
    suspicious = {**query, 'matched_rules': {'$exists':True, '$nin': [None, '', 'None']}}
    findings = list(db.artifacts.find(suspicious, {'_id':0}).sort('risk_score', -1).limit(50))
    return {'total':total, 'groups':groups[:60], 'groups_truncated':len(groups)>60,
            'findings':findings, 'finding_count':db.artifacts.count_documents(suspicious),
            'missing_payload':db.artifacts.count_documents({**query, 'EventData':{'$exists':False}}),
            'intakes':list(db.ingestions.find({'case_id':case_id}, {'_id':0, 'status':1, 'stored':1, 'record_count':1}))}


def _build_event_report(case, styles):
    """Compact, measured host-event report. Raw no-match rows are not findings."""
    context = case['event_report']
    elements = []
    def p(value):
        return Paragraph(str(value if value is not None else 'Not recorded'), styles['BodyText2'])
    def heading(number, text):
        elements.append(Paragraph(f'{number}. {text}', styles['SectionHeading']))
    def table(headers, rows, widths):
        data = [[p(v) for v in headers]] + [[p(v) for v in row] for row in rows]
        t = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),BRAND_ORANGE),
            ('VALIGN',(0,0),(-1,-1),'TOP'), ('GRID',(0,0),(-1,-1),.4,colors.HexColor('#DDDDDD')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F9FAFB')]),
            ('LEFTPADDING',(0,0),(-1,-1),5), ('RIGHTPADDING',(0,0),(-1,-1),5)]))
        elements.append(t)
    elements.append(Paragraph('CYBER TRIAGE - Event Evidence Report', styles['SectionHeading']))
    heading(1, 'Case summary')
    elements.append(p(f"{case.get('id')} - {case.get('title', '')}"))
    elements.append(p(case.get('description') or 'No description supplied.'))
    states = [i.get('status') for i in context['intakes']]
    ingestion = 'COMPLETE' if states and all(s == 'complete' for s in states) else 'INCOMPLETE / NOT VERIFIED'
    elements.append(p(f"Evidence ingestion: {ingestion}. Investigation workflow status: {case.get('status', 'Not recorded')}. "
                      'Investigation status is examiner-managed; completed ingestion does not close the case.'))
    heading(2, 'Evidence files and SHA-256')
    for source in case.get('evidence', {}).get('sources', []):
        elements.append(p(f"<b>{source.get('label')}</b> - {source.get('size')}; screening {source.get('state')}"))
        elements.append(p('SHA-256: ' + str(source.get('sha256') or 'Not recorded')))
    heading(3, 'Total events parsed')
    elements.append(p(f"{context['total']} stored event records; {context['finding_count']} events with configured forensic-rule matches. "
                      'Counts describe stored records, not a guarantee that all original evidence was examined.'))
    heading(4, 'Events grouped by Event ID and provider')
    rows = [(g['_id'].get('event_id'), g['_id'].get('provider'), g['count'],
             str(g.get('first') or '') + '<br/>' + str(g.get('last') or '')) for g in context['groups']]
    table(['Event ID','Provider','Count','First / last timestamp'], rows, [45,170,40,226])
    if context.get('groups_truncated'):
        elements.append(p('Only the 60 largest event/provider groups are shown; total event count includes all groups.'))
    heading(5, 'Suspicious findings')
    if not context['findings']:
        elements.append(p('No configured suspicious indicators matched the examined events.'))
    for i, row in enumerate(context['findings'], 1):
        elements.append(p(f"<b>{i}. Event {row.get('EventID')} - {row.get('Provider')} - {row.get('TimeCreated')}</b>"))
        elements.append(p(f"Record ID: {row.get('RecordID')}; source: {row.get('source_file')}; "
                          f"risk {row.get('risk_score')}/100; priority {row.get('priority')}."))
        elements.append(p(row.get('EventSummary') or 'Event summary unavailable in historical normalization.'))
        for field in ('Image','CommandLine','ParentImage','ParentCommandLine','IntegrityLevel','SourceImage','TargetImage','GrantedAccess'):
            if row.get(field):
                elements.append(p(f'{field}: {row[field]}'))
        elements.append(p('Matched rules: ' + str(row.get('matched_rules'))))
    if context['finding_count'] > len(context['findings']):
        elements.append(p(f"Showing {len(context['findings'])} highest-risk matching events; inspect Artifacts for the remainder."))
    heading(6, 'Rule explanations')
    elements.append(p('1102: audit-log-clearing indicator. 7045: service-installation review indicator. '
        '4625: a failed-logon event, not proof of brute force. High Failed Logins requires an explicit count greater than five. '
        'Sysmon 1 Akagi-parent rule requires a recorded Akagi executable parent, a numbered invocation, '
        'a child image and High/System integrity. This is a tool-use review indicator, not proof that UAC was bypassed. '
        'Sysmon 10 alone is process-access telemetry and is not automatically suspicious.'))
    heading(7, 'Risk summary')
    elements.append(p(f"Persisted case risk: {case.get('threatScore')}/100; priority: {case.get('severity')}. "
        'Host event risk uses matched forensic rules only. Zero is legitimate for no-match events. '
        'Network and PE models do not classify EVTX events. Risk is a review priority, not a probability of compromise.'))
    heading(8, 'Scan coverage and limitations')
    if context['missing_payload']:
        elements.append(p(f"STALE NORMALIZATION: {context['missing_payload']} stored events lack EventData. "
            'Process-content rules cannot be retrospectively evaluated from these records. '
            'Re-ingest the original hash-verified evidence into a new comparison case. Historical scores are unchanged.'))
    for source in case.get('evidence', {}).get('sources', []):
        elements.append(p(f"<b>{source.get('label')}</b>"))
        saved = source.get('screening_result') or {}
        parsing = saved.get('coverage', {}).get('parsing') or {}
        elements.append(p(f"Parsing: {parsing.get('status', 'Not recorded')}; enumeration complete: "
                          f"{parsing.get('enumeration_complete', 'unknown')}; skipped: {parsing.get('skipped', 'unknown')}."))
        for key, scan in saved.get('screening', {}).items():
            elements.append(p(f"{key}: {scan.get('status')}; examined {scan.get('examined')}; "
                              f"findings {scan.get('findings')}; scope {scan.get('input_scope')}. {scan.get('reason') or ''}"))
        for warning in saved.get('warnings', []):
            elements.append(p('Limitation: ' + warning))
    elements.append(p('Unavailable, failed and skipped scanners are not negative detections. '
        'YARA scans container bytes and does not attribute a raw match to an event. No match does not establish safety. '
        'Provider message resources are not loaded; summaries are derived from recorded event fields.'))
    heading(9, 'Investigation recommendations')
    elements.append(p('Review matched event timestamps, process ancestry, command lines and related events. '
        'Validate administrative context before concluding compromise. Preserve original EVTX files and hashes. '
        'Inspect any partial coverage or stale-normalization warning before presenting detection results. '
        'Keep the investigation open until an examiner completes review.'))
    return elements

# ---------------------------------------------------------------------------
# Colour palette (dark forensic theme mapped to PDF)
# ---------------------------------------------------------------------------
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


def _severity_color(severity):
    return SEVERITY_COLORS.get(severity, TEXT_SECONDARY)


# ---------------------------------------------------------------------------
# Styles
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Page decoration
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Section builders
# ---------------------------------------------------------------------------

def _build_cover(case, styles):
    """Cover page elements."""
    elements = [
        Spacer(1, 4 * cm),
        Paragraph("CYBER TRIAGE", styles["CoverTitle"]),
        Paragraph("Digital Forensic Investigation Report", styles["CoverSub"]),
        Spacer(1, 1.5 * cm),
        HRFlowable(width="60%", thickness=1, color=BRAND_ORANGE, spaceAfter=20),
        Paragraph(f"Case: <b>{case.get('id', 'N/A')}</b>", styles["CoverSub"]),
        Paragraph(case.get("title", ""), styles["CoverSub"]),
        Spacer(1, 1 * cm),
        Paragraph(f"Examiner: {case.get('examiner', 'N/A')}", styles["CoverSub"]),
        Paragraph(f"Status: {case.get('status', 'N/A')}", styles["CoverSub"]),
        Paragraph(f"Opened: {case.get('openedAt', 'N/A')}", styles["CoverSub"]),
        Paragraph(
            f"Report generated: {datetime.now(timezone.utc).strftime('%d %b %Y, %H:%M UTC')}",
            styles["CoverSub"],
        ),
        Spacer(1, 2 * cm),
        Paragraph(
            "CONFIDENTIAL — For authorised investigative use only",
            ParagraphStyle("ConfNote", parent=styles["Normal"], fontSize=8, textColor=TEXT_MUTED, alignment=TA_CENTER),
        ),
        PageBreak(),
    ]
    return elements


def _build_summary(case, styles):
    """Case summary section."""
    elements = [
        Paragraph("1. Case Summary", styles["SectionHeading"]),
    ]

    # Title and description
    elements.append(Paragraph(f"<b>{case.get('title', '')}</b>", styles["BodyText2"]))
    elements.append(Paragraph(case.get("description", ""), styles["BodyText2"]))
    elements.append(Spacer(1, 6))

    # Metadata table
    summary = case.get("summary", {})
    facts = summary.get("facts", [])
    if facts:
        data = [["Field", "Value"]]
        for fact in facts:
            data.append([fact.get("label", ""), str(fact.get("value", ""))])

        t = Table(data, colWidths=[4 * cm, 12 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 12),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 8))

    # Narrative
    narrative = summary.get("narrative", "")
    if narrative:
        elements.append(Paragraph("<b>Investigation Narrative</b>", styles["SubHeading"]))
        elements.append(Paragraph(narrative, styles["BodyText2"]))

    return elements


def _build_threat_assessment(case, styles):
    """Threat assessment section."""
    assessment = case.get("assessment") or {}
    threat_score = case.get("threatScore")
    if threat_score is None and not assessment and not case.get("artifactPriorities"):
        return [
            Paragraph("2. Threat Assessment", styles["SectionHeading"]),
            Paragraph(
                "Assessment not available — the pipeline has not scored this case yet.",
                styles["BodyText2"],
            ),
        ]

    score_display = f"{threat_score}/100" if threat_score is not None else "0.0/100"
    severity_display = case.get("severity", "LOW")
    network_scored = any(f.get("artifactType") == "network" for f in case.get("findings", []))
    confidence_display = "Network anomaly model and evidence rules" if network_scored else "Evidence-specific rules"
    network_detectors = {s.get('network_analysis', {}).get('model', {}).get('detector_type')
                         for s in case.get('evidence', {}).get('sources', [])}
    if 'supervised_binary' in network_detectors:
        confidence_display = 'Supervised XGBoost detector and evidence rules'
        if 'anomaly_baseline' in network_detectors:
            confidence_display = 'XGBoost / Isolation Forest detectors and evidence rules'
    if any(s.get('disk_scan', {}).get('pe_ml', {}).get('files_classified', 0)
           for s in case.get('evidence', {}).get('sources', [])):
        confidence_display += ' and static PE malware classifier'
    elements = [
        Paragraph("2. Threat Assessment", styles["SectionHeading"]),
        Paragraph(
            f"<b>Threat Score: {score_display}</b> · "
            f"Severity: <b>{severity_display}</b> · "
            f"Scoring Engine: {confidence_display}",
            styles["BodyText2"],
        ),
    ]

    # Score composition
    composition = assessment.get("composition", [])
    if composition:
        elements.append(Paragraph("Score Composition", styles["SubHeading"]))
        data = [[
            Paragraph("Component", styles["CellText"]),
            Paragraph("Score", styles["CellText"]),
            Paragraph("Weight", styles["CellText"]),
            Paragraph("Contribution", styles["CellText"]),
        ]]
        for comp in composition:
            data.append([
                Paragraph(escape(comp.get("label", "")), styles["CellText"]),
                Paragraph(escape(str(comp.get("score", ""))), styles["CellText"]),
                Paragraph(f"{comp.get('weight', 0) * 100:.0f}%", styles["CellText"]),
                Paragraph(escape(str(comp.get("contribution", ""))), styles["CellText"]),
            ])
        t = Table(data, colWidths=[6 * cm, 3 * cm, 3 * cm, 4 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 12),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 8))

    # Artifact priority breakdown
    priorities = case.get("artifactPriorities") or assessment.get("artifactPriorities", [])
    if priorities:
        elements.append(Paragraph("Artifact Priority Distribution", styles["SubHeading"]))
        data = [[Paragraph("Priority", styles["CellText"]), Paragraph("Count", styles["CellText"])]]
        for p in priorities:
            data.append([
                Paragraph(escape(str(p.get("severity", ""))), styles["CellText"]),
                Paragraph(f"{p.get('count', 0):,}", styles["CellText"]),
            ])
        t = Table(data, colWidths=[8 * cm, 8 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 12),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 8))

    # MITRE tactic coverage
    coverage = assessment.get("coverage", [])
    if coverage:
        elements.append(Paragraph("MITRE ATT&CK Tactic Coverage", styles["SubHeading"]))
        data = [[
            Paragraph("Tactic", styles["CellText"]),
            Paragraph("State", styles["CellText"]),
            Paragraph("Note", styles["CellText"]),
        ]]
        for c in coverage:
            state = c.get("state", "")
            state_display = state.upper()
            data.append([
                Paragraph(escape(c.get("tactic", "")), styles["CellText"]),
                Paragraph(escape(state_display), styles["CellText"]),
                Paragraph(escape(c.get("note", "")), styles["CellText"]),
            ])
        t = Table(data, colWidths=[4 * cm, 3 * cm, 9 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 12),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)

    return elements



def _finding_label(finding):
    """Keep long evidence paths out of the compact summary; retain them in details."""
    title = finding.get("title") or "Untitled artifact"
    if finding.get("artifactType") == "file":
        path = title.split(": ", 1)[0].removesuffix(" (No rule match)")
        return path.replace("\\", "/").rsplit("/", 1)[-1] or title
    return title


def _build_findings(case, styles):
    findings = case.get("findings", [])
    elements = [Paragraph("3. Priority Findings", styles["SectionHeading"])]
    if not findings:
        return elements + [Paragraph("No findings recorded.", styles["BodyText2"])]
    elements.append(Paragraph(
        f"{len(findings)} stored artifacts, ranked by risk. For rules-only evidence, zero means no configured rule matched; "
        "it is not a clean bill of health. Network anomaly scores apply only to network flows. "
        "Unmapped ATT&amp;CK techniques are not inferred from filenames.", styles["BodyText2"]))

    def cell(value):
        return Paragraph(str(value if value is not None else "Not recorded"), styles["CellText"])

    data = [[cell(v) for v in ("#", "Artifact", "Rule result / finding", "Priority", "Risk /100")]]
    for i, finding in enumerate(findings, 1):
        title = finding.get("title") or ""
        rule_result = title.split(": ", 1)[-1] if ": " in title else title
        if "No rule match" in title or title == "Scored artifact; no rule match":
            rule_result = "No configured rules matched"
        elif finding.get("artifactType") == "file" and ": " not in title:
            rule_result = "See finding details"
        data.append([cell(i), cell(_finding_label(finding)), cell(rule_result),
                     cell(finding.get("severity")), cell(finding.get("riskScore"))])
    table = Table(data, colWidths=[0.7*cm, 4.8*cm, 6.2*cm, 2.4*cm, 1.9*cm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.extend([table, Spacer(1, 10)])
    for i, finding in enumerate(findings, 1):
        technique = finding.get("technique") or {}
        technique_label = " ".join(str(technique.get(k) or "") for k in ("id", "name")).strip() or "Not mapped"
        rationale = finding.get("rationale") or "Scoring details unavailable."
        rationale = rationale.replace("anomaly score: None", "ML anomaly: not applicable to file/log/registry evidence")
        details = [
            Paragraph(f"{i}. {_finding_label(finding)} - {finding.get('severity', 'Not recorded')} "
                      f"(risk {finding.get('riskScore', 'Not recorded')}/100)", styles["FindingTitle"]),
            Paragraph(f"<b>Finding:</b> {finding.get('title', '')}", styles["BodyText2"]),
            Paragraph(f"<b>Artifact ID:</b> {finding.get('id', '')}", styles["BodyText2"]),
            Paragraph(f"<b>Source evidence:</b> {finding.get('source') or 'Not recorded'}", styles["BodyText2"]),
            Paragraph(rationale, styles["BodyText2"]),
            Paragraph(f"<b>ATT&amp;CK technique:</b> {technique_label}. "
                      f"<b>Confidence:</b> {finding.get('confidence') if finding.get('confidence') is not None else 'Not calibrated'}.", styles["BodyText2"]),
            Paragraph(f"<b>Host:</b> {finding.get('host') or 'Not recorded'} · "
                      f"<b>Recorded:</b> {finding.get('observedAt') or 'Not recorded'}", styles["BodyText2"]),
            Spacer(1, 10),
        ]
        if i == 1:
            details.insert(0, Paragraph("Finding Details", styles["SubHeading"]))
        elements.append(KeepTogether(details))
    return elements


def _build_recommendation(case, styles):
    """Recommended action section."""
    rec = case.get("recommendation")
    if not rec:
        return []

    elements = [
        Paragraph("4. Recommended Action", styles["SectionHeading"]),
        Paragraph(
            f"<b>Urgency:</b> {rec.get('urgency', 'N/A')} · "
            f"<b>Window:</b> {rec.get('window', 'N/A')} · "
            f"<b>Owner:</b> {rec.get('owner', 'N/A')}",
            styles["BodyText2"],
        ),
        Paragraph(f"<b>{rec.get('headline', '')}</b>", styles["BodyText2"]),
        Spacer(1, 4),
    ]

    steps = rec.get("steps", [])
    for i, step in enumerate(steps, 1):
        elements.append(Paragraph(f"{i}. {step}", styles["BodyText2"]))

    rationale = rec.get("rationale", "")
    if rationale:
        elements.append(Spacer(1, 6))
        elements.append(Paragraph("<b>Rationale:</b>", styles["BodyText2"]))
        elements.append(Paragraph(rationale, styles["BodyText2"]))

    return elements


def _build_evidence(case, styles):
    """Evidence status section."""
    evidence = case.get("evidence", {})
    sources = evidence.get("sources", [])
    pending = evidence.get("pending", [])

    if not sources and not pending:
        return []

    elements = [
        Paragraph("5. Evidence Status", styles["SectionHeading"]),
    ]

    if sources:
        elements.append(Paragraph("Acquired Sources", styles["SubHeading"]))
        data = [[
            Paragraph("ID", styles["CellText"]),
            Paragraph("Label", styles["CellText"]),
            Paragraph("Kind", styles["CellText"]),
            Paragraph("Size", styles["CellText"]),
            Paragraph("Integrity", styles["CellText"]),
            Paragraph("State", styles["CellText"]),
        ]]
        for s in sources:
            coverage = s.get('screening_result')
            if coverage:
                elements.append(Paragraph(escape(
                    f"Unified screening: {coverage['overall_scan_status']}; type {coverage['evidence_type']}; "
                    f"SHA-256 {coverage['evidence_sha256']}. "
                    f"Findings: {coverage['coverage']['findings_total']}; details returned: {coverage['coverage']['findings_returned']}. "
                    "No detection does not establish safety. Risk bands are project review policy, not CVSS."), styles['BodyText2']))
                for scan in coverage['screening'].values():
                    elements.append(Paragraph(escape(
                        f"{scan['scanner']}: {scan['status']}; scope {scan['input_scope']}; "
                        f"examined {scan['examined']}; skipped {scan['skipped']}; findings {scan['findings']}; "
                        f"seconds {scan['processing_seconds']}; version {scan['scanner_version']}; "
                        f"identifier {scan.get('identifier')}. {scan.get('reason') or ''}"), styles['BodyText2']))
                    if scan.get('skipped_count_exact') is False:
                        elements.append(Paragraph('Enumeration stopped; the remaining skipped population is unknown. Counts are lower bounds.', styles['BodyText2']))
                for warning in coverage.get('warnings', []):
                    elements.append(Paragraph(escape('Screening limitation: '+warning), styles['BodyText2']))
                container_hits = [hit for hit in coverage.get('iocs', []) if hit.get('input_scope') == 'uploaded_container_bytes']
                if container_hits:
                    elements.append(Paragraph(escape('Container-level signatures (no verified record association): '+
                        ', '.join(hit['namespace']+':'+hit['rule'] for hit in container_hits)), styles['BodyText2']))
                for indicator in coverage.get('findings', []):
                    identity = '; '.join(f'{key}: {value}' for key,value in indicator['artifact'].items())
                    elements.append(Paragraph(escape(
                        f"Screening finding: {identity}; engines {', '.join(indicator['detection_sources'])}; "
                        f"priority {indicator['priority']}; risk {indicator['risk_score']}. {indicator.get('risk_explanation')}. "
                        f"YARA rules: {[hit['rule'] for hit in indicator.get('yara_matches', [])]}; "
                        f"forensic rules: {', '.join(indicator.get('forensic_rule_matches', [])) or 'none'}."), styles['BodyText2']))
                    pe = indicator.get('pe_ml') or {}
                    if pe.get('status') == 'CLASSIFIED':
                        elements.append(Paragraph(escape(
                            f"PE ML prediction: {pe['prediction']}; model score {pe['model_score']}; threshold {pe['threshold']}. "
                            f"Model {pe['model_id']}; version {pe['model_version']}; SHA-256 {pe['model_sha256']}; "
                            f"extractor {pe['feature_extractor_version']}. Score is not calibrated confidence."), styles['BodyText2']))
                    network = indicator.get('network_ml') or {}
                    if network:
                        elements.append(Paragraph(escape(
                            f"Network prediction: {network.get('binary_prediction')}; model score {network.get('model_score')}; "
                            f"threshold {network.get('decision_threshold')}; model {network.get('model_id')}. "
                            "Score is not calibrated confidence."), styles['BodyText2']))
            else:
                elements.append(Paragraph('Unified screening coverage was not recorded for this historical evidence.', styles['BodyText2']))
            if s.get('network_analysis'):
                analysis = s['network_analysis']
                model, summary = analysis['model'], analysis['summary']
                elements.append(Paragraph(escape(
                    f"Network analysis: {model['detector_type']}; model {model['model_id']}; "
                    f"SHA-256 {model.get('model_sha256')}; threshold {model['active_threshold']}. "
                    f"Flows: {summary.get('total_records')}; attack/anomaly decisions: {summary.get('classified_attacks')}; "
                    f"benign/normal decisions: {summary.get('classified_benign')}. "
                    f"{model['score_interpretation']}. Scores and risk priorities are not accuracy or calibrated confidence."), styles['BodyText2']))
                if model.get('external_dataset'):
                    external=model['external_dataset']; compatibility=external['compatibility']
                    elements.append(Paragraph(escape(
                        f"External source: {compatibility['dataset']}; adapter {compatibility['adapter_version']}; "
                        f"compatibility {compatibility['status']}; model bundle version {model.get('model_version')}. "
                        f"Source rows: {external['input_rows']}; valid: {external['valid_rows']}; excluded: {external['excluded_rows']}. "
                        f"{compatibility['limitations']} Frozen scaler and threshold; no retraining."),styles['BodyText2']))
            if s.get('disk_scan'):
                scan = s['disk_scan']
                if scan.get('pe_ml'):
                    pe = scan['pe_ml']
                    elements.append(Paragraph(escape(
                        f"PE malware ML: {pe['files_classified']} classified; {pe['malicious']} malicious predictions; "
                        f"{pe['benign']} benign predictions; {pe['files_excluded']} excluded; {pe['classification_errors']} errors. "
                        f"Model: {pe['model']['model_id']}; version {pe['model']['model_version']}; "
                        f"SHA-256 {pe['model']['model_sha256']}; extractor {pe['model']['feature_extractor_version']}. "
                        "Static model scores are not calibrated confidence or per-file accuracy. Benign predictions do not establish safety."), styles['BodyText2']))
                elements.append(Paragraph(escape(
                    f"Disk scan {scan['scan_status']}: {scan['files_scanned']} scanned, "
                    f"{scan['files_skipped']} skipped, {scan['files_with_yara_matches']} matched; "
                    f"ruleset {scan.get('ruleset_id')}. " + '; '.join(scan.get('warnings', []))), styles['BodyText2']))
                elements.append(Paragraph(escape(
                    f"Evidence SHA-256: {s.get('sha256')}. "
                    f"Entries: {scan.get('entries_discovered')}; regular files: {scan.get('regular_files_discovered')}; "
                    f"eligible: {scan.get('total_eligible_files')}; excluded by limits: {scan.get('files_skipped_limits')}; "
                    f"failed: {scan.get('files_failed')}; non-file entries ignored: {scan.get('non_file_entries_ignored')}. "
                    f"Timings (seconds): {scan.get('timings')}. "
                    "Scope: regular default file streams; no deleted-file recovery or alternate stream guarantee. "
                    "No signature match does not establish safety. Duration checks between native parser calls are cooperative."), styles['BodyText2']))
            raw_id = s.get("id", "")
            short_id = f"IN-...{raw_id[-6:]}" if len(raw_id) > 12 else raw_id
            raw_size = str(s.get("size", ""))
            data.append([
                Paragraph(escape(short_id), styles["CellText"]),
                Paragraph(escape(s.get("label", "")), styles["CellText"]),
                Paragraph(escape(s.get("kind", "")), styles["CellText"]),
                Paragraph(escape(raw_size), styles["CellText"]),
                Paragraph(escape(s.get("integrity", "")), styles["CellText"]),
                Paragraph(escape(s.get("state", "")), styles["CellText"]),
            ])
        t = Table(data, colWidths=[2.2 * cm, 4.4 * cm, 2.2 * cm, 2.6 * cm, 3.5 * cm, 2.5 * cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("LEADING", (0, 0), (-1, -1), 10),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 8))

    if pending:
        elements.append(Paragraph("Outstanding Acquisitions", styles["SubHeading"]))
        for p in pending:
            elements.append(Paragraph(
                f"<b>{escape(p.get('label', ''))}</b>: {escape(p.get('reason', ''))}",
                styles["BodyText2"],
            ))

    return elements


def _build_activity(case, styles):
    """Activity log section."""
    activity = case.get("activity", [])
    if not activity:
        return []

    elements = [
        Paragraph("6. Activity Log", styles["SectionHeading"]),
    ]

    data = [[
        Paragraph("Time", styles["CellText"]),
        Paragraph("Kind", styles["CellText"]),
        Paragraph("Severity", styles["CellText"]),
        Paragraph("Message", styles["CellText"]),
        Paragraph("Actor", styles["CellText"]),
    ]]
    for a in activity:
        raw_time = str(a.get("relative", a.get("at", "")))
        if "T" in raw_time and len(raw_time) >= 19:
            display_time = raw_time[:19].replace("T", " ")
        else:
            display_time = raw_time
        data.append([
            Paragraph(escape(display_time), styles["CellText"]),
            Paragraph(escape(a.get("kind", "")), styles["CellText"]),
            Paragraph(escape(a.get("severity", "")), styles["CellText"]),
            Paragraph(escape(a.get("message", "")), styles["CellText"]),
            Paragraph(escape(a.get("actor", "")), styles["CellText"]),
        ])

    t = Table(data, colWidths=[3.2 * cm, 1.8 * cm, 1.8 * cm, 7.6 * cm, 3.0 * cm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8732A")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("LEADING", (0, 0), (-1, -1), 10),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F9FAFB")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F9FAFB"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E5E7EB")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(t)

    return elements



# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_case_report(case_record):
    """
    Generate a PDF triage report for a case record.

    Parameters
    ----------
    case_record : dict
        A case record in the shape returned by ``GET /api/cases/:caseId``.

    Returns
    -------
    bytes
        The PDF document as a byte string.
    """
    def safe(value):
        if isinstance(value, str):
            return escape(value)
        if isinstance(value, dict):
            return {key: safe(item) for key, item in value.items()}
        if isinstance(value, list):
            return [safe(item) for item in value]
        return value
    case_record = safe(case_record)
    buffer = io.BytesIO()
    styles = _build_styles()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        title=f"Cyber Triage Report — {case_record.get('id', 'Unknown')}",
        author="Cyber Triage Tool",
        subject="Digital Forensic Investigation Report",
    )

    elements = []
    if case_record.get('event_report'):
        elements.extend(_build_event_report(case_record, styles))
    else:
        elements.extend(_build_cover(case_record, styles))
        elements.extend(_build_summary(case_record, styles))
        elements.extend(_build_threat_assessment(case_record, styles))
        case_record['findings'] = [f for f in case_record.get('findings', [])
            if f.get('riskScore', 0) or 'no rule match' not in str(f.get('title', '')).lower()]
        elements.extend(_build_findings(case_record, styles))
        elements.extend(_build_recommendation(case_record, styles))
        elements.extend(_build_evidence(case_record, styles))
        elements.extend(_build_activity(case_record, styles))

    doc.build(elements, onFirstPage=_header_footer, onLaterPages=_header_footer)

    pdf_bytes = buffer.getvalue()
    buffer.close()

    logger.info(
        "Generated PDF report for case %s (%d bytes)",
        case_record.get("id", "?"),
        len(pdf_bytes),
    )
    return pdf_bytes
