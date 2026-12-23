"""Compose a forensic case PDF from shared layout and report sections."""

import io
import logging
from html import escape
from itertools import zip_longest

from backend.reports.case_sections import (
    _build_activity, _build_cover, _build_evidence, _build_findings,
    _build_recommendation, _build_summary, _build_threat_assessment,
    _finding_label as _finding_label,
)
from backend.reports.evtx_sections import _build_event_report, event_report_context as event_report_context
from backend.reports.layout import _build_styles, _header_footer, create_document
from backend.reports.layout import SEVERITY_COLORS as SEVERITY_COLORS


logger = logging.getLogger(__name__)

PDF_FINDING_LIMIT = 30
PDF_PRIORITY_FINDING_LIMIT = 10
PDF_EVENT_FINDING_LIMIT = 10
PDF_EVIDENCE_FINDING_LIMIT = 20
PDF_SOURCE_FINDING_LIMIT = 3


def _has_other_evidence(case, event_report):
    if (event_report.get('has_other_artifacts')
            or case.get('counts', {}).get('artifacts', 0) > event_report['total']
            or case.get('iocs')):
        return True
    for source in case.get('evidence', {}).get('sources', []):
        screening = source.get('screening_result') or {}
        evidence_type = screening.get('evidence_type') or source.get('kind')
        if evidence_type not in ('evtx', 'evtx_export') or screening.get('iocs'):
            return True
    return False


def _limit_evidence_findings(evidence, limit):
    sources = []
    by_type = {}
    for original in evidence.get('sources', []):
        screening = original.get('screening_result')
        if not screening:
            sources.append(original)
            continue

        # Container IOC matches also appear in the scanner preview. Give each
        # one a single place in the report, including matches outside the preview.
        hits = [hit for hit in screening.get('iocs', []) if hit.get('input_scope') == 'uploaded_container_bytes']
        findings = [row for row in screening.get('findings', [])
                    if not (hits and (row.get('artifact') or {}).get('container'))]
        details = [('report_iocs', hit) for hit in hits[:PDF_SOURCE_FINDING_LIMIT]]
        details.extend(('findings', row) for row in findings[:PDF_SOURCE_FINDING_LIMIT])
        coverage = {**screening, 'findings': [], 'report_iocs': [],
                    'report_findings_total': max(screening.get('coverage', {}).get('findings_total') or 0,
                                                 len(hits) + len(findings))}
        sources.append({**original, 'screening_result': coverage})
        if details:
            evidence_type = screening.get('evidence_type') or original.get('kind')
            by_type.setdefault(evidence_type, []).append((coverage, details))

    # Keep early or numerous uploads of one evidence type from taking every slot.
    ordered = [source for group in zip_longest(*by_type.values()) for source in group if source is not None]
    for index in range(PDF_SOURCE_FINDING_LIMIT):
        for coverage, details in ordered:
            if limit > 0 and index < len(details):
                key, detail = details[index]
                coverage[key].append(detail)
                limit -= 1
    return {**evidence, 'sources': sources}


def _limit_report_findings(case, event_only):
    event = case.get('event_report')
    events = event.get('findings', [])[:min(PDF_EVENT_FINDING_LIMIT, PDF_FINDING_LIMIT)] if event else []
    if event:
        case = {**case, 'event_report': {**event, 'findings': events}}
    if event_only:
        return {**case, 'evidence': _limit_evidence_findings(case.get('evidence', {}), 0)}

    findings = [f for f in case.get('findings', [])
                if f.get('riskScore', 0) or 'no rule match' not in str(f.get('title', '')).lower()]
    total = max(len(findings), case.get('counts', {}).get('priorityFindings') or 0)
    priority = findings[:min(PDF_PRIORITY_FINDING_LIMIT, PDF_FINDING_LIMIT - len(events))]
    evidence_limit = min(PDF_EVIDENCE_FINDING_LIMIT, PDF_FINDING_LIMIT - len(events) - len(priority))
    return {**case, 'findings': priority, 'report_priority_total': total,
            'evidence': _limit_evidence_findings(case.get('evidence', {}), evidence_limit)}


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
    event_report = case_record.get('event_report')
    event_only = bool(event_report and not _has_other_evidence(case_record, event_report))
    case_record = safe(_limit_report_findings(case_record, event_only))
    buffer = io.BytesIO()
    styles = _build_styles()

    doc = create_document(buffer, case_record.get('id', 'Unknown'))

    event_report = case_record.get('event_report')
    if event_only:
        elements = _build_event_report(case_record, styles)
    else:
        elements = _build_cover(case_record, styles)
        elements.extend(_build_summary(case_record, styles))
        elements.extend(_build_threat_assessment(case_record, styles))
        elements.extend(_build_findings(case_record, styles))
        elements.extend(_build_recommendation(case_record, styles))
        elements.extend(_build_evidence(case_record, styles))
        elements.extend(_build_activity(case_record, styles))
        if event_report:
            elements.extend(_build_event_report(case_record, styles, mixed=True))

    doc.build(elements, onFirstPage=_header_footer, onLaterPages=_header_footer)

    pdf_bytes = buffer.getvalue()
    buffer.close()

    logger.info(
        "Generated PDF report for case %s (%d bytes)",
        case_record.get("id", "?"),
        len(pdf_bytes),
    )
    return pdf_bytes
