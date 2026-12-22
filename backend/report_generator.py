"""Compose a forensic case PDF from shared layout and report sections."""

import io
import logging
from html import escape

from backend.reports.case_sections import (
    _build_activity, _build_cover, _build_evidence, _build_findings,
    _build_recommendation, _build_summary, _build_threat_assessment,
    _finding_label as _finding_label,
)
from backend.reports.evtx_sections import _build_event_report, event_report_context as event_report_context
from backend.reports.layout import _build_styles, _header_footer, create_document
from backend.reports.layout import SEVERITY_COLORS as SEVERITY_COLORS


logger = logging.getLogger(__name__)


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

    doc = create_document(buffer, case_record.get('id', 'Unknown'))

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
