"""Stored event aggregation and EVTX-specific report sections."""

from reportlab.lib import colors
from reportlab.platypus import Paragraph, Table, TableStyle

from backend.reports.layout import BRAND_ORANGE


def event_report_context(db, case_id):
    """Aggregate all saved events; never infer population counts from top findings."""
    query = {'case_id': case_id, 'artifact_type': 'system_log'}
    total = db.artifacts.count_documents(query)
    if not total:
        return None
    # Exports can retain only observed_at. Never substitute ingestion time.
    timestamp = {'$ifNull': ['$TimeCreated', {'$ifNull': ['$Timestamp', '$observed_at']}]}
    groups = list(db.artifacts.aggregate([
        {'$match': query}, {'$group': {'_id': {'event_id':'$EventID', 'provider':'$Provider'},
            'count':{'$sum':1}, 'first':{'$min':timestamp}, 'last':{'$max':timestamp}}},
        {'$sort':{'count':-1, '_id.provider':1, '_id.event_id':1}}, {'$limit':61}]))
    suspicious = {**query, 'matched_rules': {'$exists':True, '$nin': [None, '', 'None']}}
    findings = list(db.artifacts.find(suspicious, {'_id':0}).sort('risk_score', -1).limit(50))
    intakes = list(db.ingestions.find({'case_id': case_id}, {
        '_id': 0, 'id': 1, 'status': 1, 'stored': 1, 'record_count': 1, 'screening_result.evidence_type': 1,
    }))
    evidence_types = {
        intake['id']: evidence_type
        for intake in intakes
        if intake.get('id') and (evidence_type := (intake.get('screening_result') or {}).get('evidence_type'))
    }
    # Older native records can lack an intake type. Only use the filename when
    # persisted provenance cannot distinguish native EVTX from an export.
    missing_payload = db.artifacts.count_documents({
        **query, 'EventData': {'$exists': False},
        '$or': [
            {'intake_id': {'$in': [key for key, value in evidence_types.items() if value == 'evtx']}},
            {'intake_id': {'$nin': list(evidence_types)}, 'source_file': {'$regex': r'\.evtx$', '$options': 'i'}},
        ],
    })
    return {'total':total, 'groups':groups[:60], 'groups_truncated':len(groups)>60,
            'findings':findings, 'finding_count':db.artifacts.count_documents(suspicious),
            'missing_payload': missing_payload, 'intakes': intakes,
            'has_other_artifacts': db.artifacts.find_one(
                {'case_id': case_id, 'artifact_type': {'$ne': 'system_log'}}, {'_id': 1}) is not None}


def _build_event_report(case, styles, *, mixed=False):
    """Render the event findings as a standalone report or a case section."""
    context = case['event_report']
    elements = []
    def p(value):
        return Paragraph(str(value if value is not None else 'Not recorded'), styles['BodyText2'])
    def heading(number, text):
        elements.append(Paragraph(f'{number}. {text}', styles['SectionHeading']))
    def event_heading(number, text):
        if mixed:
            elements.append(Paragraph(text, styles['SubHeading']))
        else:
            heading(number, text)
    def table(headers, rows, widths):
        data = [[p(v) for v in headers]] + [[p(v) for v in row] for row in rows]
        t = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),BRAND_ORANGE),
            ('VALIGN',(0,0),(-1,-1),'TOP'), ('GRID',(0,0),(-1,-1),.4,colors.HexColor('#DDDDDD')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F9FAFB')]),
            ('LEFTPADDING',(0,0),(-1,-1),5), ('RIGHTPADDING',(0,0),(-1,-1),5)]))
        elements.append(t)
    if mixed:
        heading(7, 'Event Evidence')
    else:
        elements.append(Paragraph('CYBER TRIAGE - Event Evidence Report', styles['SectionHeading']))
        heading(1, 'Case summary')
        elements.append(p(f"{case.get('id')} - {case.get('title', '')}"))
        elements.append(p(case.get('description') or 'No description supplied.'))
    states = [i.get('status') for i in context['intakes']]
    ingestion = 'COMPLETE' if states and all(s == 'complete' for s in states) else 'INCOMPLETE / NOT VERIFIED'
    elements.append(p(f"Evidence ingestion: {ingestion}. Investigation workflow status: {case.get('status', 'Not recorded')}. "
                      'Investigation status is examiner-managed; completed ingestion does not close the case.'))
    if not mixed:
        heading(2, 'Evidence files and SHA-256')
        for source in case.get('evidence', {}).get('sources', []):
            elements.append(p(f"<b>{source.get('label')}</b> - {source.get('size')}; screening {source.get('state')}"))
            elements.append(p('SHA-256: ' + str(source.get('sha256') or 'Not recorded')))
    event_heading(3, 'Total events parsed')
    elements.append(p(f"{context['total']} stored event records; {context['finding_count']} events with configured forensic-rule matches. "
                      'Counts describe stored records, not a guarantee that all original evidence was examined.'))
    event_heading(4, 'Events grouped by Event ID and provider')
    rows = [(g['_id'].get('event_id'), g['_id'].get('provider'), g['count'],
             str(g.get('first') or '') + '<br/>' + str(g.get('last') or '')) for g in context['groups']]
    table(['Event ID','Provider','Count','First / last timestamp'], rows, [45,170,40,226])
    if context.get('groups_truncated'):
        elements.append(p('Only the 60 largest event/provider groups are shown; total event count includes all groups.'))
    event_heading(5, 'Suspicious findings')
    if not context['finding_count']:
        elements.append(p('No configured suspicious indicators matched the examined events.'))
    for i, row in enumerate(context['findings'], 1):
        at = row.get('TimeCreated') or row.get('Timestamp') or row.get('observed_at') or 'Time not recorded'
        provider = row.get('Provider') or 'Provider not recorded'
        elements.append(p(f"<b>{i}. Event {row.get('EventID')} - {provider} - {at}</b>"))
        elements.append(p(f"Record ID: {row.get('RecordID', 'Not recorded')}; source: {row.get('source_file')}; "
                          f"risk {row.get('risk_score')}/100; priority {row.get('priority')}."))
        if row.get('EventSummary'):
            elements.append(p(row['EventSummary']))
        for field in ('Image','CommandLine','ParentImage','ParentCommandLine','IntegrityLevel','SourceImage','TargetImage','GrantedAccess'):
            if row.get(field):
                elements.append(p(f'{field}: {row[field]}'))
        elements.append(p('Matched rules: ' + str(row.get('matched_rules'))))
    if context['finding_count'] > len(context['findings']):
        shown = len(context['findings'])
        total = context['finding_count']
        elements.append(p(f"Showing {shown:,} of {total:,} matching events. {total - shown:,} omitted from this PDF. "
                          'Inspect Artifacts for the remaining events.'))
    event_heading(6, 'Rule explanations')
    elements.append(p('1102: audit-log-clearing indicator. 7045: service-installation review indicator. '
        '4625: a failed-logon event, not proof of brute force. High Failed Logins requires an explicit count greater than five. '
        'Sysmon 1 Akagi-parent rule requires a recorded Akagi executable parent, a numbered invocation, '
        'a child image and High/System integrity. This is a tool-use review indicator, not proof that UAC was bypassed. '
        'Sysmon 10 alone is process-access telemetry and is not automatically suspicious.'))
    if not mixed:
        heading(7, 'Risk summary')
        elements.append(p(f"Persisted case risk: {case.get('threatScore')}/100; priority: {case.get('severity')}. "
            'Host event risk uses matched forensic rules only. Zero is legitimate for no-match events. '
            'Network and PE models do not classify EVTX events. Risk is a review priority, not a probability of compromise.'))
        heading(8, 'Scan coverage and limitations')
    if context['missing_payload']:
        elements.append(p(f"STALE NORMALIZATION: {context['missing_payload']} stored native EVTX records lack EventData. "
            'Process-content rules cannot be retrospectively evaluated from these records. '
            'Re-ingest the original hash-verified evidence into a new comparison case. Historical scores are unchanged.'))
    if mixed:
        return elements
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
