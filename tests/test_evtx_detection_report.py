import io
import os
from pathlib import Path

import pytest
from pypdf import PdfReader

from ml.risk_scorer import RiskScorer
from backend.report_generator import event_report_context, generate_case_report


def test_real_sysmon_positive_and_negative():
    path = os.getenv('EVTX_POSITIVE_FIXTURE')
    if not path or not Path(path).is_file():
        pytest.skip('Set EVTX_POSITIVE_FIXTURE to the existing UACME_59_Sysmon.evtx')
    from forensics.evtx_parser import parse_evtx
    frame = parse_evtx(path)
    assert frame.attrs['parsing']['status'] == 'COMPLETED'
    rows = RiskScorer().score_records(frame.to_dict('records'))
    assert len(rows) == 7
    positive = [r for r in rows if r['matched_rules'] != 'None']
    assert len(positive) == 1
    assert positive[0]['RecordID'] == '2164889'
    assert positive[0]['risk_score'] == 75
    assert positive[0]['EventData']['ParentImage'] == positive[0]['ParentImage']
    assert positive[0]['TimeCreated'] and positive[0]['CommandLine']
    assert all(r['risk_score'] == 0 for r in rows if r['RecordID'] != '2164889')


def test_sysmon_rule_requires_provider_invocation_and_elevation():
    row = {'artifact_type':'system_log', 'EventID':1, 'Provider':'Microsoft-Windows-Sysmon',
           'ParentImage':r'C:\Tools\Akagi_64.exe', 'ParentCommandLine':'Akagi_64.exe 59 cmd.exe',
           'Image':r'C:\Windows\System32\taskmgr.exe', 'IntegrityLevel':'High'}
    scorer = RiskScorer()
    assert scorer.score_records([row])[0]['risk_score'] == 75
    for field, value in [('Provider','Ordinary'), ('IntegrityLevel','Medium'),
                         ('ParentCommandLine',''), ('Image',''), ('ParentImage',r'C:\Windows\explorer.exe')]:
        assert scorer.score_records([{**row,field:value}])[0]['risk_score'] == 0


@pytest.mark.parametrize('event,risk', [(1102,90),(7045,60),(4625,25),(1001,0)])
def test_event_indicator_risks(event, risk):
    result = RiskScorer().score_records([{'artifact_type':'system_log','EventID':event}])[0]
    assert result['risk_score'] == risk


@pytest.mark.parametrize('event', [1102,7045,4625])
def test_event_ids_from_unrelated_provider_are_not_security_indicators(event):
    assert RiskScorer().score_records([{'artifact_type':'system_log','EventID':event,
        'Provider':'Ordinary Application Provider'}])[0]['risk_score'] == 0


@pytest.mark.parametrize('missing_payload', [0, 1348])
def test_compact_event_report_counts_and_native_payload_warning(missing_payload):
    case = {'id':'REPORT-UNIT','title':'Safe <text>', 'status':'INGESTING', 'threatScore':0,
            'evidence':{'sources':[]}, 'event_report':{'total':1348, 'finding_count':0,
            'findings':[], 'groups':[{'_id':{'event_id':1001,'provider':'Example'},'count':1348,
                'first':'2026-01-01T12:00:00Z','last':'2026-01-01T13:00:00Z'}],
            'missing_payload':missing_payload,'intakes':[{'status':'complete'}]}}
    pdf = PdfReader(io.BytesIO(generate_case_report(case)))
    text = '\n'.join(p.extract_text() for p in pdf.pages)
    assert len(pdf.pages) <= 3
    for expected in ('1348', '1001', 'Example', 'No configured suspicious indicators matched the examined events.',
                     'Evidence ingestion: COMPLETE', 'Investigation workflow status: INGESTING',
                     '9. Investigation recommendations'):
        assert expected in text
    assert ('STALE NORMALIZATION' in text) == bool(missing_payload)
    assert 'Scored artifact; no rule match' not in text


def test_mixed_report_preserves_event_pe_network_yara_and_forensic_findings():
    def source(label, evidence_type, **finding):
        return {
            'label': label, 'kind': evidence_type, 'state': 'COMPLETED',
            'screening_result': {
                'overall_scan_status': 'COMPLETED', 'evidence_type': evidence_type, 'evidence_sha256': 'a' * 64,
                'coverage': {'findings_total': 1, 'findings_returned': 1}, 'screening': {},
                'findings': [{'artifact': {'source_row': 1}, 'detection_sources': ['forensic_rules'],
                              'priority': 'HIGH', 'risk_score': 50, **finding}],
            },
        }

    pe = source('launcher.exe', 'pe', detection_sources=['pe_ml', 'yara'],
                pe_ml={'status': 'CLASSIFIED', 'prediction': 'benign', 'model_score': 0.1, 'threshold': 0.5,
                       'model_id': 'PE-fixture-model', 'model_version': '1', 'model_sha256': 'b' * 64,
                       'feature_extractor_version': 'fixture-features'},
                yara_matches=[{'rule': 'Fixture_YARA_Marker'}])
    network = source('flows.csv', 'network_csv', detection_sources=['network_ml'],
                     network_ml={'binary_prediction': 'ATTACK', 'model_score': 0.9,
                                 'decision_threshold': 0.5, 'model_id': 'XGB-fixture-model'})
    case = {
        'id': 'REPORT-MIXED', 'title': 'Mixed evidence', 'status': 'REVIEW', 'threatScore': 90,
        'evidence': {'sources': [
            {'label': 'events.evtx', 'kind': 'evtx', 'state': 'COMPLETED'}, pe, network,
            source('registry.reg', 'registry_export', forensic_rule_matches=['Registry fixture rule']),
            source('listing.csv', 'file_export', forensic_rule_matches=['File listing fixture rule']),
        ]},
        'event_report': {
            'total': 1, 'groups': [{'count': 1, '_id': {'event_id': 1102, 'provider': 'Event Fixture'}}],
            'finding_count': 1, 'missing_payload': 0, 'intakes': [{'status': 'complete'}],
            'findings': [{'EventID': 1102, 'Provider': 'Event Fixture', 'RecordID': 123,
                          'source_file': 'events.evtx', 'EventSummary': 'Fixture audit log cleared',
                          'matched_rules': 'Audit log cleared', 'risk_score': 90, 'priority': 'CRITICAL'}],
        },
    }
    text = '\n'.join(p.extract_text() for p in PdfReader(io.BytesIO(generate_case_report(case))).pages)

    for expected in ('Evidence ingestion: COMPLETE', 'Events grouped by Event ID and provider',
                     'Fixture audit log cleared', 'PE ML prediction: benign', 'PE-fixture-model',
                     'Network prediction: ATTACK', 'XGB-fixture-model', 'Fixture_YARA_Marker',
                     'Registry fixture rule', 'File listing fixture rule'):
        assert expected in text
    assert 'STALE NORMALIZATION' not in text


def test_report_distinguishes_container_hits_and_benign_pe_from_ranked_artifacts():
    screening = {
        'overall_scan_status': 'COMPLETED', 'evidence_type': 'pe', 'evidence_sha256': 'a' * 64,
        'coverage': {'findings_total': 1}, 'iocs': [
            {'input_scope': 'uploaded_container_bytes', 'namespace': 'demo', 'rule': 'TestMarker'}],
        'screening': {'pe_ml': {
            'scanner': 'pe_ml', 'status': 'COMPLETED', 'input_scope': 'uploaded_container_bytes',
            'examined': 1, 'skipped': 0, 'findings': 0, 'processing_seconds': 1, 'scanner_version': '1',
            'prediction_counts': {'benign': 1, 'malicious': 0}}},
    }
    case = {'id': 'REPORT-PE', 'title': 'PE', 'threatScore': 25, 'evidence': {'sources': [
        {'label': 'demo.bin', 'kind': 'pe', 'state': 'COMPLETED', 'screening_result': screening}]}}
    text = ' '.join(' '.join(p.extract_text() for p in PdfReader(io.BytesIO(generate_case_report(case))).pages).split())
    assert 'No findings recorded' not in text
    assert 'Container-level YARA matches' in text and text.count('TestMarker') == 1
    assert 'static PE malware classifier' in text and 'Static PE predictions: 1 benign, 0 malicious' in text
    assert '4. Recommended Action' in text


@pytest.mark.integration
def test_event_payload_warning_excludes_fresh_exports_and_keeps_legacy_native_evtx(mongo_app):
    from backend.db import get_db

    client = mongo_app.test_client()
    case_id = client.post('/api/cases', json={'title': 'Event payload provenance'}).json['id']
    response = client.post('/api/ingest', data={
        'caseId': case_id, 'kind': 'evtx',
        'file': (io.BytesIO(b'EventID,TimeCreated,EventRecordID\n1102,2026-01-01T12:00:00,819\n'), 'export.evtx'),
    })
    assert response.status_code == 200, response.json
    assert response.json['evidence_type'] == 'evtx_export'
    with mongo_app.app_context():
        db = get_db()
        assert db.artifacts.count_documents({'case_id': case_id, 'EventData': {'$exists': False}}) == 1
        context = event_report_context(db, case_id)
        assert context['total'] == 1 and context['missing_payload'] == 0
        assert context['groups'][0]['first'] == context['groups'][0]['last'] == '2026-01-01T12:00:00'

        db.ingestions.insert_one({'case_id': case_id, 'id': 'IN-NATIVE', 'status': 'complete',
                                  'screening_result': {'evidence_type': 'evtx'}})
        event = {'case_id': case_id, 'artifact_type': 'system_log', 'EventID': 1001}
        db.artifacts.insert_many([
            {**event, 'source_file': 'renamed.bin', 'intake_id': 'IN-NATIVE'},
            {**event, 'source_file': 'legacy.EVTX'},
            {**event, 'source_file': 'current.evtx', 'intake_id': 'IN-NATIVE', 'EventData': {}},
            {**event, 'source_file': 'legacy-export.csv'},
        ])
        context = event_report_context(db, case_id)
        assert context['total'] == 5 and context['missing_payload'] == 2

    report = client.get(f'/api/report/{case_id}')
    assert report.status_code == 200
    text = '\n'.join(p.extract_text() for p in PdfReader(io.BytesIO(report.data)).pages)
    assert 'STALE NORMALIZATION: 2 stored native EVTX records lack EventData' in text
    assert text.count('2026-01-01T12:00:00') >= 3
    assert 'unavailable in historical normalization' not in text
