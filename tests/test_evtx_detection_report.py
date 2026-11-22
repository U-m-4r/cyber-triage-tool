import io
import os
from pathlib import Path

import pytest
from pypdf import PdfReader

from ml.risk_scorer import RiskScorer
from backend.report_generator import generate_case_report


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


def test_compact_event_report_counts_no_matches_and_stale_payload():
    case = {'id':'REPORT-UNIT','title':'Safe <text>', 'status':'INGESTING', 'threatScore':0,
            'evidence':{'sources':[]}, 'event_report':{'total':1348, 'finding_count':0,
            'findings':[], 'groups':[{'_id':{'event_id':1001,'provider':'Example'},'count':1348,
                'first':'2026-01-01T12:00:00Z','last':'2026-01-01T13:00:00Z'}],
            'missing_payload':1348,'intakes':[{'status':'complete'}]}}
    pdf = PdfReader(io.BytesIO(generate_case_report(case)))
    text = '\n'.join(p.extract_text() for p in pdf.pages)
    assert len(pdf.pages) <= 3
    for expected in ('1348', '1001', 'Example', 'No configured suspicious indicators matched the examined events.',
                     'STALE NORMALIZATION', 'Evidence ingestion: COMPLETE', 'Investigation workflow status: INGESTING',
                     '9. Investigation recommendations'):
        assert expected in text
    assert 'Scored artifact; no rule match' not in text
