import io
import re
from collections import Counter

import pytest
from bson import BSON
from pypdf import PdfReader

from backend.db import get_db
from backend.integration import current_screening, persist_intake
from backend.report_generator import generate_case_report


@pytest.mark.integration
def test_large_intake_previews_stay_out_of_the_case_document(mongo_app):
    client = mongo_app.test_client()
    case_id = client.post('/api/cases', json={'title': 'Large evidence case'}).json['id']
    rows = [{'artifact_type': 'network', 'risk_score': 60, 'priority': 'HIGH', 'matched_rules': 'None'}
            for _ in range(1000)]
    findings = [{'artifact': {'source_row': row}, 'risk_score': 60, 'priority': 'HIGH',
                 'risk_explanation': 'Observed evidence. ' * 40, 'detection_sources': ['network_ml']}
                for row in range(len(rows))]
    screening = {
        'evidence_type': 'network_csv', 'overall_scan_status': 'COMPLETED', 'screening': {}, 'iocs': [],
        'evidence_sha256': 'a' * 64,
        'coverage': {'findings_total': len(findings), 'findings_returned': len(findings)}, 'findings': findings,
    }
    assert len(BSON.encode(screening)) * 26 > 16 * 1024 * 1024

    with mongo_app.app_context():
        db = get_db()
        for part in range(26):
            custody = {'sha256': f'{part:064x}', 'original_filename': f'flows-{part}.csv',
                       'size_bytes': 1000, 'ingested_at': '2026-01-01T12:00:00Z'}
            intake_id, stored = persist_intake(db, rows, case_id, custody, 'cicids2017',
                                              {'screening_result': screening})
            assert stored == len(rows)
            if part == 0:
                # Simulate a previously saved inline preview with a retained intake receipt.
                db.cases.update_one({'id': case_id}, {'$set': {'evidence.sources.0.screening_result': screening}})
        case = db.cases.find_one({'id': case_id})
        assert len(BSON.encode(case)) < 1024 * 1024
        assert len(case['evidence']['sources']) == 26
        assert all('findings' not in source['screening_result'] for source in case['evidence']['sources'])
        assert all(set(ref) == {'id'} for ref in case['findings'])
        assert case['counts']['artifacts'] == case['counts']['priorityFindings'] == 26_000
        assert case['threatScore'] == 60
        assert db.ingestions.find_one({'id': intake_id})['screening_result']['findings'] == findings
        preview = current_screening(db, case, limit=3)['evidence']['sources'][-1]['screening_result']
        assert preview['findings'] == findings[:3]
        assert preview['coverage']['findings_total'] == 1000

    response = client.get(f'/api/triage/{case_id}')
    assert response.status_code == 200
    assert len(response.json['findings']) == 5
    assert all(finding['riskScore'] == 60 for finding in response.json['findings'])
    report = client.post('/api/report', json={'caseId': case_id})
    assert report.status_code == 200
    pdf = PdfReader(io.BytesIO(report.data))
    text = ' '.join(' '.join(page.extract_text().split()) for page in pdf.pages)
    assert text.count('Screening finding: source_row:') == 20
    assert 'flows-25.csv' in text and 'Showing 10 of 26,000 priority findings. 25,990 omitted' in text
    assert len(pdf.pages) <= 20


def test_large_mixed_pdf_caps_details_and_accounts_for_omitted_findings():
    sources = [
        {
            'label': f'flows-{part:03}.csv', 'kind': 'cicids2017', 'state': 'COMPLETED',
            'screening_result': {
                'evidence_type': 'network_csv', 'overall_scan_status': 'COMPLETED',
                'evidence_sha256': 'a' * 64, 'screening': {},
                'coverage': {'findings_total': 1000, 'findings_returned': 40},
                'findings': [
                    {'artifact': {'source_row': part * 100 + row}, 'risk_score': 60,
                     'priority': 'HIGH', 'detection_sources': ['network_ml'], 'risk_explanation': 'Network review'}
                    for row in range(40)
                ],
            },
        }
        for part in range(26)
    ]
    sources.append({
        'label': 'sample.exe', 'kind': 'file', 'state': 'COMPLETED',
        'screening_result': {
            'evidence_type': 'pe', 'overall_scan_status': 'COMPLETED', 'evidence_sha256': 'b' * 64, 'screening': {},
            'coverage': {'findings_total': 100, 'findings_returned': 40},
            'findings': [{'artifact': {'source_row': 9900 + row}, 'risk_score': 50,
                          'priority': 'HIGH', 'detection_sources': ['pe_ml'], 'risk_explanation': 'PE review'}
                         for row in range(40)],
        },
    })
    case = {
        'id': 'LARGE-PDF', 'title': 'Bounded report preview', 'counts': {'priorityFindings': 26_000},
        'findings': [{'id': f'priority-fixture-{i:03}', 'title': f'Priority {i}', 'riskScore': 60}
                     for i in range(100)],
        'evidence': {'sources': sources},
        'event_report': {
            'total': 3000, 'groups': [{'count': 3000, '_id': {'event_id': 1102, 'provider': 'Events'}}],
            'finding_count': 2000, 'missing_payload': 0, 'intakes': [{'status': 'complete'}],
            'findings': [{'EventID': 1102, 'RecordID': i, 'EventSummary': f'event-fixture-{i:03}'}
                         for i in range(50)],
        },
    }

    pdf = PdfReader(io.BytesIO(generate_case_report(case)))
    text = ' '.join(' '.join(page.extract_text().split()) for page in pdf.pages)
    priorities = set(re.findall(r'priority-fixture-\d+', text))
    events = set(re.findall(r'event-fixture-\d+', text))
    evidence_rows = [int(value) for value in re.findall(r'Screening finding: source_row: (\d+)', text)]
    assert (len(priorities), len(events), len(evidence_rows)) == (10, 10, 10)
    assert max(Counter(row // 100 for row in evidence_rows).values()) <= 3
    assert 9900 in evidence_rows  # A late PE source still gets a finding slot.
    assert 'Showing 10 of 26,000 priority findings. 25,990 omitted' in text
    assert 'Showing 10 of 2,000 matching events. 1,990 omitted' in text
    assert 'Showing 0 of 1,000 screening findings. 1,000 omitted' in text
    assert 'flows-025.csv' in text and 'sample.exe' in text
    assert len(pdf.pages) <= 20
    assert len(case['findings']) == 100 and len(sources[0]['screening_result']['findings']) == 40
