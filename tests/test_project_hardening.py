"""Recovery, preservation, examiner state and hard native deadlines."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock
import sys
import time

import pytest

from backend.integration import finding, persist_intake


def test_event_time_wins_and_ingestion_fallback_is_labelled():
    doc = dict(artifact_id='ART-probe', artifact_type='system_log', priority='LOW', risk_score=0,
               TimeCreated='2020-01-02T03:04:05Z', ingested_at='2026-11-22T08:00:00Z')
    assert finding(doc)['observedAt'] == doc['TimeCreated']
    assert finding(doc)['observedAtSource'] == 'event'
    del doc['TimeCreated']
    assert finding(doc)['observedAtSource'] == 'ingestion'


def test_archive_is_content_addressed_and_detects_tampering(isolated_app):
    from backend.archive import put_bytes, verified_path
    with isolated_app.app_context():
        first = put_bytes(b'harmless test bytes', 'evidence')
        path = verified_path(first)
        assert put_bytes(b'harmless test bytes', 'evidence') == first
        path.write_bytes(b'tampered')
        with pytest.raises(ValueError, match='integrity'):
            put_bytes(b'harmless test bytes', 'evidence')
        with pytest.raises(ValueError, match='SHA-256'):
            verified_path(first)
        with pytest.raises(ValueError):
            verified_path({'category':'../', 'sha256':'../'})


def test_disk_worker_timeout_is_not_a_zero_match_result(monkeypatch):
    from backend import screening
    from forensics.disk_image import ScanLimits
    process = MagicMock()
    process.__enter__.return_value = process
    process.communicate.side_effect = [subprocess.TimeoutExpired('worker', 1), ('', '')]
    monkeypatch.setattr(screening.subprocess, 'Popen', lambda *a, **k: process)
    monkeypatch.setattr(screening.subprocess, 'run', lambda *a, **k: None)
    monkeypatch.setattr(screening.os, 'killpg', lambda *a: None, raising=False)
    with pytest.raises(TimeoutError, match='No complete scan result'):
        screening.scan_disk_image('not-opened.dd', limits=ScanLimits(max_seconds=1))
    process.kill.assert_called_once()


def test_real_owned_worker_is_terminated_on_deadline(monkeypatch):
    from backend import screening
    from forensics.disk_image import ScanLimits
    original = subprocess.Popen
    children = []
    def controlled(args, **kwargs):
        if '-m' in args and 'backend.disk_worker' in args:
            process = original([sys.executable,'-c','import sys,time;sys.stdin.read();time.sleep(30)'], **kwargs)
            children.append(process)
            return process
        return original(args, **kwargs)
    monkeypatch.setattr(screening.subprocess, 'Popen', controlled)
    tick = time.monotonic()
    with pytest.raises(TimeoutError):
        screening.scan_disk_image('never-opened.dd', limits=ScanLimits(max_seconds=1))
    assert time.monotonic() - tick < 8
    assert children and children[0].poll() is not None


@pytest.mark.integration
def test_retry_archive_review_and_frozen_report(mongo_app, monkeypatch):
    from backend.db import get_db
    from backend.archive import verified_path
    from backend import integration
    client = mongo_app.test_client()
    case_id = client.post('/api/cases', json={'title':'Recovery probes'}).json['id']
    raw = b'FileName,FilePath\nreview.exe,C:/Temp/review.exe\n'
    args = {'caseId':case_id,'kind':'file'}
    # Fail after artifact/source persistence, before intake completion.
    real_activity = integration.activity
    monkeypatch.setattr(integration, 'activity', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('injected fault')))
    failed = client.post('/api/ingest', data={**args,'file':(io.BytesIO(raw),'probe.csv')})
    assert failed.status_code == 503
    pending = client.get('/api/cases/'+case_id).json
    assert pending['pendingIntakes'][0]['status'] == 'failed'
    assert client.post('/api/report', json={'caseId':case_id}).status_code == 409
    monkeypatch.setattr(integration, 'activity', real_activity)
    recovered = client.post('/api/ingest', data={**args,'file':(io.BytesIO(raw),'probe.csv')})
    assert recovered.status_code == 200, recovered.json
    repeated = client.post('/api/ingest', data={**args,'file':(io.BytesIO(raw),'probe.csv')})
    assert repeated.status_code == 200
    assert repeated.json['intake_reused'] is True
    case = client.get('/api/cases/'+case_id).json
    assert case['counts']['evidence'] == case['counts']['artifacts'] == 1
    assert case['pendingIntakes'] == []
    artifacts = client.get('/api/artifacts?case_id='+case_id).json['artifacts']
    assert len(artifacts) == 1
    aid = artifacts[0]['artifact_id']
    source = case['evidence']['sources'][0]
    original = client.get(f'/api/cases/{case_id}/evidence/{source["id"]}/original')
    assert original.status_code == 200 and original.data == raw
    original.close()
    risk = artifacts[0]['risk_score']
    route = f'/api/cases/{case_id}/artifacts/{aid}/review'
    assert client.put(route, json={'reviewed':'true'}).status_code == 400
    assert client.put(route, json={'reviewed':True,'risk_score':100}).status_code == 400
    review = client.put(route, json={'reviewed':True, 'note':'Examined context'})
    assert review.status_code == 200 and review.json['finding']['reviewed']
    assert client.put(route, json={'reviewed':True}).json['review_history'] == review.json['review_history']
    assert client.get('/api/cases/'+case_id).json['findings'][0]['reviewed']
    assert client.get('/api/artifacts?case_id='+case_id).json['artifacts'][0]['risk_score'] == risk
    pdf = client.post('/api/report', json={'caseId':case_id})
    assert pdf.status_code == 200, pdf.json
    pdf_data = pdf.data; pdf.close()
    report = client.get('/api/reports/'+case_id).json['reports'][0]
    assert hashlib.sha256(pdf_data).hexdigest() == report['sha256']
    client.put('/api/cases/'+case_id, json={'title':'Edited after generation'})
    download = client.get(f'/api/reports/{case_id}/{report["id"]}')
    assert download.status_code == 200 and download.data == pdf_data
    download.close()
    with mongo_app.app_context():
        snapshot = json.loads(verified_path(report['snapshot_archive']).read_text())
        assert snapshot['title'] == 'Recovery probes'
        db = get_db()
        assert db.ingestions.count_documents({'case_id':case_id}) == 1
        assert db.artifacts.count_documents({'case_id':case_id}) == 1
        assert len(db.cases.find_one({'id':case_id})['custody']) == 1
        assert db.activity.count_documents({'caseId':case_id, 'kind':'ingest'}) == 1
    assert client.put(route, json={'reviewed':False}).json['finding']['reviewed'] is False


@pytest.mark.integration
def test_request_keys_case_isolation_and_archive_integrity(mongo_app):
    from backend.db import get_db
    from backend.archive import verified_path
    client = mongo_app.test_client()
    case_id = client.post('/api/cases',json={'title':'Key probes'}).json['id']
    other = client.post('/api/cases',json={'title':'Other case'}).json['id']
    raw = b'FileName,FilePath\nprobe.exe,C:/Temp/probe.exe\n'
    headers = {'Idempotency-Key':'controlled-request-1'}
    def upload(content, key=headers):
        return client.post('/api/ingest',headers=key,data={'caseId':case_id,'kind':'file',
            'file':(io.BytesIO(content),'probe.csv')})
    first = upload(raw)
    assert first.status_code == 200
    assert upload(raw+b'other.txt,/ordinary.txt\n').status_code == 409
    assert upload(raw,{'Idempotency-Key':'bad'}).status_code == 400
    assert upload(raw,{'Idempotency-Key':'controlled-request-2'}).status_code == 200
    case = client.get('/api/cases/'+case_id).json
    assert case['counts']['evidence'] == 2
    aid = client.get('/api/artifacts?case_id='+case_id).json['artifacts'][0]['artifact_id']
    assert client.put(f'/api/cases/{other}/artifacts/{aid}/review',json={'reviewed':True}).status_code == 404
    pdf = client.post('/api/report',json={'caseId':case_id}); assert pdf.status_code == 200
    pdf.close()
    report = client.get('/api/reports/'+case_id).json['reports'][0]
    assert client.get(f'/api/reports/{other}/{report["id"]}').status_code == 410
    with mongo_app.app_context():
        path = verified_path(report['pdf_archive']); path.write_bytes(b'tampered probe')
    assert client.get(f'/api/reports/{case_id}/{report["id"]}').status_code == 409


@pytest.mark.integration
def test_real_frozen_network_policy_persistence_and_retries(mongo_app):
    from backend.db import get_db
    from ml.baseline import load_baseline, infer_network, BASELINE_PATH
    from ml.risk_scorer import RiskScorer
    from ml.network_rule_policy import policy_for
    import pandas as pd
    path = Path('.test-artifacts/issue3/demo.csv')
    if not path.is_file():
        pytest.skip('Existing source-order heldout network demonstration not available')
    bundle = load_baseline()
    clean, predictions, scores, _, _ = infer_network(pd.read_csv(path),bundle)
    policy = policy_for({'detector_type':'anomaly_baseline', 'model_id':bundle['provenance']['model_id'],
                         'model_artifact_sha256':bundle['_artifact_sha256']})
    expected = RiskScorer(network_thresholds=policy['thresholds']).score_records(
        [dict(row,record_id=i) for i,row in enumerate(clean.to_dict('records'))],scores)
    mongo_app.config['MODEL_PATH'] = str(BASELINE_PATH)
    client = mongo_app.test_client()
    case_id = client.post('/api/cases',json={'title':'Actual frozen network policy'}).json['id']
    def upload():
        return client.post('/api/analyze?detector=baseline',data={'caseId':case_id,
            'file':(io.BytesIO(path.read_bytes()),'heldout-demo.csv')})
    first = upload(); assert first.status_code == 200, first.json
    assert first.json['inference_metadata']['forensic_rule_policy']['id'] == policy['id']
    assert upload().json['intake_reused'] is True
    rows = client.get('/api/artifacts?case_id='+case_id+'&limit=200').json['artifacts']
    assert len(rows) == len(clean)
    assert sum(r['binary_prediction'] == 'ATTACK' for r in rows) == int((predictions == -1).sum())
    assert {r['record_id']:r['risk_score'] for r in rows} == {r['record_id']:r['risk_score'] for r in expected}
    assert all(r['network_rule_policy']['sha256'] == policy['sha256'] for r in rows)
    pdf = client.post('/api/report',json={'caseId':case_id}); assert pdf.status_code == 200
    pdf.close()
    with mongo_app.app_context():
        assert get_db().analysis_results.count_documents({'case_id':case_id}) == 1
