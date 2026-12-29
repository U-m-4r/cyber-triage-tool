"""Step 9 regressions. Unit doubles are not live database verification."""
import io
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from backend import app as module
from backend.integration import linked_case_query, persist_intake, validated_case
from werkzeug.exceptions import BadRequest


def test_session_checks_token_without_database(client, isolated_app):
    isolated_app.config["API_TOKEN"] = "test-token"
    assert client.get("/api/session").status_code == 401
    response = client.get("/api/session", headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200
    assert response.json["authMode"] == "shared-token"
    assert "test-token" not in response.text


def test_model_missing_is_explicit_without_fitting(client):
    response = client.get("/api/model")
    assert response.status_code == 200
    assert response.json["available"] is False
    assert response.json["code"] == "MODEL_MISSING"


@pytest.mark.parametrize("data", [
    {"title": ""}, {"title": []}, {"status": []}, {"status": "MADE_UP"},
    {"findings": []}, {"threatScore": 99}, {"custody": []}, {"evidence.sources": []},
])
def test_case_validation_rejects_invalid_or_pipeline_owned_fields(data):
    with pytest.raises(BadRequest):
        validated_case(data)


def test_new_case_requires_title_and_cannot_use_demo_id():
    with pytest.raises(BadRequest):
        validated_case({"description": "test"}, creating=True)
    with pytest.raises(BadRequest):
        validated_case({"title": "test", "id": "CASE-2026-0147"}, creating=True)


def test_explicit_filters_cannot_restore_legacy_demo_records():
    assert linked_case_query("case_id") == {"case_id": {"$nin": module.DEMO_IDS}}
    assert linked_case_query("case_id", module.DEMO_IDS[0]) == {
        "$and": [
            {"case_id": {"$nin": module.DEMO_IDS}},
            {"case_id": module.DEMO_IDS[0]},
        ]
    }


def test_report_history_requires_a_live_case(client, monkeypatch):
    db = MagicMock()
    monkeypatch.setattr(module, "check_connection", lambda: True)
    monkeypatch.setattr(module, "get_db", lambda: db)
    db.cases.find_one.return_value = None
    response = client.get("/api/reports/missing")
    assert response.status_code == 404
    assert response.json["error"]["code"] == "CASE_NOT_FOUND"
    db.reports.find.assert_not_called()


def test_list_pagination_and_search_are_bounded(client, monkeypatch):
    db = MagicMock()
    monkeypatch.setattr(module, "check_connection", lambda: True)
    monkeypatch.setattr(module, "get_db", lambda: db)
    assert client.get('/api/cases?limit=99999').status_code == 400
    assert client.get('/api/artifacts?offset=-1').status_code == 400
    db.cases.count_documents.return_value = 0
    db.cases.find.return_value.sort.return_value.skip.return_value.limit.return_value = []
    response = client.get('/api/cases?q=a.*&limit=10&offset=20')
    assert response.status_code == 200
    query = db.cases.find.call_args.args[0]
    assert query['$or'][0]['id']['$regex'] == r'a\.\*'
    assert query['isDemo'] == {'$ne': True}
    db.cases.find.return_value.sort.return_value.skip.assert_called_once_with(20)


def test_dashboard_uses_database_aggregates_not_seeded_metrics(client, monkeypatch):
    db = MagicMock()
    monkeypatch.setattr(module, "check_connection", lambda: True)
    monkeypatch.setattr(module, "get_db", lambda: db)
    db.cases.find.return_value.sort.return_value.limit.return_value = []
    db.cases.aggregate.return_value = [{"evidence": 2, "iocs": 0}]
    db.cases.count_documents.return_value = 1
    db.cases.find.return_value.__iter__.return_value = [{
        "id": "LARGE", "counts": {"artifacts": 2_500_000},
        "artifactPriorities": [{"severity": "CRITICAL", "count": 3}, {"severity": "LOW", "count": 2_499_997}],
        "artifactTypes": [{"type": "network", "count": 2_500_000}],
    }]
    db.activity.find.return_value.sort.return_value.limit.return_value = []
    response = client.get('/api/dashboard')
    assert response.status_code == 200
    assert {m['id']: m['value'] for m in response.json['metrics']} == {
        'cases': 1, 'evidence': 2, 'artifacts': 2_500_000, 'critical': 3}
    assert response.json["artifactTypes"] == [{"_id": "network", "count": 2_500_000}]
    db.artifacts.aggregate.assert_not_called()
    db.artifacts.find.assert_not_called()
    db.dashboard.find_one.assert_not_called()


def test_dashboard_groups_only_missing_or_inconsistent_summaries():
    from backend.routes.cases import _dashboard_distributions
    db = MagicMock()
    saved = {"id": "OK", "counts": {"artifacts": 4},
             "artifactPriorities": [{"severity": "LOW", "count": 4}],
             "artifactTypes": [{"type": "network", "count": 4}]}
    db.cases.find.return_value = [saved, {"id": "OLD"}, {**saved, "id": "BAD", "artifactTypes": []}]
    db.artifacts.aggregate.return_value = [
        {"_id": {"priority": "LOW", "type": "file"}, "count": 2}]
    bands, types = _dashboard_distributions(db)
    assert bands == [{"_id": "LOW", "count": 6}]
    assert types == [{"_id": "network", "count": 4}, {"_id": "file", "count": 2}]
    pipeline, = db.artifacts.aggregate.call_args.args
    assert pipeline[0] == {"$match": {"case_id": {"$in": ["OLD", "BAD"]}}}
    assert not any("$lookup" in stage for stage in pipeline)
    db.cases.update_one.assert_not_called()


@pytest.mark.integration
def test_case_charts_follow_new_intakes_and_keep_cases_separate(mongo_app):
    client = mongo_app.test_client()
    def create(title):
        return client.post("/api/cases", json={"title": title}).json["id"]

    first, other = create("Graph"), create("Empty")
    def visual(case, view):
        return client.get(f"/api/cases/{case}?view={view}").json["visual"]

    assert visual(first, "timeline")["records"] == []
    for i in (1, 2):
        csv = f"FileName,FilePath,CreatedTime\nfile{i}.txt,C:/file{i}.txt,2026-01-0{i}T12:00:00Z\n"
        response = client.post("/api/ingest", data={"caseId": first, "kind": "file",
            "file": (io.BytesIO(csv.encode()), f"list{i}.csv")})
        assert response.status_code == 200
        graph = visual(first, "ioc-graph")
        assert {r["FileName"] for r in graph["records"]} == {f"file{j}.txt" for j in range(1, i + 1)}
        timeline = visual(first, "timeline")
        assert len(timeline["records"]) == i and not timeline["truncated"]
        assert {r["source_file"] for r in timeline["records"]} == {r["source_file"] for r in graph["records"]}
        assert visual(other, "ioc-graph")["records"] == []
        assert visual(other, "timeline")["records"] == []
    assert "visual" not in client.get(f"/api/cases/{first}").json
    assert client.get("/api/cases/missing?view=timeline").status_code == 404


@pytest.mark.integration
def test_dashboard_live_distributions_and_legacy_upgrade(mongo_app):
    from backend.db import get_db
    from backend.integration import DEMO_IDS, refresh_case_summary
    from scripts.backfill_dashboard import backfill

    client = mongo_app.test_client()
    with mongo_app.app_context():
        db = get_db()
        assert client.get("/api/dashboard").json["artifactTypes"] == []
        db.cases.insert_many([
            {"id": "OPEN", "status": "REVIEW"}, {"id": "OLD", "status": "CLOSED"},
            {"id": "DEMO", "isDemo": True}, {"id": DEMO_IDS[0]}])
        def artifact(case, key, kind, priority, score):
            return {"case_id": case, "artifact_id": key, "artifact_type": kind,
                    "priority": priority, "risk_score": score}

        db.artifacts.insert_many([
            {**artifact("OPEN", "A", "network", "CRITICAL", 95), "_id": "A"},
            artifact("OPEN", "B", "file", "CRITICAL", 90),
            artifact("OPEN", "C", "network", "LOW", 0),
            artifact("OLD", "D", "file", "LOW", 0),
            *[artifact(case, str(case), "file", "HIGH", 80)
              for case in ("DEMO", DEMO_IDS[0], None, "ORPHAN")]])
        for case in ("OPEN", "OLD"):
            refresh_case_summary(db, case)
        db.cases.update_one({"id": "OLD"}, {"$unset": {"artifactTypes": ""}})
        before = db.cases.find_one({"id": "OLD"})
        result = client.get("/api/dashboard").json
        assert {m["id"]: m["value"] for m in result["metrics"]} == {
            "cases": 1, "evidence": 0, "artifacts": 4, "critical": 2}
        assert {b["_id"]: b["count"] for b in result["severityDistribution"]} == {"LOW": 2, "CRITICAL": 2}
        assert {b["_id"]: b["count"] for b in result["artifactTypes"]} == {"file": 2, "network": 2}
        assert [f["riskScore"] for f in result["triageSummaries"]["OPEN"]["findings"]] == [95, 90]
        assert db.cases.find_one({"id": "OLD"}) == before
        assert backfill(db) == (1, 0)
        assert db.cases.find_one({"id": "OLD"}) == {**before, "artifactTypes": [{"type": "file", "count": 1}]}
        assert backfill(db) == (0, 0)
        assert client.get("/api/dashboard").json == result
        db.artifacts.insert_one(artifact("OPEN", "E", "file", "LOW", 0))
        refresh_case_summary(db, "OPEN")
        after = client.get("/api/dashboard").json
        assert {b["_id"]: b["count"] for b in after["artifactTypes"]} == {"file": 3, "network": 2}


def test_intake_failure_is_not_confirmed_and_keeps_failure_history():
    db = MagicMock()
    db.artifacts.bulk_write.side_effect = RuntimeError('write failed')
    custody = {'original_filename': 'unit.csv', 'size_bytes': 12, 'ingested_at': 'test', 'sha256': 'a' * 64}
    with pytest.raises(RuntimeError):
        persist_intake(db, [{'priority': 'LOW'}], None, custody, 'file')
    assert db.ingestions.insert_one.call_args.args[0]['status'] == 'processing'
    assert db.ingestions.update_one.call_args.args[1]['$set']['status'] == 'failed'
    assert 'Retry' in db.ingestions.update_one.call_args.args[1]['$set']['recovery']


def test_case_upload_uses_original_filename_and_shared_intake(client, monkeypatch):
    monkeypatch.setattr(module, "check_connection", lambda: True)
    monkeypatch.setattr(module, "get_db", lambda: SimpleNamespace(cases=SimpleNamespace(find_one=lambda *args: {"id": "UNIT"})))
    persist = MagicMock(return_value=("IN-unit", 1))
    monkeypatch.setattr(module, "persist_intake", persist)
    response = client.post('/api/ingest', data={
        'caseId': 'UNIT', 'kind': 'file', 'file': (io.BytesIO(b'FileName,FilePath\na.txt,C:/a.txt\n'), 'unit.csv')})
    assert response.status_code == 200
    assert response.json['stored'] == 1
    assert persist.call_args.args[3]['original_filename'] == 'unit.csv'
    assert len(persist.call_args.args[3]['sha256']) == 64


def test_pdf_accepts_unmapped_findings_and_escapes_user_text():
    from backend.report_generator import generate_case_report
    result = generate_case_report({'id': 'UNIT', 'title': '<b>Untrusted & text', 'counts': {},
        'findings': [{'id': 'ART-unit', 'title': 'Rule <match>', 'source': 'unit.csv',
                      'technique': None, 'confidence': None, 'severity': 'LOW', 'riskScore': 0}],
        'evidence': {'sources': [], 'pending': []}})
    assert result.startswith(b'%PDF-')


@pytest.mark.integration
def test_persisted_case_upload_notes_dashboard_and_report(mongo_app):
    """Runs only against the fixture-owned, dedicated MongoDB on port 27018."""
    client = mongo_app.test_client()
    record = client.post('/api/cases', json={'title': 'Isolated integration verification'}).json
    case_id = record['id']
    assert record['threatScore'] is None
    response = client.post('/api/ingest', data={'caseId': case_id, 'kind': 'file',
        'file': (io.BytesIO(b'FileName,FilePath\nevil.exe,C:/Temp/evil.exe\n'), 'isolated.csv')})
    assert response.status_code == 200
    assert response.json['stored'] == 1
    assert client.put(f'/api/cases/{case_id}', json={'status': 'REVIEW'}).status_code == 200
    assert client.post(f'/api/cases/{case_id}/notes', json={'text': 'Verified test intake'}).status_code == 201
    refreshed = client.get(f'/api/cases/{case_id}').json
    assert refreshed['status'] == 'REVIEW'
    assert refreshed['notes'][0]['text'] == 'Verified test intake'
    assert refreshed['counts']['evidence'] == 1
    assert refreshed['evidence']['sources'][0]['sha256'] == response.json['evidence']['sha256']
    assert refreshed['evidence']['sources'][0]['integrity'] == 'SHA-256 recorded'
    assert client.get(f'/api/ingestions?case_id={case_id}').json['ingestions'][0]['status'] == 'complete'
    assert client.get(f'/api/artifacts?case_id={case_id}').json['total'] == 1
    metrics = {m['id']: m['value'] for m in client.get('/api/dashboard').json['metrics']}
    assert metrics['evidence'] == metrics['artifacts'] == 1
    assert client.post('/api/report', json={'caseId': case_id}).status_code == 200
