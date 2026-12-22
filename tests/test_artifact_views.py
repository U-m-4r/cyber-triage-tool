"""Detection explorer regressions; disposable probes are not benchmark results."""
from unittest.mock import MagicMock

import pytest

from backend import app as module


def test_unknown_artifact_view_is_rejected(client, monkeypatch):
    monkeypatch.setattr(module, 'check_connection', lambda: True)
    response = client.get('/api/artifacts?view=made_up')
    assert response.status_code == 400
    assert response.json['error']['code'] == 'INVALID_ARTIFACT_VIEW'


@pytest.mark.parametrize('view,field,value,sort', [
    ('all', None, None, [('risk_score', -1), ('artifact_id', 1)]),
    ('if_anomaly', 'detector', 'anomaly_baseline', [('decision_score', 1), ('artifact_id', 1)]),
    ('network_flags', 'binary_prediction', 'ATTACK', [('risk_score', -1), ('artifact_id', 1)]),
    ('rule_matches', 'matched_rules', {'$type': 'string', '$nin': ['', 'None']},
     [('risk_score', -1), ('artifact_id', 1)]),
])
def test_views_filter_before_server_pagination(client, monkeypatch, view, field, value, sort):
    db = MagicMock()
    monkeypatch.setattr(module, 'check_connection', lambda: True)
    monkeypatch.setattr(module, 'get_db', lambda: db)
    db.artifacts.count_documents.return_value = 40
    db.artifacts.find.return_value.sort.return_value.skip.return_value.limit.return_value = []
    response = client.get(f'/api/artifacts?case_id=UNIT&view={view}&offset=25&limit=10&type=network')
    assert response.status_code == 200
    assert response.json['view'] == view
    assert response.json['total'] == 40
    query = db.artifacts.find.call_args.args[0]
    assert query == db.artifacts.count_documents.call_args.args[0]
    assert query['artifact_type'] == 'network'
    assert {'case_id': 'UNIT'} in query['$and']
    if field:
        assert query[field] == value
    if view == 'if_anomaly':
        assert query['decision_score'] == {'$type': 'number'}
    db.artifacts.find.return_value.sort.assert_called_once_with(sort)
    db.artifacts.find.return_value.sort.return_value.skip.assert_called_once_with(25)


@pytest.mark.integration
def test_real_mongo_views_expose_low_risk_flags_without_mutating_artifacts(mongo_app):
    from backend.db import get_db

    # Unit probes intentionally distinguish model decision, rules and review risk.
    rows = [dict(artifact_id=f'ART-{i:03}', case_id='UNIT', artifact_type='network',
                 detector='anomaly_baseline', decision_score=.2, binary_prediction='BENIGN',
                 risk_score=90., priority='CRITICAL', matched_rules='None') for i in range(30)]
    rows += [
        dict(artifact_id='ART-low-model-flag', case_id='UNIT', artifact_type='network',
             detector='anomaly_baseline', decision_score=-.4, binary_prediction='ATTACK',
             risk_score=1., priority='LOW', matched_rules='None'),
        dict(artifact_id='ART-supervised-flag', case_id='UNIT', artifact_type='network',
             detector='supervised_binary', decision_score=.95, binary_prediction='ATTACK',
             risk_score=5., priority='LOW', matched_rules='None'),
        dict(artifact_id='ART-rule', case_id='UNIT', artifact_type='system_log',
             risk_score=25., priority='MEDIUM', matched_rules='Failed Logon Event'),
        dict(artifact_id='ART-historical', case_id='UNIT', artifact_type='network',
             risk_score=0., priority='LOW'),
        dict(artifact_id='ART-other-case', case_id='OTHER', artifact_type='network',
             detector='anomaly_baseline', decision_score=-.9, binary_prediction='ATTACK',
             risk_score=100., priority='CRITICAL', matched_rules='Other rule'),
    ]
    with mongo_app.app_context():
        db = get_db()
        db.artifacts.insert_many([dict(row) for row in rows])
        before = list(db.artifacts.find({}, {'_id': 0}).sort('artifact_id', 1))
    client = mongo_app.test_client()
    all_rows = client.get('/api/artifacts?case_id=UNIT&limit=25').json
    assert 'ART-low-model-flag' not in [r['artifact_id'] for r in all_rows['artifacts']]
    ranked = client.get('/api/artifacts?case_id=UNIT&view=if_anomaly&limit=25').json
    assert ranked['total'] == 31
    assert ranked['artifacts'][0]['artifact_id'] == 'ART-low-model-flag'
    second = client.get('/api/artifacts?case_id=UNIT&view=if_anomaly&limit=25&offset=25').json
    assert len(second['artifacts']) == 6
    assert not {r['artifact_id'] for r in ranked['artifacts']} & {r['artifact_id'] for r in second['artifacts']}
    flags = client.get('/api/artifacts?case_id=UNIT&view=network_flags').json
    assert flags['total'] == 2
    assert {r['artifact_id'] for r in flags['artifacts']} == {'ART-low-model-flag', 'ART-supervised-flag'}
    rules = client.get('/api/artifacts?case_id=UNIT&view=rule_matches').json
    assert [r['artifact_id'] for r in rules['artifacts']] == ['ART-rule']
    # Existing filters remain intersections; changing views cannot leak another type.
    assert client.get('/api/artifacts?case_id=UNIT&view=if_anomaly&type=file').json['total'] == 0
    assert client.get('/api/artifacts?case_id=UNIT&view=network_flags&severity=CRITICAL').json['total'] == 0
    with mongo_app.app_context():
        assert list(get_db().artifacts.find({}, {'_id': 0}).sort('artifact_id', 1)) == before
