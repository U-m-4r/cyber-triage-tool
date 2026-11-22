import io
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from backend.reanalysis import reanalyze_evtx


def test_reanalysis_refuses_missing_case_without_mutations(isolated_app, tmp_path):
    path = tmp_path/'x.evtx'; path.write_bytes(b'ElfFile\x00')
    db = MagicMock(); db.cases.find_one.return_value = None
    with pytest.raises(ValueError, match='Case not found'):
        reanalyze_evtx(db, 'missing', path, isolated_app.config)
    db.artifacts.update_one.assert_not_called()
    db.analysis_revisions.insert_one.assert_not_called()


@pytest.mark.integration
def test_real_reanalysis_preserves_ids_prior_analysis_and_is_idempotent(mongo_app):
    name = os.getenv('EVTX_POSITIVE_FIXTURE')
    if not name or not Path(name).is_file():
        pytest.skip('Set EVTX_POSITIVE_FIXTURE to the existing Sysmon evidence')
    from backend.db import get_db
    client = mongo_app.test_client()
    case_id = client.post('/api/cases',json={'title':'Reanalysis regression'}).json['id']
    response = client.post('/api/forensics/ingest',data={'caseId':case_id,
        'file':(io.BytesIO(Path(name).read_bytes()),'sysmon.evtx')})
    assert response.status_code == 200, response.json
    with mongo_app.app_context():
        db = get_db()
        before = {d['artifact_id'] for d in db.artifacts.find({'case_id':case_id})}
        # Deliberately model historical zero-risk normalization in this owned test DB only.
        db.artifacts.update_many({'case_id':case_id},{'$set':{'risk_score':0,'matched_rules':'None',
            'priority':'LOW','rule_score':0},'$unset':{'EventData':'','ParentImage':'','ParentCommandLine':''}})
        result = reanalyze_evtx(db,case_id,name,mongo_app.config)
        assert result['updated'] == 7 and result['matched_events'] == 1
        assert {d['artifact_id'] for d in db.artifacts.find({'case_id':case_id})} == before
        case = db.cases.find_one({'id':case_id})
        assert case['counts']['artifacts'] == 7 and case['counts']['evidence'] == 1
        assert case['threatScore'] == 75 and len(case['findings']) == 1
        assert case['status'] == 'INGESTING'
        history = list(db.artifact_analysis_history.find({'revision_id':result['revision_id']}))
        assert len(history) == 7 and all(d['previous']['risk_score'] == 0 for d in history)
        again = reanalyze_evtx(db,case_id,name,mongo_app.config)
        assert again['status'] == 'already_current' and again['updated'] == 0
        assert db.artifacts.count_documents({'case_id':case_id}) == 7
        assert db.artifact_analysis_history.count_documents({'revision_id':result['revision_id']}) == 7
        api = client.get('/api/cases/'+case_id).json
        assert api['threatScore'] == case['threatScore'] and api['counts'] == case['counts']
        pdf = client.post('/api/report',json={'caseId':case_id})
        assert pdf.status_code == 200
