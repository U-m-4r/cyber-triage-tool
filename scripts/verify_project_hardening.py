"""Genuine Sysmon -> Mongo -> review -> archived original/PDF verification.

Only a fresh owned UUID database on the dedicated test port is used. Output is
write-once and may contain original event data, so keep it in ignored storage.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import uuid


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evtx',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    from backend.app import create_app
    from backend.db import get_db,get_client,init_db,close_db
    name='cyber_triage_test_'+uuid.uuid4().hex
    app=create_app({'TESTING':True,'APP_ENV':'test','DB_MODE':'mongo',
        'MONGO_URI':'mongodb://127.0.0.1:27018','MONGO_DB':name,
        'TEMP_DIR':str((args.output/'uploads').resolve()),
        'ARCHIVE_DIR':str((args.output/'archive').resolve())})
    data=args.evtx.read_bytes(); digest=hashlib.sha256(data).hexdigest()
    owned=False
    try:
        with app.app_context():
            client=get_client(); client.admin.command('ping')
            assert name not in client.list_database_names()
            get_db().test_ownership.insert_one({'_id':name}); owned=True; init_db()
        http=app.test_client()
        case_id=http.post('/api/cases',json={'title':'Hardening verification: genuine Sysmon'}).json['id']
        def upload():
            result=http.post('/api/forensics/ingest',data={'caseId':case_id,
                'file':(io.BytesIO(data),args.evtx.name)})
            assert result.status_code==200,result.json
            return result.json
        first=upload(); second=upload()
        assert second['intake_reused']
        case=http.get('/api/cases/'+case_id).json
        artifacts=http.get('/api/artifacts?case_id='+case_id).json['artifacts']
        positive=[r for r in artifacts if r['matched_rules']!='None']
        assert positive and all(r['TimeCreated'] for r in positive)
        for row in positive:
            cached=next(f for f in case['findings'] if f['id']==row['artifact_id'])
            assert cached['observedAt']==row['TimeCreated']
        aid=positive[0]['artifact_id']
        assert http.put(f'/api/cases/{case_id}/artifacts/{aid}/review',json={'reviewed':True}).status_code==200
        pdf=http.post('/api/report',json={'caseId':case_id}); assert pdf.status_code==200,pdf.json
        pdf_bytes=pdf.data; pdf.close()
        (args.output/'report.pdf').write_bytes(pdf_bytes)
        report=http.get('/api/reports/'+case_id).json['reports'][0]
        http.put('/api/cases/'+case_id,json={'title':'Edited after snapshot'})
        archived=http.get(f'/api/reports/{case_id}/{report["id"]}')
        assert archived.status_code==200 and archived.data==pdf_bytes; archived.close()
        original=http.get(f'/api/cases/{case_id}/evidence/{first["intake_id"]}/original')
        assert hashlib.sha256(original.data).hexdigest()==digest; original.close()
        after=http.get('/api/cases/'+case_id).json
        assert after['counts']['evidence']==1 and after['counts']['artifacts']==len(artifacts)
        assert args.evtx.read_bytes()==data
        (args.output/'case.json').write_text(json.dumps(after,indent=2))
        (args.output/'artifacts.json').write_text(json.dumps({'artifacts':artifacts},indent=2))
        receipt=dict(events=len(artifacts),matched_events=len(positive),
            matched_rules=sorted({r['matched_rules'] for r in positive}),
            original_sha256=digest,original_unchanged=True,original_download_verified=True,
            repeat_upload_no_duplicates=True,event_timestamps_verified=True,
            reviewed_state_saved=True,pdf_sha256=report['sha256'],
            archived_pdf_identical_after_case_change=True,case_counts=after['counts'],
            database=name,database_scope='Disposable dedicated-port UUID database; removed after verification')
        (args.output/'verification.json').write_text(json.dumps(receipt,indent=2))
        print(json.dumps(receipt,indent=2))
    finally:
        with app.app_context():
            if owned:
                assert get_db().test_ownership.find_one({'_id':name})
                get_client().drop_database(name)
        close_db(app)


if __name__=='__main__':
    main()
