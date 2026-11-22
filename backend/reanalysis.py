"""Explicit EVTX reanalysis of hash-verified originals; never runs on reads."""
import hashlib
from pathlib import Path

from backend import screening
from backend.integration import activity, finding, now
from ml.risk_scorer import RiskScorer


def reanalyze_evtx(db, case_id, filepath, config):
    path = Path(filepath)
    limits = config['SCREENING_LIMITS']
    if path.stat().st_size > limits['max_parse_bytes']:
        raise ValueError('Evidence exceeds native parser byte limit')
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    case = db.cases.find_one({'id':case_id})
    if not case:
        raise ValueError('Case not found')
    sources = [s for s in case.get('evidence', {}).get('sources', [])
               if s.get('sha256') == digest and s.get('kind') == 'evtx']
    if not sources or screening.identify(path) != 'evtx':
        raise ValueError('File must be genuine EVTX matching a saved evidence SHA-256')
    root = Path(__file__).resolve().parents[1]
    version = hashlib.sha256(b''.join((root / name).read_bytes() for name in
        ('forensics/evtx_parser.py','ml/risk_scorer.py','backend/screening.py'))).hexdigest()
    revision_id = hashlib.sha256(f'{case_id}:{digest}:{version}'.encode()).hexdigest()
    previous = db.analysis_revisions.find_one({'_id':revision_id})
    if previous:
        if previous['status'] != 'complete':
            raise ValueError('Previous reanalysis is incomplete; review its audit record before retrying')
        return {'status':'already_current','revision_id':revision_id,'updated':0}
    rows, parsing = screening.parse_export(str(path.resolve()), 'native_evtx', limits['max_records'],
                                          timeout=limits['max_parser_seconds'])
    if parsing['status'] != 'COMPLETED':
        raise ValueError('Reanalysis requires complete parsing; historical artifacts left untouched')
    scored = RiskScorer().score_records(rows)
    by_record = {str(r['RecordID']):r for r in scored}
    if len(by_record) != len(rows):
        raise ValueError('Ambiguous EVTX record identities')
    docs = list(db.artifacts.find({'case_id':case_id,'intake_id':{'$in':[s['id'] for s in sources]}}))
    for source in sources:
        stored = [d for d in docs if d['intake_id'] == source['id']]
        if (len(stored) != len(rows) or {str(d.get('RecordID')) for d in stored} != set(by_record)):
            raise ValueError('Stored records differ from original evidence; no automatic replacement allowed')
    custody = {'sha256':digest,'size_bytes':path.stat().st_size,'original_filename':sources[0]['label']}
    hits, yara = screening.raw_yara(str(path), custody, config)
    coverage = screening.summarize(str(path), custody, 'evtx', scored, config,
                                  parsing=parsing, iocs=hits, yara=yara)
    # YARA/IOC changes need a separate explicit intake; this workflow updates event rules only.
    old_hits = {h.get('rule') for s in sources for h in (s.get('screening_result') or {}).get('iocs', [])}
    if {h.get('rule') for h in hits} != old_hits:
        raise ValueError('Container IOC results changed; review before event-rule reanalysis')
    db.analysis_revisions.insert_one({'_id':revision_id,'case_id':case_id,'evidence_sha256':digest,
        'analysis_version':version,'status':'processing','started_at':now(), 'records':len(docs)})
    try:
        for doc in docs:
            prior = dict(doc); prior.pop('_id', None)
            db.artifact_analysis_history.insert_one({'revision_id':revision_id,
                'artifact_id':doc['artifact_id'],'case_id':case_id,'previous':prior})
        for doc in docs:
            row = by_record[str(doc['RecordID'])]
            db.artifacts.update_one({'_id':doc['_id']}, {'$set':{**row,
                'analysis_version':version,'analysis_revision':revision_id,
                'scanner_coverage':{k:v['status'] for k,v in coverage['screening'].items()}}})
        for source in sources:
            db.cases.update_one({'id':case_id,'evidence.sources.id':source['id']}, {'$set':{
                'evidence.sources.$.screening_result':coverage,
                'evidence.sources.$.analysis_revision':revision_id,
                'evidence.sources.$.state':coverage['overall_scan_status']}})
        refresh_case_summary(db, case_id)
        db.analysis_revisions.update_one({'_id':revision_id},{'$set':{'status':'complete','completed_at':now()}})
        activity(db,case_id,f'Explicit hash-verified EVTX rule reanalysis: {len(docs)} records; prior analysis retained in audit revision {revision_id}.','analysis')
    except Exception:
        db.analysis_revisions.update_one({'_id':revision_id},{'$set':{'status':'failed'}})
        raise
    return {'status':'complete','revision_id':revision_id,'updated':len(docs),
            'matched_events':sum(r['matched_rules'] != 'None' for r in scored)}


def refresh_case_summary(db, case_id):
    """Reconcile summaries against saved artifacts, retaining container-level risk."""
    case = db.cases.find_one({'id':case_id})
    sources = case.get('evidence', {}).get('sources', [])
    bands = list(db.artifacts.aggregate([{'$match':{'case_id':case_id}},
        {'$group':{'_id':'$priority','count':{'$sum':1},'max':{'$max':'$risk_score'}}}]))
    top = list(db.artifacts.find({'case_id':case_id,'risk_score':{'$gt':0}}, {'_id':0}).sort('risk_score',-1).limit(100))
    maximum = max((b['max'] for b in bands), default=0)
    for source in sources:
        saved = source.get('screening_result') or {}
        maximum = max([maximum] + [f.get('risk_score',0) for f in saved.get('findings',[])])
        if any(h.get('input_scope') == 'uploaded_container_bytes' for h in saved.get('iocs',[])):
            maximum = max(maximum,25)
    db.cases.update_one({'id':case_id},{'$set':{'threatScore':maximum,
        'severity':RiskScorer().assign_priority(maximum),'findings':[finding(d) for d in top],
        'counts.evidence':len(sources),'counts.artifacts':sum(b['count'] for b in bands),
        'counts.iocs':len(case.get('iocs',[])),
        'counts.criticalFindings':sum(b['count'] for b in bands if b['_id']=='CRITICAL'),
        'artifactPriorities':[{'severity':b['_id'],'count':b['count']} for b in bands], 'scoredAt':now()}})
