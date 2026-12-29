"""Persisted workspace views shared by intake and the HTTP handlers."""
import re
import uuid
import hashlib
import json
import logging
import os
import socket
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone

from flask import request, has_request_context, g
from werkzeug.exceptions import BadRequest, Conflict
from pymongo import UpdateOne, ReturnDocument
from pymongo.errors import DuplicateKeyError
from ml.risk_scorer import RiskScorer

STATUSES = {"INGESTING", "ANALYZING", "REVIEW", "CLOSED"}
EDITABLE = {"title": 200, "description": 4000, "primaryHost": 200, "examiner": 200}
DEMO_IDS = ["CASE-2026-0147", "CASE-2026-0143", "CASE-2026-0139", "CASE-2026-0136"]
LIVE_CASES = {"isDemo": {"$ne": True}, "id": {"$nin": DEMO_IDS}}
logger = logging.getLogger(__name__)


def now():
    return datetime.now(timezone.utc).isoformat()


def pagination():
    try:
        limit = int(request.args.get("limit", 25))
        offset = int(request.args.get("offset", 0))
        if not 1 <= limit <= 200 or offset < 0:
            raise ValueError
    except ValueError:
        raise BadRequest("limit must be 1–200 and offset must be nonnegative.") from None
    return limit, offset


def case_query():
    query = dict(LIVE_CASES)
    for key in ("status", "severity"):
        if request.args.get(key):
            query[key] = request.args[key]
    search = request.args.get("q", "").strip()[:200]
    if search:
        query["$or"] = [{field: {"$regex": re.escape(search), "$options": "i"}}
                        for field in ("id", "title", "primaryHost", "examiner")]
    return query


def linked_case_query(field, case_id=None):
    """Exclude legacy demo-linked records even when an explicit ID is supplied."""
    query = {field: {"$nin": DEMO_IDS}}
    if case_id:
        query = {"$and": [query, {field: case_id}]}
    return query


def validated_case(data, creating=False):
    if not isinstance(data, dict) or not data:
        raise BadRequest("A JSON object is required.")
    allowed = set(EDITABLE) | {"status"} | ({"id"} if creating else set())
    if set(data) - allowed:
        raise BadRequest("Only case details and status can be edited; evidence and scores are pipeline-owned.")
    result = {}
    for key, maximum in EDITABLE.items():
        if key in data:
            if not isinstance(data[key], str) or len(data[key].strip()) > maximum:
                raise BadRequest(f"{key} must be text of at most {maximum} characters.")
            result[key] = data[key].strip()
    if (creating or "title" in data) and not result.get("title"):
        raise BadRequest("A case title is required.")
    if "status" in data:
        if not isinstance(data["status"], str) or data["status"] not in STATUSES:
            raise BadRequest("Invalid case status.")
        result["status"] = data["status"]
    if creating and "id" in data:
        if not isinstance(data["id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", data["id"]):
            raise BadRequest("Invalid case ID.")
        if data["id"] in DEMO_IDS:
            raise BadRequest("This ID is reserved for legacy demo records.")
        result["id"] = data["id"]
    return result


def activity(db, case_id, message, kind="note", event_id=None):
    event = {"id": event_id or "EV-" + uuid.uuid4().hex, "caseId": case_id, "message": message,
             "kind": kind, "severity": "INFO", "at": now(), "actor": "Workspace operator"}
    query = {"id":case_id}
    if event_id:
        db.activity.update_one({'_id':event_id}, {'$setOnInsert':event}, upsert=True)
        query['activity.id'] = {'$ne':event_id}
    else:
        db.activity.insert_one(dict(event))
    db.cases.update_one(query, {"$set": {"lastActivity": {
        "at": event["at"], "label": message}}, "$push": {"activity": {"$each": [event], "$position": 0, "$slice": 100}}})


def finding(doc):
    rules = doc.get("matched_rules")
    label = doc.get('EventSummary') or doc.get("FilePath") or doc.get("FileName") or doc.get("RegistryKey") or doc.get("Source IP")
    if rules and rules != "None":
        title = f"{label}: {rules}" if label else rules
    else:
        title = f"{label} (No rule match)" if label else "Scored artifact; no rule match"
    if (doc.get('pe_ml') or {}).get('prediction') == 'malicious' and doc['pe_ml'].get('status') == 'CLASSIFIED':
        title += ' | PE ML: malicious prediction'
    rule_score = doc.get("rule_score")
    anomaly_score = doc.get("anomaly_score")
    if doc.get("artifact_type") in ("file", "registry", "system_log"):
        rule_detail = f"Matched rules: {rules}." if rules and rules != "None" else "No configured rules matched."
        rationale = (f"Rule score: {rule_score}. {rule_detail} "
                     "Network ML anomaly: not applicable to this evidence type; the network model requires flows.")
        pe = doc.get('pe_ml')
        if pe:
            rationale += (f" PE ML: {pe.get('status')}; prediction: {pe.get('prediction')}; "
                          f"model score: {pe.get('model_score')} (not calibrated confidence); "
                          f"threshold: {pe.get('threshold')}; model: {pe.get('model_id')}; "
                          f"feature version: {pe.get('feature_extractor_version')}; "
                          f"reason: {pe.get('reason', '')}. {doc.get('risk_explanation', '')}")
        if doc.get('scan_status'):
            rationale += f" Content scan: {doc['scan_status']}; {doc.get('scan_reason', '')}. SHA-256: {doc.get('sha256') or 'unavailable'}. YARA indicators require investigation, not proof of malware."
            rationale += f" Volume offset: {doc.get('volume_offset')}; inode: {doc.get('inode')}. Evidence SHA-256: {doc.get('evidence_sha256')}."
    else:
        anomaly_detail = f"{anomaly_score}" if anomaly_score is not None else (
            'not applicable to supervised detection' if doc.get('detector') == 'supervised_binary' else 'unavailable')
        rationale = f"Rule score: {rule_score}; network anomaly score: {anomaly_detail}"
        if doc.get('model_id'):
            rationale += (f" Detector: {doc.get('detector')}; model: {doc['model_id']}; "
                          f"prediction: {doc.get('prediction')}; model score: {doc.get('model_score')}; "
                          f"threshold: {doc.get('decision_threshold')}. {doc.get('score_interpretation')}. "
                          'Triage risk is a separate review ranking, not accuracy or calibrated confidence.')
    return {"id": doc["artifact_id"], "title": str(title),
            "severity": doc["priority"], "riskScore": doc["risk_score"], "confidence": None,
            "source": doc.get("source_file"), "host": doc.get("Computer") or doc.get("Source IP"),
            "observedAt": doc.get("TimeCreated") or doc.get("Timestamp") or doc.get("observed_at") or doc.get("ingested_at"),
            "observedAtSource": "event" if doc.get("TimeCreated") or doc.get("Timestamp") or doc.get("observed_at") else "ingestion",
            "technique": None, "rationale": rationale,
            "artifactType": doc["artifact_type"], "reviewed": bool(doc.get("reviewed", False)),
            "reviewedAt": doc.get("reviewed_at")}


def screening_summary(screening):
    """Keep counts, coverage and peak risk with the case; store previews on the intake or revision."""
    summary = {key: value for key, value in screening.items() if key != 'findings'}
    summary['max_finding_risk'] = max(
        (item.get('risk_score') or 0 for item in screening.get('findings', [])), default=0)
    return summary


def artifact_summary_groups(db, query):
    """Collect both dimensions in the same pass used to calculate case risk."""
    return list(db.artifacts.aggregate([
        {"$match": query},
        {"$group": {"_id": {"priority": "$priority", "type": "$artifact_type"},
                    "count": {"$sum": 1}, "max": {"$max": "$risk_score"},
                    "positive": {"$sum": {"$cond": [{"$gt": ["$risk_score", 0]}, 1, 0]}}}},
    ]))


def artifact_distributions(groups):
    priorities, types = Counter(), Counter()
    for group in groups:
        priorities[group["_id"].get("priority")] += group["count"]
        types[group["_id"].get("type")] += group["count"]
    return priorities, types


def refresh_case_summary(db, case_id):
    """Rebuild the case summary from saved artifacts and evidence sources."""
    case_query = {"id": case_id}
    artifact_query = {"case_id": case_id}
    case = db.cases.find_one(case_query)
    sources = case.get("evidence", {}).get("sources", [])
    groups = artifact_summary_groups(db, artifact_query)
    priorities, types = artifact_distributions(groups)
    top = (
        db.artifacts.find({**artifact_query, "risk_score": {"$gt": 0}}, {"_id": 0, "artifact_id": 1})
        .sort([("risk_score", -1), ("artifact_id", 1)])
        .limit(100)
    )

    # Zero is a measured score. An empty case starts with no score and INFO severity.
    scores = [group["max"] for group in groups if group["max"] is not None]
    for source in sources:
        screening = source.get("screening_result") or {}
        if screening.get('max_finding_risk'):
            scores.append(screening['max_finding_risk'])
        # Older cases stored the complete preview inline.
        scores.extend(item["risk_score"] for item in screening.get("findings", [])
                      if (item.get("risk_score") or 0) > 0)
        if any(hit.get("input_scope") == "uploaded_container_bytes" for hit in screening.get("iocs", [])):
            scores.append(25)
    maximum = max(scores, default=None)

    db.cases.update_one(case_query, {"$set": {
        "threatScore": maximum,
        "severity": "INFO" if maximum is None else RiskScorer().assign_priority(maximum),
        "findings": [{"id": doc["artifact_id"]} for doc in top],
        "counts.evidence": len(sources),
        "counts.artifacts": sum(priorities.values()),
        "counts.iocs": len(case.get("iocs", [])),
        "counts.criticalFindings": priorities["CRITICAL"],
        "counts.priorityFindings": sum(group["positive"] for group in groups),
        "artifactPriorities": [{"severity": key, "count": n} for key, n in priorities.items()],
        "artifactTypes": [{"type": key, "count": n} for key, n in types.items()],
        "scoredAt": now(),
    }})


def persist_intake(db, scored, case_id, custody, kind, metadata=None, iocs=None):
    """All intake paths save the same provenance and reloadable artifact schema.

    The history starts as processing and becomes complete only after every write.
    An interrupted multi-document write remains visible for reconciliation.
    """
    # A retry has stable identities. A supplied request key permits a deliberate
    # separate intake; without one, identical evidence/configuration is reused.
    metadata = metadata or {}
    screening = metadata.get('screening_result')
    identity = {'case':case_id, 'sha256':custody['sha256'], 'kind':kind,
                'policy':hashlib.sha256((Path(__file__).parents[1]/'ml/risk_scorer.py').read_bytes()).hexdigest(),
                'models':[(key, value.get('identifier')) for key, value in
                    (screening or {}).get('screening', {}).items()],
                'model':metadata.get('inference_metadata', {}).get('model_id')}
    identity['decisions'] = sorted({json.dumps([r.get('detector'),r.get('model_id'),r.get('decision_threshold'),
        (r.get('pe_ml') or {}).get('model_id'), (r.get('pe_ml') or {}).get('threshold')], default=str) for r in scored})
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    key = request.headers.get('Idempotency-Key') if has_request_context() else None
    if key and not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', key):
        raise BadRequest('Idempotency-Key must be 8–128 letters, digits, underscores or hyphens.')
    intake_id = 'IN-' + hashlib.sha256(f'{case_id}:{key or fingerprint}'.encode()).hexdigest()
    stamp = now()
    pending_recovery = 'Storage is unconfirmed. If processing was interrupted, check intake history before retrying.'
    history = {"_id":intake_id, "id": intake_id, "case_id": case_id, "kind": kind, "created_at": stamp,
               "evidence": custody, "record_count": len(scored), "status": "processing",
               'request_fingerprint':fingerprint, 'recoverable':True,
               'recovery':pending_recovery,
               'worker_pid':os.getpid(), 'worker_host':socket.gethostname(),
               **metadata}
    prior = None
    try:
        db.ingestions.insert_one(dict(history))
    except DuplicateKeyError:
        prior = db.ingestions.find_one({'_id':intake_id})
        if not prior or prior.get('request_fingerprint') != fingerprint or prior.get('record_count') != len(scored):
            raise Conflict('Request key belongs to different evidence or analysis; use a new key.') from None
        if prior['status'] == 'complete':
            if case_id:
                db.intake_locks.delete_one({'_id':case_id, 'intake_id':intake_id})
            if has_request_context():
                g.intake_reused = True
                if prior.get('evidence', {}).get('archive'):
                    custody['archive'] = prior['evidence']['archive']
            return intake_id, prior['stored']
        if prior['status'] != 'failed' or not db.ingestions.find_one_and_update(
                {'_id':intake_id, 'status':'failed'}, {'$set':{'status':'processing','retried_at':stamp,
                    'worker_pid':os.getpid(), 'worker_host':socket.gethostname(), 'recovery':pending_recovery}},
                return_document=ReturnDocument.AFTER):
            raise Conflict('This intake is already processing. Check intake history before retrying.') from None
    attempt = uuid.uuid4().hex
    locked = False
    summary_pending = False
    try:
        if case_id:
            try:
                db.intake_locks.insert_one({'_id':case_id, 'intake_id':intake_id,
                    'attempt':attempt, 'worker_pid':os.getpid(), 'worker_host':socket.gethostname()})
                locked = True
            except DuplicateKeyError:
                raise Conflict('Another intake is publishing to this case. Retry after it completes.') from None
            _compact_legacy_previews(db, case_id)
        if has_request_context() and getattr(g, 'uploaded_path', None):
            from backend.archive import put
            with open(g.uploaded_path, 'rb') as original:
                custody['archive'] = put(original, 'evidence', expected=custody['sha256'])
        docs = []
        for index, row in enumerate(scored):
            artifact_id = 'ART-' + hashlib.sha256(f'{intake_id}:{index}'.encode()).hexdigest()
            docs.append({**row, '_id':artifact_id, "artifact_id": artifact_id,
                         'evidence_sha256':custody['sha256'],
                         'scanner_coverage':{key:value['status'] for key,value in
                             (screening or {}).get('screening', {}).items()},
                         "model_id": row.get('model_id') or metadata.get('inference_metadata', {}).get('model_id') or metadata.get('baseline', {}).get('provenance', {}).get('model_id'),
                         "case_id": case_id, "intake_id": intake_id, "source_kind": kind,
                         "source_file": custody["original_filename"], "ingested_at": stamp})
        # A write can fail after persisting part of a batch.
        summary_pending = locked
        if docs:
            for start in range(0, len(docs), 1000):
                db.artifacts.bulk_write([UpdateOne({'_id':d['_id']}, {'$setOnInsert':d}, upsert=True)
                                         for d in docs[start:start+1000]], ordered=True)
        if case_id:
            source = {"id": intake_id, "label": custody["original_filename"], "kind": kind,
                      "size": f"{custody['size_bytes']} bytes", "acquiredAt": custody["ingested_at"],
                      "sha256": custody["sha256"], "integrity": "SHA-256 recorded",
                      "state": "PARSED", "detail": f"{len(scored)} records; original " + ('retained with SHA-256 verification' if custody.get('archive') else 'not retained'),
                      'archive':custody.get('archive')}
            if metadata.get('inference_metadata'):
                source['network_analysis'] = {'model':metadata['inference_metadata'],
                                              'summary':metadata.get('network_summary', {})}
            if metadata.get('disk_scan'):
                scan = metadata['disk_scan']
                source['state'] = scan['scan_status']
                source['detail'] = (f"{scan['scan_status']}: {scan['files_scanned']} scanned; "
                                    f"{scan['files_skipped']} unscanned; {scan.get('non_file_entries_ignored', 0)} non-file entries ignored; {scan['files_with_yara_matches']} matched. "
                                    + '; '.join(scan['warnings']))
                source['disk_scan'] = {key: value for key, value in scan.items() if key != 'findings'}
            if screening:
                source['screening_result'] = screening_summary(screening)
                source['state'] = screening['overall_scan_status']
            db.cases.update_one({"id": case_id, 'evidence.sources.id':{'$ne':intake_id}}, {"$push": {
                "custody": {**custody,'intake_id':intake_id}, "evidence.sources": source,
                "iocs": {"$each": [dict(hit, intake_id=intake_id) for hit in iocs or []]}}})
            refresh_case_summary(db, case_id)
            summary_pending = False
            activity(db, case_id, f"Ingested {custody['original_filename']}: {len(docs)} records ({kind}).", "ingest", event_id='EV-'+intake_id)
        completed = {"status": "complete", "stored": len(docs), "evidence": custody}
        if screening and prior:
            completed['screening_result'] = screening
        db.ingestions.update_one({"id": intake_id}, {
            "$set": completed,
            "$unset": {"recovery": "", "failed_at": ""},
        })
        return intake_id, len(docs)
    except Exception:
        recovery = 'Retry the same file with the same analysis settings and request key, if supplied, to resume without duplicates.'
        if summary_pending:
            try:
                refresh_case_summary(db, case_id)
            except Exception:
                recovery = 'Case totals could not be reconciled. ' + recovery
                logger.warning('Could not reconcile case summary for intake %s', intake_id)
        try:
            # A completion write may have succeeded even if its acknowledgement was lost.
            db.ingestions.update_one({'_id': intake_id, 'status': 'processing'}, {'$set': {
                'status': 'failed', 'failed_at': now(), 'recovery': recovery,
            }})
        except Exception:
            # The original receipt still marks storage as unconfirmed during a database outage.
            logger.error('Could not record failure for intake %s', intake_id)
        raise
    finally:
        if locked:
            try:
                db.intake_locks.delete_one({'_id':case_id, 'attempt':attempt})
            except Exception:
                logger.error('Could not release publication lock for intake %s', intake_id)


def current_findings(db, case):
    """Hydrate cached findings from canonical records without rewriting history."""
    ids = [f['id'] for f in case.get('findings', []) if f.get('id')]
    if ids:
        # Current intakes use the artifact ID as MongoDB's indexed primary key.
        # Older records used ObjectIds, so resolve only missing references by field.
        docs = {d['artifact_id']: d for d in db.artifacts.find(
            {'_id': {'$in': ids}, 'case_id': case['id']}, {'_id': 0})}
        missing = list(set(ids) - docs.keys())
        if missing:
            docs.update({d['artifact_id']: d for d in db.artifacts.find(
                {'case_id': case['id'], 'artifact_id': {'$in': missing}}, {'_id': 0})})
        case = {**case, 'findings':[finding(docs[f['id']]) if f.get('id') in docs else f
                                  for f in case['findings']]}
    return case


def current_screening(db, case, *, limit=None):
    """Read per-intake or reanalysis previews without embedding them in the case."""
    evidence = case.get('evidence') or {}
    sources = evidence.get('sources', [])
    pending = [source for source in sources if 'max_finding_risk' in (source.get('screening_result') or {})]
    if not pending:
        return case

    def previews(collection, id_field, ids, path):
        if not ids:
            return {}
        details = '$' + path
        if limit is not None:
            details = {'$slice': [{'$ifNull': [details, []]}, limit]}
        return {row['key']: row.get('findings', []) for row in collection.aggregate([
            {'$match': {'case_id': case['id'], id_field: {'$in': ids}}},
            {'$project': {'_id': 0, 'key': '$' + id_field, 'findings': details}},
        ])}

    intakes = previews(db.ingestions, 'id', [s['id'] for s in pending if not s.get('analysis_revision')],
                       'screening_result.findings')
    revisions = previews(db.analysis_revisions, '_id', [s['analysis_revision'] for s in pending
                                                         if s.get('analysis_revision')], 'screening_findings')
    hydrated = []
    for source in sources:
        screening = source.get('screening_result') or {}
        if 'max_finding_risk' in screening:
            details = revisions.get(source['analysis_revision'], []) if source.get('analysis_revision') else intakes.get(source['id'], [])
            screening = {key: value for key, value in screening.items() if key != 'max_finding_risk'}
            source = {**source, 'screening_result': {**screening, 'findings': details}}
        hydrated.append(source)
    return {**case, 'evidence': {**evidence, 'sources': hydrated}}


def _compact_legacy_previews(db, case_id):
    """Reclaim proven duplicate previews before appending evidence to an old case."""
    case = db.cases.find_one({'id': case_id, 'evidence.sources.screening_result.findings': {'$exists': True}},
                             {'evidence.sources': 1})
    if not case:
        return
    sources = [(i, source) for i, source in enumerate(case['evidence']['sources'])
               if source.get('id') and 'findings' in (source.get('screening_result') or {})]
    summaries = [{**source, 'screening_result': screening_summary(source['screening_result'])}
                 for _, source in sources]
    restored = current_screening(db, {'id': case_id, 'evidence': {'sources': summaries}})['evidence']['sources']
    query, updates = {'id': case_id}, {}
    for (index, original), summary, hydrated in zip(sources, summaries, restored):
        if original['screening_result']['findings'] == hydrated['screening_result']['findings']:
            path = f'evidence.sources.{index}'
            query[f'{path}.id'] = original['id']
            query[f'{path}.analysis_revision'] = original.get('analysis_revision')
            updates[f'{path}.screening_result'] = summary['screening_result']
    if updates:
        db.cases.update_one(query, {'$set': updates})


def triage(case):
    if not case.get("scoredAt"):
        return None
    return {"caseId": case["id"], "threatScore": case.get("threatScore"), "severity": case.get("severity"),
            "confidence": None, "criticalFindings": case.get("counts", {}).get("criticalFindings", 0),
            "artifactsScored": case.get("counts", {}).get("artifacts", 0), "scoredAt": case["scoredAt"],
            "modelLabel": "Persisted artifact risk scores", "findings": case.get("findings", [])[:5],
            "recommendedAction": None}
