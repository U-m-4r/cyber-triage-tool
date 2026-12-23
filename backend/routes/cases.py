"""Case queries, artifact review and investigation updates."""
import uuid

from flask import Blueprint, current_app, jsonify, request
from pymongo.errors import DuplicateKeyError

from backend.integration import (
    DEMO_IDS, LIVE_CASES, activity, case_query, current_findings, current_screening, linked_case_query,
    now, pagination, triage, validated_case,
)
from backend.routes.shared import _api_error, _clean_mongo_doc, _is_demo_case


def _case_response(case):
    result = _clean_mongo_doc(dict(case))
    result["dataMode"] = "demo" if _is_demo_case(case) else "live"
    result.setdefault("summary", {"narrative": result.get("description", ""), "facts": []})
    result.setdefault("evidence", {"sources": [], "pending": []})
    sources = result['evidence'].get('sources', [])
    result['ingestionStatus'] = ('COMPLETE' if sources and all(s.get('state') in
        {'PARSED', 'COMPLETE', 'COMPLETED', 'PARTIAL'} for s in sources) else 'INCOMPLETE / NOT STARTED')
    result.setdefault("findings", [])
    result.setdefault("activity", [])
    return result


def create_cases_blueprint(*, check_connection, get_db):
    blueprint = Blueprint("cases", __name__)

    @blueprint.route("/api/artifacts", methods=["GET"])
    def list_artifacts():
        """Filterable artifact retrieval. Query params: type, severity, case_id (or
        caseId), from, to (ISO timestamps on ingested_at), limit, offset, and view
        (all, if_anomaly, network_flags, rule_matches). Default order is triage risk;
        IF view sorts recorded baseline decision scores ascending."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        view = request.args.get("view", "all")
        if view not in {"all", "if_anomaly", "network_flags", "rule_matches"}:
            return _api_error("Invalid artifact view", 400, "INVALID_ARTIFACT_VIEW")
        case_id = request.args.get("case_id") or request.args.get("caseId")
        query = linked_case_query("case_id", case_id)
        artifact_type = request.args.get("type")
        if artifact_type:
            query["artifact_type"] = artifact_type
        severity = request.args.get("severity")
        if severity:
            query["priority"] = severity.upper()
        time_filter = {}
        if request.args.get("from"):
            time_filter["$gte"] = request.args.get("from")
        if request.args.get("to"):
            time_filter["$lte"] = request.args.get("to")
        if time_filter:
            query["ingested_at"] = time_filter

        # Select the full persisted population before counting and pagination.
        # IF raw decision scores run in the opposite direction from triage risk.
        ordering = [("risk_score", -1), ("artifact_id", 1)]
        if view in {"if_anomaly", "network_flags"}:
            query.setdefault("$and", []).append({"artifact_type": "network"})
        if view == "if_anomaly":
            query["detector"] = "anomaly_baseline"
            query["decision_score"] = {"$type": "number"}
            ordering = [("decision_score", 1), ("artifact_id", 1)]
        elif view == "network_flags":
            query["binary_prediction"] = "ATTACK"
        elif view == "rule_matches":
            query["matched_rules"] = {"$type": "string", "$nin": ["", "None"]}

        limit, offset = pagination()
        search = request.args.get("q", "").strip()[:200]
        if search:
            import re
            query["$or"] = [{key: {"$regex": re.escape(search), "$options": "i"}}
                            for key in ("source_file", "FilePath", "RegistryKey", "matched_rules", "artifact_id")]
        db = get_db()
        total = db.artifacts.count_documents(query)
        artifacts = list(
            db.artifacts.find(query, {"_id": 0})
            .sort(ordering)
            .skip(offset).limit(limit)
        )
        return jsonify({"total": total, "returned": len(artifacts), "artifacts": artifacts,
                        "view": view})


    @blueprint.route('/api/cases/<case_id>/artifacts/<artifact_id>/review', methods=['PUT'])
    def review_artifact(case_id, artifact_id):
        if not check_connection():
            return _api_error('Database not available', 503, 'DB_UNAVAILABLE')
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) - {'reviewed','note'} or type(data.get('reviewed')) is not bool:
            return _api_error('Provide reviewed as a boolean and an optional note.', 400, 'INVALID_REVIEW')
        if not isinstance(data.get('note', ''), str) or len(data.get('note', '')) > 2000:
            return _api_error('Review note must be text of at most 2000 characters.', 400, 'INVALID_REVIEW')
        db = get_db()
        if not db.cases.find_one({**LIVE_CASES, 'id':case_id}, {'_id':1}):
            return _api_error('Case not found', 404, 'CASE_NOT_FOUND')
        query = {'case_id':case_id, 'artifact_id':artifact_id}
        doc = db.artifacts.find_one(query)
        if not doc:
            return _api_error('Artifact not found in this case', 404, 'ARTIFACT_NOT_FOUND')
        reviewed = data['reviewed']
        if bool(doc.get('reviewed', False)) != reviewed:
            from pymongo import ReturnDocument
            transition = {'id':'REVIEW-'+uuid.uuid4().hex, 'at':now(), 'reviewed':reviewed,
                          'note':data.get('note', '').strip(), 'actor':'Authenticated workspace operator' if current_app.config['API_TOKEN'] else 'Development workspace operator'}
            updated = db.artifacts.find_one_and_update({**query, 'reviewed':{'$ne':reviewed}},
                {'$set':{'reviewed':reviewed, 'reviewed_at':transition['at'] if reviewed else None},
                 '$push':{'review_history':transition}}, return_document=ReturnDocument.AFTER)
            doc = updated or db.artifacts.find_one(query)
        from backend.integration import finding
        view = finding(doc)
        return jsonify({'finding':view, 'review_history':doc.get('review_history', [])})


    @blueprint.route("/api/cases", methods=["GET"])
    def list_cases():
        """List all cases."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        db = get_db()
        limit, offset = pagination()
        query = case_query()
        sort_key = request.args.get("sort", "openedAt")
        if sort_key not in {"openedAt", "threatScore", "title"}:
            return _api_error("Invalid sort field", 400, "INVALID_SORT")
        cases = list(db.cases.find(query, {"_id": 0, "findings": 0, "activity": 0,
            "custody": 0, "evidence": 0, "notes": 0}).sort([(sort_key, -1), ("id", 1)]).skip(offset).limit(limit))
        return jsonify({"cases": [_case_response(case) for case in cases],
                        "total": db.cases.count_documents(query), "limit": limit, "offset": offset})


    @blueprint.route("/api/cases/<case_id>", methods=["GET"])
    def get_case(case_id):
        """Fetch a single case by ID."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        db = get_db()
        case = db.cases.find_one({"id": case_id})
        if not case or _is_demo_case(case):
            return _api_error(f"Case {case_id} not found", 404, "CASE_NOT_FOUND")

        case = current_screening(db, current_findings(db, case))
        pending = list(db.ingestions.find({'case_id':case_id, 'recoverable':True,
            'status':{'$in':['processing','failed']}}, {'_id':0,'id':1,'status':1,'recovery':1}))
        result = _case_response(case)
        result['pendingIntakes'] = pending
        if pending:
            result['ingestionStatus'] = 'INCOMPLETE / RECOVERY REQUIRED'
        return jsonify(result)


    @blueprint.route("/api/cases", methods=["POST"])
    def create_case():
        """Create a new case."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        data = validated_case(request.get_json(silent=True), creating=True)
        data.setdefault("id", "CASE-" + uuid.uuid4().hex[:12].upper())
        data.setdefault("status", "INGESTING")
        data.update(threatScore=None, severity="INFO", openedAt=now(),
            counts={"evidence": 0, "artifacts": 0, "iocs": 0, "criticalFindings": 0},
            findings=[], activity=[], notes=[], custody=[], iocs=[], evidence={"sources": [], "pending": []})
        db = get_db()
        try:
            db.cases.insert_one(data)
        except DuplicateKeyError:
            return _api_error("Case ID already exists", 409, "CASE_EXISTS")
        activity(db, data["id"], "Investigation created.")
        return jsonify(_case_response(db.cases.find_one({"id": data["id"]}))), 201


    @blueprint.route("/api/cases/<case_id>", methods=["PUT"])
    def update_case(case_id):
        """Update an existing case."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        data = validated_case(request.get_json(silent=True))
        db = get_db()
        result = db.cases.update_one({**LIVE_CASES, "id": case_id}, {"$set": data})
        if result.matched_count == 0:
            return _api_error("Case not found", 404, "CASE_NOT_FOUND")
        activity(db, case_id, "Updated case: " + ", ".join(sorted(data)) + ".")
        case = db.cases.find_one({"id": case_id})
        return jsonify(_case_response(current_screening(db, current_findings(db, case))))


    @blueprint.route("/api/cases/<case_id>/notes", methods=["POST"])
    def add_note(case_id):
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("text"), str) or not 1 <= len(data["text"].strip()) <= 4000:
            return _api_error("Note text must contain 1–4000 characters.", 400, "INVALID_NOTE")
        db = get_db()
        note = {"id": "NOTE-" + uuid.uuid4().hex, "text": data["text"].strip(), "at": now()}
        result = db.cases.update_one({**LIVE_CASES, "id": case_id}, {"$push": {"notes": note}})
        if not result.matched_count:
            return _api_error("Case not found", 404, "CASE_NOT_FOUND")
        activity(db, case_id, "Investigator note added.")
        return jsonify(note), 201


    @blueprint.route("/api/activity", methods=["GET"])
    def list_activity():
        limit, offset = pagination()
        query = linked_case_query("caseId", request.args.get("case_id"))
        db = get_db()
        return jsonify({"events": list(db.activity.find(query, {"_id": 0}).sort("at", -1).skip(offset).limit(limit)),
                        "total": db.activity.count_documents(query)})


    @blueprint.route("/api/dashboard", methods=["GET"])
    def dashboard():
        """
        Return all data the dashboard needs in a single call:
        metrics, active investigations, triage summaries, and recent activity.
        """
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")

        db = get_db()

        query = case_query()
        cases = list(db.cases.find({**query, "status": {"$ne": "CLOSED"}}, {"_id": 0})
                     .sort("threatScore", -1).limit(10))
        cases = [current_findings(db, case) for case in cases]
        case_totals = list(db.cases.aggregate([{"$match": query}, {"$group": {"_id": None,
            "evidence": {"$sum": "$counts.evidence"}, "iocs": {"$sum": "$counts.iocs"}}}]))
        totals = case_totals[0] if case_totals else {}
        # Aggregate artifacts in MongoDB; only distribution counts cross the API.
        pipeline = [{"$lookup": {"from": "cases", "localField": "case_id", "foreignField": "id", "as": "case"}},
                    {"$unwind": "$case"},
                    {"$match": {"case." + key: value for key, value in LIVE_CASES.items()}}]
        bands = list(db.artifacts.aggregate(pipeline + [{"$group": {"_id": "$priority", "count": {"$sum": 1}}}]))
        types = list(db.artifacts.aggregate(pipeline + [{"$group": {"_id": "$artifact_type", "count": {"$sum": 1}}}]))
        metrics = [{"id": "cases", "label": "Open investigations", "value": db.cases.count_documents({**query, "status": {"$ne": "CLOSED"}})},
                   {"id": "evidence", "label": "Evidence intakes", "value": totals.get("evidence", 0)},
                   {"id": "artifacts", "label": "Stored artifacts", "value": sum(b["count"] for b in bands)},
                   {"id": "critical", "label": "Critical artifacts", "value": sum(b["count"] for b in bands if b["_id"] == "CRITICAL")}]
        return jsonify({"metrics": metrics, "investigations": [{**c,
            "artifacts": c.get("counts", {}).get("artifacts", 0),
            "criticalFindings": c.get("counts", {}).get("criticalFindings", 0),
            "iocHits": c.get("counts", {}).get("iocs", 0), "evidence": c.get("evidence", {}).get("sources", []),
            "lastActivity": c.get("lastActivity", {}).get("at", "")} for c in cases],
            "triageSummaries": {c["id"]: triage(c) for c in cases},
            "recentActivity": list(db.activity.find({"caseId": {"$nin": DEMO_IDS}}, {"_id": 0}).sort("at", -1).limit(20)),
            "severityDistribution": bands, "artifactTypes": types, "dataMode": "live"})


    @blueprint.route("/api/triage/<case_id>", methods=["GET"])
    def get_triage_summary(case_id):
        """Return the triage summary for a case, or null if not yet scored."""
        if not check_connection():
            return _api_error("Database not available", 503, "DB_UNAVAILABLE")
        db = get_db()
        case = db.cases.find_one({"id": case_id})
        if not case or _is_demo_case(case):
            return _api_error("Case not found", 404, "CASE_NOT_FOUND")
        return jsonify(triage(current_findings(db, case)))

    return blueprint
