"""Report generation, archive downloads and report history."""

import json
import logging
import uuid
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request, send_file

from backend.integration import LIVE_CASES, current_findings, current_screening
from backend.report_generator import PDF_SOURCE_FINDING_LIMIT, event_report_context, generate_case_report


logger = logging.getLogger(__name__)


def create_reports_blueprint(*, check_connection, get_db, api_error, is_demo_case, clean_mongo_doc):
    """Register report routes with the application's shared API and database helpers."""
    blueprint = Blueprint("reports", __name__)

    @blueprint.route("/api/report", methods=["POST"])
    def generate_report_post():
        """Generate a PDF report for a case (POST with JSON body)."""
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("caseId"), str) or not data["caseId"]:
            return api_error(
                "Request body must include 'caseId'",
                400,
                "MISSING_CASE_ID",
            )

        case_id = data["caseId"]
        return _generate_and_serve_report(case_id)


    @blueprint.route("/api/report/<case_id>", methods=["GET"])
    def generate_report_get(case_id):
        """Generate and download a PDF report for a case (GET for direct download)."""
        return _generate_and_serve_report(case_id)


    def _generate_and_serve_report(case_id):
        """Shared logic for both POST and GET report endpoints."""
        if not check_connection():
            return api_error("Database not available", 503, "DB_UNAVAILABLE")

        db = get_db()
        case = db.cases.find_one({"id": case_id})
        if not case or is_demo_case(case):
            return api_error(f"Case {case_id} not found", 404, "CASE_NOT_FOUND")

        if db.ingestions.count_documents({'case_id':case_id,'recoverable':True,
                                          'status':{'$in':['processing','failed']}}):
            return api_error('An intake is incomplete. Resume/reconcile it before generating a report.', 409, 'INTAKE_INCOMPLETE')
        case_record = clean_mongo_doc(current_screening(db, current_findings(db, case),
                                                       limit=PDF_SOURCE_FINDING_LIMIT))
        counts = case_record.get('counts', {})
        if 'priorityFindings' not in counts:
            case_record['counts'] = {**counts, 'priorityFindings': db.artifacts.count_documents(
                {'case_id': case_id, 'risk_score': {'$gt': 0}})}
        case_record['event_report'] = event_report_context(db, case_id)
        latest = db.cases.find_one({'id':case_id}, {'scoredAt':1})
        if (not latest or latest.get('scoredAt') != case.get('scoredAt') or
                db.ingestions.count_documents({'case_id':case_id,'recoverable':True,'status':{'$in':['processing','failed']}}) or
                db.analysis_revisions.count_documents({'case_id':case_id,'status':{'$in':['processing','failed']}})):
            return api_error('Case analysis changed or is incomplete; finish recovery and generate a new report.', 409, 'CASE_ANALYSIS_CHANGED')

        try:
            pdf_bytes = generate_case_report(case_record)
        except Exception:
            logger.error("Report generation failed for case %s", case_id)
            return api_error(
                "Report generation failed. Please try again.",
                500,
                "REPORT_FAILED",
            )

        # Record the report generation in MongoDB
        try:
            from backend.archive import put_bytes
            pdf_archive = put_bytes(pdf_bytes, 'pdf')
            snapshot = put_bytes(json.dumps(case_record, sort_keys=True, default=str).encode(), 'snapshot')
            report_id = 'REPORT-' + uuid.uuid4().hex
            db.reports.insert_one({
                'id':report_id, 'pdf_archive':pdf_archive, 'snapshot_archive':snapshot,
                'sha256':pdf_archive['sha256'],
                "case_id": case_id,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "size_bytes": len(pdf_bytes),
            })
        except Exception:
            logger.warning("Failed to record report metadata")
            return api_error("Report history could not be saved.", 503, "PERSISTENCE_FAILED")

        # Serve the PDF
        import io
        pdf_buffer = io.BytesIO(pdf_bytes)
        filename = f"CyberTriage_{case_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename,
        )


    @blueprint.route('/api/reports/<case_id>/<report_id>', methods=['GET'])
    def archived_report(case_id, report_id):
        if not check_connection():
            return api_error('Database not available', 503, 'DB_UNAVAILABLE')
        db = get_db()
        if not db.cases.find_one({**LIVE_CASES, 'id':case_id}, {'_id':1}):
            return api_error('Case not found', 404, 'CASE_NOT_FOUND')
        report = db.reports.find_one({'case_id':case_id, 'id':report_id})
        if not report or not report.get('pdf_archive'):
            return api_error('This historical report was not archived.', 410, 'REPORT_NOT_ARCHIVED')
        from backend.archive import verified_path
        try:
            path = verified_path(report['pdf_archive'])
        except ValueError as exc:
            return api_error(str(exc), 409, 'ARCHIVE_INTEGRITY_FAILED')
        return send_file(path, mimetype='application/pdf', as_attachment=True,
                         download_name=f'{report_id}.pdf', conditional=False)


    @blueprint.route("/api/reports/<case_id>", methods=["GET"])
    def list_reports(case_id):
        """List previously generated reports for a case."""
        if not check_connection():
            return api_error("Database not available", 503, "DB_UNAVAILABLE")

        db = get_db()
        if not db.cases.find_one({**LIVE_CASES, "id": case_id}, {"_id": 1}):
            return api_error("Case not found", 404, "CASE_NOT_FOUND")
        reports = list(
            db.reports.find({"case_id": case_id}, {"_id": 0})
            .sort("generated_at", -1)
            .limit(20)
        )
        return jsonify({"reports": reports})

    return blueprint
