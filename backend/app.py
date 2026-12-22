import os
from pathlib import Path
import json
import sys
import uuid
import hashlib
import hmac
import logging
import tempfile
from datetime import datetime, timezone

import numpy as np  # noqa: F401  (kept for downstream numeric helpers)
from flask import Blueprint, Flask, current_app, g, jsonify, request, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException
from pymongo.errors import PyMongoError, DuplicateKeyError
from backend.integration import (activity, case_query, linked_case_query, pagination,
                                 persist_intake, triage, validated_case, now,
                                 current_findings,
                                 LIVE_CASES, DEMO_IDS)

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import pandas as pd
import time
from ml.baseline import (BASELINE_PATH, BaselineError, load_baseline,
                         infer_network, infer_network_csv, baseline_metadata)
from ml.supervised_detector import (
    SupervisedDetectorError,
    load_supervised_detector,
    infer_supervised_network,
    infer_supervised_network_csv,
    supervised_metadata,
)
from ml.preprocessor import NETWORK_FEATURES, NetworkInputError, read_network_csv
from ml.risk_scorer import RiskScorer
from ml.ingestion import parse_file, ParserError, PARSER_REGISTRY
from ml.attack_family import (AttackFamilyError, load_attack_family_model,
                              attribute_attack_family)
from ml.triage_engine import (evaluate_triage_signals, build_binary_signal,
                              build_anomaly_signal, build_attack_family_signal,
                              build_forensic_signal, build_data_quality_signal,
                              STATUS_EVALUATED, STATUS_UNAVAILABLE, STATUS_NOT_EVALUATED)
from backend.db import init_db, get_db, check_connection, close_db, DatabaseUnavailable
from backend.config import load_config
from backend.report_generator import generate_case_report, event_report_context
from backend import screening
from evaluation.evaluate import (
    extract_binary_ground_truth,
    evaluate_predictions,
)
# PART C forensic parsers. Each self-guards its optional native dependency and
# exposes an ``AVAILABLE`` flag, so importing the package never breaks app boot.
from forensics import (
    evtx_parser,
    registry_parser,
    yara_scanner,
    disk_image,
    threat_intel,
)

api = Blueprint("api", __name__)
logger = logging.getLogger(__name__)
scorer = RiskScorer()


@api.route('/api/evaluations', methods=['GET'])
def saved_evaluations():
    from backend.evaluation_results import catalog
    return jsonify(catalog())


@api.route('/api/evaluations/<key>', methods=['GET'])
def saved_evaluation_source(key):
    from backend.evaluation_results import SOURCES, read_source
    if key not in SOURCES:
        return jsonify({'status':'VERIFICATION DATA UNAVAILABLE'}),404
    try:
        data,provenance=read_source(key)
        return jsonify({'source':data,'provenance':provenance})
    except (OSError,ValueError,KeyError):
        return jsonify({'status':'VERIFICATION DATA UNAVAILABLE'}),503


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming read to bound memory on large images


def compute_sha256(filepath):
    """Compute the SHA-256 digest of a file for chain-of-custody integrity.

    The file is opened strictly read-only ("rb") and read in fixed-size chunks so
    the original evidence is never modified and arbitrarily large images do not have
    to be loaded into memory at once. SHA-256 is the cryptographic hash mandated by
    NIST FIPS 180-4 (Secure Hash Standard); a matching digest on re-read proves the
    evidence has not been altered since intake.
    """
    digest = hashlib.sha256()
    with open(filepath, "rb") as handle:  # read-only: source evidence stays immutable
        for chunk in iter(lambda: handle.read(HASH_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _save_uploaded_file():
    if "file" not in request.files:
        return None, None, (jsonify({"error": "No file uploaded"}), 400)

    uploaded_file = request.files["file"]
    if uploaded_file.filename == "":
        return None, None, (jsonify({"error": "Uploaded filename is empty"}), 400)

    # Sanitize incoming filename before writing to disk.
    safe_name = secure_filename(uploaded_file.filename)
    ext = os.path.splitext(uploaded_file.filename)[1].lower() or ".csv"
    if safe_name:
        filename = f"{uuid.uuid4().hex}_{safe_name}"
    else:
        filename = f"{uuid.uuid4().hex}{ext}"

    temp_dir = current_app.config["TEMP_DIR"]
    os.makedirs(temp_dir, exist_ok=True)
    fd, filepath = tempfile.mkstemp(suffix="_" + filename, dir=temp_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            uploaded_file.save(handle)
        digest = compute_sha256(filepath)
    except Exception:
        os.remove(filepath)
        raise

    # Chain of custody: hash the evidence immediately on intake, before any parsing.
    custody = {
        "original_filename": uploaded_file.filename,
        "algorithm": "SHA-256",  # NIST FIPS 180-4
        "sha256": digest,
        "size_bytes": os.path.getsize(filepath),
        "ingested_at": datetime.now(timezone.utc).isoformat(),
    }
    g.uploaded_path = filepath
    return filepath, custody, None


def _api_error(message, status_code, code):
    payload = {"error": {"code": code, "message": message}}
    if request.path in ('/api/analyze', '/api/ingest', '/api/forensics/ingest'):
        payload.update(overall_scan_status='UNAVAILABLE' if status_code == 503 else
                       'SKIPPED_LIMIT' if status_code == 413 else 'INVALID_INPUT' if status_code == 400 else 'FAILED',
                       warnings=[message])
    return jsonify(payload), status_code


def _scan_evidence(filepath, custody):
    return screening.raw_yara(filepath, custody, current_app.config)


def _native_upload():
    """Route actual native bytes through the same forensic engine on all intakes."""
    upload = request.files.get('file')
    if upload is None:
        return False
    position = upload.stream.tell()
    head = upload.stream.read(8)
    upload.stream.seek(position)
    ext = Path(upload.filename or '').suffix.lower()
    return head.startswith((b'MZ', b'ElfFile\x00', b'regf')) or ext in _DISK_EXTS


def _parsing_coverage(metadata, total):
    """Keep source exclusion accounting even when inference returns valid rows only."""
    external = metadata.get('external_dataset', {})
    preprocessing = metadata.get('preprocessing', metadata)
    invalid = external.get('excluded_rows', preprocessing.get('dropped_invalid_rows', 0))
    limited = getattr(g, 'network_rows_excluded', 0)
    skipped = invalid + limited
    return {'status': 'PARTIAL' if skipped else 'COMPLETED', 'skipped': skipped,
            'invalid_rows':invalid, 'rows_excluded_by_limit':limited,
            'records_retained': total, 'reason': f'{invalid} invalid rows; {limited} rows excluded by record limit' if skipped else None}


def _request_token():
    """Extract a token from Authorization: Bearer <t> or the X-API-Key header."""
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("X-API-Key", "").strip()


def _clean_mongo_doc(doc):
    """Remove MongoDB's _id field so the doc is JSON-serialisable."""
    if doc and "_id" in doc:
        del doc["_id"]
    return doc


def _clean_mongo_docs(docs):
    return [_clean_mongo_doc(d) for d in docs]


def _is_demo_case(case):
    # Preserve the warning on legacy auto-seeded records, without rewriting user data.
    return bool(case.get("isDemo")) or case.get("id") in {
        "CASE-2026-0147", "CASE-2026-0143", "CASE-2026-0139", "CASE-2026-0136"
    }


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


def _intake_database_available():
    available = check_connection()
    if not available and request.form.get("caseId"):
        raise DatabaseUnavailable("Case database became unavailable during processing.")
    return available


def _extract_binary_ground_truth(df):
    """Flask wrapper: read an optional ?label_column override from the request,
    then delegate to the pure evaluation helper."""
    override = request.args.get("label_column")
    return extract_binary_ground_truth(df, override=override)


def _read_selected_network_csv(filepath):
    if screening.identify(filepath) != 'network_csv':
        raise NetworkInputError('Expected structurally valid network-flow CSV.', 'INVALID_NETWORK_FORMAT')
    dataset=request.form.get('dataset') or request.args.get('dataset')
    if not dataset:
        return _bound_network_records(read_network_csv(filepath))
    if dataset!='cse-cic-ids2018':
        raise NetworkInputError('Unsupported external dataset adapter','UNSUPPORTED_DATASET')
    if request.form.get('threshold') is not None or request.args.get('threshold') is not None:
        raise NetworkInputError('External validation uses the frozen model threshold','FROZEN_THRESHOLD_REQUIRED')
    from ml.external_dataset_adapter import read_external_csv,adapt_frame
    raw=read_external_csv(filepath)
    features,_,_,_,report=adapt_frame(raw)
    if features.empty:
        raise NetworkInputError('No valid external measurements remain','EMPTY_NETWORK_DATA')
    g.external_dataset_report=report
    return _bound_network_records(features)


def _bound_network_records(frame):
    limit = current_app.config.get('SCREENING_LIMITS', {}).get('max_records', 100000)
    g.network_rows_excluded = max(0, len(frame)-limit)
    return frame.iloc[:limit].copy()


def _network_csv_inference(filepath):
    # Request data can never choose the baseline path or invoke fitting. Loading
    # one complete bundle per request also avoids mutable shared estimators and
    # ensures a removed/invalid artifact cannot be served from a stale cache.
    started = time.perf_counter()
    bundle = load_baseline(current_app.config.get('MODEL_PATH'))
    loaded = time.perf_counter()-started
    started = time.perf_counter()
    result = infer_network(_read_selected_network_csv(filepath), bundle)
    elapsed = time.perf_counter()-started
    result[3]['timings'] = {'model_loading_seconds':loaded, 'csv_inference_seconds':elapsed,
                             'records_per_second':len(result[0])/elapsed}
    return bundle, result


def _selected_network_detector():
    selected = (request.args.get('detector') or request.form.get('detector') or
                current_app.config['NETWORK_DEFAULT_DETECTOR']).strip().lower()
    if selected not in ('baseline', 'supervised'):
        raise NetworkInputError('Select baseline or supervised; no detector fallback is performed.', 'INVALID_DETECTOR')
    return selected


def _network_metadata(bundle, supervised=False):
    path = current_app.config['SUPERVISED_MODEL_PATH' if supervised else 'MODEL_PATH']
    return {'detector_type': 'supervised_binary' if supervised else 'anomaly_baseline',
            'model_artifact_sha256':bundle.get('_artifact_sha256'),
            'model_id': bundle['provenance']['model_id'],
            'model_sha256': bundle.get('_artifact_sha256') or hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            'active_threshold': float(bundle['threshold_config']['threshold']) if supervised else 0.0,
            'score_interpretation': 'Uncalibrated tree score; higher indicates attack' if supervised else
                'Isolation Forest decision function; negative indicates anomaly, positive indicates normal',
            'calibrated': False, 'provenance': bundle['provenance'],
            'model_version':bundle.get('bundle_version'),
            'deployment_scope':{'validated_source':'CICIDS2017 feature-group holdout',
                'external_generalization':'Not established; archived CSE-CIC-IDS2018 studies show poor attack recall',
                'purpose':'Investigation prioritization; scores do not establish compromise or safety'},
            **({'external_dataset':g.external_dataset_report} if hasattr(g,'external_dataset_report') else {})}


def _scored_network_records(clean, predictions, scores, metadata, supervised=False):
    rule_started = time.monotonic()
    records = json.loads(clean.reset_index(drop=True).to_json(orient='records'))
    feature_values = clean.loc[:, list(NETWORK_FEATURES)].itertuples(index=False, name=None)
    for i,(row,pred,score,values) in enumerate(zip(records,predictions,scores,feature_values)):
        # Preserve the exact numeric inputs rather than pandas' default JSON rounding.
        row.update({feature:float(value) for feature,value in zip(NETWORK_FEATURES,values)})
        attack = pred == (1 if supervised else -1)
        row.update(artifact_type='network', record_id=i,
                   source_row=int(clean.index[i]),
                   prediction=('ATTACK' if attack else 'BENIGN') if supervised else ('anomaly' if attack else 'normal'),
                   binary_prediction='ATTACK' if attack else 'BENIGN',
                   model_score=float(score), decision_score=float(score),
                   model_id=metadata['model_id'], detector=metadata['detector_type'],
                   decision_threshold=metadata['active_threshold'], score_interpretation=metadata['score_interpretation'])
    from ml.network_rule_policy import policy_for
    policy = policy_for(metadata)
    network_scorer = RiskScorer(network_thresholds=policy['thresholds']) if policy else scorer
    if policy:
        metadata['forensic_rule_policy'] = policy
        for row in records:
            row['network_rule_policy'] = policy
    result = network_scorer.score_records(records,scores,network_score_kind='supervised' if supervised else 'anomaly')
    if policy:
        for row in result:
            row['risk_explanation'] = ('60/40 network anomaly/rule fusion with frozen benign-training-range heuristic thresholds. '
                'Raw model decisions and thresholds are unchanged. No external-generalization claim.')
    g.rule_seconds = time.monotonic()-rule_started
    return result


def _supervised_csv_inference(filepath, threshold_override=None):
    supervised_path = current_app.config.get('SUPERVISED_MODEL_PATH')
    started = time.perf_counter()
    bundle = get_cached_supervised_detector(supervised_path)
    loaded = time.perf_counter()-started
    started = time.perf_counter()
    clean, preds, scores, meta = infer_supervised_network(
        _read_selected_network_csv(filepath), bundle, threshold_override=threshold_override
    )
    elapsed = time.perf_counter()-started
    meta['timings'] = {'model_loading_seconds':loaded,'csv_inference_seconds':elapsed,
                       'records_per_second':len(clean)/elapsed}
    return bundle, (clean, preds, scores, meta)


# ---------------------------------------------------------------------------
# Health & analysis endpoints (existing)
# ---------------------------------------------------------------------------

@api.route("/api/health", methods=["GET"])
def health():
    """Liveness stays 200; readiness and component state are explicit."""
    components = _readiness()
    return jsonify({"status": "ok", "service": "cyber-triage-backend", "max_upload_bytes": current_app.config["MAX_CONTENT_LENGTH"], **components})


@api.route("/api/session", methods=["GET"])
def session_status():
    return jsonify({"authenticated": True,
                    "authMode": "shared-token" if current_app.config["API_TOKEN"] else "development",
                    "identityScope": "shared workspace; investigator labels are not authenticated identities"})


@api.route("/api/model", methods=["GET"])
def model_status():
    models = {}
    try:
        bundle = load_baseline(current_app.config["MODEL_PATH"])
        legacy = {"available": True, "baseline": baseline_metadata(bundle)}
        models['baseline'] = {'available': True, 'name': 'Isolation Forest — Unsupervised Anomaly Detection', **_network_metadata(bundle)}
    except BaselineError as exc:
        legacy = {"available": False, "code": exc.code, "message": "Approved network baseline unavailable. Uploads do not train models."}
        models['baseline'] = {'available':False,'code':exc.code}
    try:
        bundle = get_cached_supervised_detector(current_app.config['SUPERVISED_MODEL_PATH'])
        models['supervised'] = {'available':True, 'name':'XGBoost — Supervised Intrusion Detection', **_network_metadata(bundle, True)}
    except SupervisedDetectorError as exc:
        models['supervised'] = {'available':False,'code':exc.code}
    default = current_app.config['NETWORK_DEFAULT_DETECTOR']
    return jsonify({**legacy,'models':models,'default_detector':default,'active_model_available':models[default]['available']})


def get_cached_supervised_detector(path):
    # Keep the public helper name for compatibility; load the current file on each
    # request so replacement/removal cannot serve a stale artifact.
    return load_supervised_detector(path)


@api.route("/api/model/supervised", methods=["GET"])
def supervised_model_status():
    supervised_path = current_app.config.get("SUPERVISED_MODEL_PATH")
    try:
        bundle = get_cached_supervised_detector(supervised_path)
        return jsonify({
            "available": True,
            "supervised": supervised_metadata(bundle),
            "enabled": current_app.config.get("SUPERVISED_DETECTOR_ENABLED", False),
            'inference_metadata':_network_metadata(bundle,True),
            'selectable':True, 'default':current_app.config['NETWORK_DEFAULT_DETECTOR']=='supervised',
        })
    except SupervisedDetectorError as exc:
        return jsonify({
            "available": False,
            "code": exc.code,
            "message": str(exc),
            "enabled": current_app.config.get("SUPERVISED_DETECTOR_ENABLED", False),
        }), 200


def _readiness():
    try:
        load_baseline(current_app.config["MODEL_PATH"])
        baseline_status = {"status": "ready"}
    except BaselineError as exc:
        baseline_status = {"status": "unavailable", "code": exc.code}
    try:
        get_cached_supervised_detector(current_app.config['SUPERVISED_MODEL_PATH'])
        supervised_status = {'status':'ready'}
    except SupervisedDetectorError as exc:
        supervised_status = {'status':'unavailable','code':exc.code}

    attack_family_status = {"status": "unavailable"}
    af_path = current_app.config.get("ATTACK_FAMILY_MODEL_PATH")
    if af_path:
        try:
            load_attack_family_model(af_path)
            attack_family_status = {"status": "ready"}
        except AttackFamilyError as exc:
            attack_family_status = {"status": "unavailable", "code": exc.code}

    database_ready = check_connection()
    return {
        "ready": database_ready and (supervised_status if current_app.config['NETWORK_DEFAULT_DETECTOR']=='supervised' else baseline_status)['status'] == 'ready',
        "mongo": "connected" if database_ready else "unavailable",
        "network_baseline": baseline_status,
        'network_supervised':supervised_status,
        'default_detector':current_app.config['NETWORK_DEFAULT_DETECTOR'],
        "attack_family_model": attack_family_status,
    }


def _get_attack_family_bundle():
    model_path = current_app.config.get("ATTACK_FAMILY_MODEL_PATH")
    if not model_path:
        raise AttackFamilyError("ATTACK_FAMILY_MODEL_PATH is not configured", code="MODEL_NOT_CONFIGURED")
    return load_attack_family_model(model_path)


@api.route("/api/ready", methods=["GET"])
def readiness():
    components = _readiness()
    return jsonify(components), 200 if components["ready"] else 503


@api.route("/api/analyze", methods=["POST"])
def analyze():
    """Main analysis endpoint."""
    if _native_upload():
        return forensics_ingest()
    filepath, custody, error_response = _save_uploaded_file()
    if error_response:
        return error_response

    try:
        use_supervised = _selected_network_detector() == 'supervised'
        if use_supervised:
            thresh_arg = request.args.get("threshold") or request.form.get("threshold")
            try:
                thresh_val = float(thresh_arg) if thresh_arg is not None else None
            except ValueError:
                return _api_error("Invalid threshold parameter; must be float", 400, "INVALID_THRESHOLD")

            s_bundle, (df_clean, predictions, scores, meta) = _supervised_csv_inference(
                filepath, threshold_override=thresh_val
            )
            meta.update({**_network_metadata(s_bundle,True), 'active_threshold':meta['active_threshold']})
            results_df = pd.DataFrame(_scored_network_records(df_clean,predictions,scores,meta,True))

            top_results = results_df.head(100).to_dict(orient="records")
            summary = {
                "total_records": int(len(results_df)),
                "critical": int((results_df["priority"] == "CRITICAL").sum()),
                "high": int((results_df["priority"] == "HIGH").sum()),
                "medium": int((results_df["priority"] == "MEDIUM").sum()),
                "low": int((results_df["priority"] == "LOW").sum()),
            }

            response_payload = {
                "detector": "supervised_binary",
                "summary": summary,
                "artifacts": top_results,
                "evidence": custody,
                "supervised": supervised_metadata(s_bundle),
                "inference_metadata": meta,
                "preprocessing": meta["preprocessing"],
            }
        else:
            bundle, (df_clean, predictions, scores, preprocessing, drift) = _network_csv_inference(filepath)
            meta = {**_network_metadata(bundle),'timings':preprocessing['timings']}
            results_df = pd.DataFrame(_scored_network_records(df_clean,predictions,scores,meta))

            top_results = results_df.head(100).to_dict(orient="records")
            summary = {
                "total_records": int(len(results_df)),
                "critical": int((results_df["priority"] == "CRITICAL").sum()),
                "high": int((results_df["priority"] == "HIGH").sum()),
                "medium": int((results_df["priority"] == "MEDIUM").sum()),
                "low": int((results_df["priority"] == "LOW").sum()),
            }

            # Chain-of-custody digest is returned so the investigator can verify the
            # exact evidence file that produced these results (NIST FIPS 180-4).
            response_payload = {
                "detector": "anomaly_baseline",
                "summary": summary,
                "artifacts": top_results,
                "evidence": custody,
                "baseline": baseline_metadata(bundle),
                "preprocessing": preprocessing,
                "drift": drift,
                'inference_metadata':meta,
            }
            # Add metrics when a supported label column is available.
            y_true, label_column = _extract_binary_ground_truth(df_clean)
            if y_true is not None:
                response_payload["evaluation"] = {
                    "label_column": label_column,
                    "metrics": evaluate_predictions(y_true, predictions, scores),
                }

        # Persist analysis results to MongoDB if available
        summary.update(classified_attacks=int((predictions == (1 if use_supervised else -1)).sum()),
                       classified_benign=int((predictions == (0 if use_supervised else 1)).sum()))
        response_payload['timings'] = meta['timings']
        unified = screening.summarize(filepath, custody,
            'cse-cic-ids2018' if hasattr(g, 'external_dataset_report') else 'network_csv',
            results_df.to_dict(orient='records'), current_app.config, network=meta,
            parsing=_parsing_coverage({**meta, 'preprocessing':response_payload['preprocessing']}, len(results_df)),
            rule_seconds=g.rule_seconds)
        response_payload.update(unified)
        supplementary_iocs = unified['iocs']
        response_payload['iocs'] = supplementary_iocs
        response_payload["persisted"] = False
        if _intake_database_available():
            try:
                db = get_db()
                audit_meta = (
                    {"supervised": response_payload.get("supervised"), "preprocessing": response_payload.get("preprocessing"), 'inference_metadata':meta, 'network_summary':summary}
                    if use_supervised
                    else {"baseline": baseline_metadata(bundle), "preprocessing": preprocessing, "drift": drift, 'inference_metadata':meta, 'network_summary':summary}
                )
                # JSON responses stringify label-map keys; BSON requires the same.
                audit_meta = json.loads(json.dumps(audit_meta))
                audit_meta['screening_result'] = unified
                intake_id, stored = persist_intake(
                    db, results_df.to_dict(orient="records"), request.form.get("caseId"),
                    custody, "cse-cic-ids2018" if hasattr(g,'external_dataset_report') else "cicids2017", audit_meta,
                    iocs=supplementary_iocs)
                db.analysis_results.update_one({'_id':intake_id}, {'$setOnInsert':{"intake_id": intake_id, "created_at": now(),
                    "case_id": request.form.get("caseId"), "summary": summary,
                    "evidence_custody": custody, **audit_meta}}, upsert=True)
                response_payload.update(intake_id=intake_id, stored=stored)
                response_payload["persisted"] = True
            except HTTPException:
                raise
            except Exception:
                logger.error("Failed to persist analysis results")
                return _api_error("Analysis persistence was not confirmed.", 503, "PERSISTENCE_FAILED")

        # Phase 17: Conditionally attribute attack families and build triage signals
        try:
            af_bundle = _get_attack_family_bundle()
            attack_candidates_indices = [
                idx for idx, art in enumerate(top_results)
                if art.get("priority") in ("CRITICAL", "HIGH", "MEDIUM")
            ]
            if attack_candidates_indices:
                target_rows = df_clean.iloc[[top_results[i]["record_id"] for i in attack_candidates_indices]]
                attributions = attribute_attack_family(target_rows, af_bundle)
                for i, attr in zip(attack_candidates_indices, attributions):
                    top_results[i]["attack_family"] = attr

            high_risk_count = summary["critical"] + summary["high"]
            batch_binary_decision = "ATTACK" if summary['classified_attacks'] else "BENIGN"
            top_attr = top_results[0].get("attack_family") if (top_results and "attack_family" in top_results[0]) else None
            response_payload["triage"] = evaluate_triage_signals(
                binary_signal=build_binary_signal(
                    decision=batch_binary_decision,
                    score=float(max(scores)) if use_supervised else float(-min(scores)),
                    threshold=meta['active_threshold'] if use_supervised else 0.0,
                    detector_id=meta['model_id'],
                ),
                anomaly_signal=build_anomaly_signal(
                    is_anomaly=batch_binary_decision == "ATTACK",
                    normalized_score=float(top_results[0].get("anomaly_score", 0)) if top_results else 0.0,
                ),
                attack_family_signal=build_attack_family_signal(
                    attribution_result=top_attr,
                    binary_decision=batch_binary_decision,
                ),
            )
        except Exception as exc:
            logger.info("Attack family triage omitted during analyze: %s", exc)

        return jsonify(response_payload)
    except SupervisedDetectorError as exc:
        return _api_error(str(exc), 503 if exc.code == "SUPERVISED_MODEL_MISSING" else 400, exc.code)
    except BaselineError as exc:
        return _api_error(str(exc), 503, exc.code)
    except NetworkInputError as exc:
        return _api_error(str(exc), 400, exc.code)
    except DatabaseUnavailable:
        return _api_error("Case database became unavailable.", 503, "DB_UNAVAILABLE")
    except HTTPException:
        raise
    except Exception:
        logger.error("Analysis request failed")
        return _api_error("Analysis failed. Please check input data and try again.", 500, "ANALYSIS_FAILED")
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


@api.route("/api/model/attack-family", methods=["POST"])
def attribute_attack_family_endpoint():
    """Predict attack family for network flow records (file upload or JSON features)."""
    try:
        af_bundle = _get_attack_family_bundle()
    except AttackFamilyError as exc:
        return _api_error(str(exc), 503, exc.code)

    abstention_policy = None
    min_conf = request.args.get("min_confidence", type=float)
    min_margin = request.args.get("min_margin", type=float)
    if min_conf is not None or min_margin is not None:
        abstention_policy = {}
        if min_conf is not None:
            abstention_policy["min_confidence"] = min_conf
        if min_margin is not None:
            abstention_policy["min_margin"] = min_margin

    if "file" in request.files:
        filepath, custody, error_response = _save_uploaded_file()
        if error_response:
            return error_response
        try:
            df = read_network_csv(filepath)
            attributions = attribute_attack_family(df, af_bundle, abstention_policy=abstention_policy)
            return jsonify({
                "status": "success",
                "evidence": custody,
                "attributions": attributions,
                "model_metadata": af_bundle.get("evaluation_summary", {}),
            })
        except NetworkInputError as exc:
            return _api_error(str(exc), 400, exc.code)
        except AttackFamilyError as exc:
            return _api_error(str(exc), 400, exc.code)
        finally:
            if os.path.exists(filepath):
                os.remove(filepath)

    elif request.is_json:
        data = request.get_json(silent=True)
        if not data:
            return _api_error("Missing or malformed JSON body", 400, "INVALID_INPUT")

        if isinstance(data, dict) and "abstention_policy" in data and not abstention_policy:
            abstention_policy = data["abstention_policy"]

        records = (
            data.get("records")
            if isinstance(data, dict) and "records" in data
            else data.get("features")
            if isinstance(data, dict) and "features" in data
            else data
        )
        if isinstance(records, dict):
            records = [records]
        if not isinstance(records, list) or not records:
            return _api_error(
                "Request JSON must contain a list of feature records under 'records' or 'features'",
                400,
                "INVALID_INPUT",
            )

        try:
            attributions = attribute_attack_family(records, af_bundle, abstention_policy=abstention_policy)
            return jsonify({
                "status": "success",
                "attributions": attributions,
                "model_metadata": af_bundle.get("evaluation_summary", {}),
            })
        except (NetworkInputError, AttackFamilyError) as exc:
            return _api_error(str(exc), 400, getattr(exc, "code", "INVALID_INPUT"))

    return _api_error(
        "Provide a network CSV file upload or application/json features payload.",
        400,
        "MISSING_INPUT",
    )


@api.route("/api/triage/signals", methods=["POST"])
def triage_signals_endpoint():
    """Synthesize multi-signal triage assessment with explanations and deterministic recommendation."""
    data = request.get_json(silent=True) if request.is_json else {}
    if data is None:
        data = {}

    binary_sig = data.get("binary_detection")
    anomaly_sig = data.get("anomaly_detection")
    family_sig = data.get("attack_family")
    forensic_sig = data.get("forensic_evidence")
    quality_sig = data.get("data_quality")
    context = data.get("context")

    result = evaluate_triage_signals(
        binary_signal=binary_sig,
        anomaly_signal=anomaly_sig,
        attack_family_signal=family_sig,
        forensic_signal=forensic_sig,
        data_quality_signal=quality_sig,
        context=context,
    )
    return jsonify(result), 200


@api.route("/api/evaluate", methods=["POST"])
def evaluate_model():
    """
    Evaluate the fixed approved baseline on uploaded labeled network evidence.
    No train/test split or fitting is permitted in an upload handler.
    """
    filepath, custody, error_response = _save_uploaded_file()
    if error_response:
        return error_response

    try:
        supervised = _selected_network_detector() == 'supervised'
        if supervised:
            threshold = request.args.get('threshold') or request.form.get('threshold')
            try:
                threshold = float(threshold) if threshold is not None else None
            except ValueError:
                return _api_error('Invalid threshold parameter',400,'INVALID_THRESHOLD')
            bundle, (df_clean, binary, positive_scores, meta) = _supervised_csv_inference(filepath,threshold)
            predictions = np.where(binary==1,-1,1)
            scores = -positive_scores  # existing evaluator expects higher-normal scores
            preprocessing, drift = meta['preprocessing'], None
            meta.update({**_network_metadata(bundle,True),'active_threshold':meta['active_threshold']})
        else:
            bundle, (df_clean, predictions, scores, preprocessing, drift) = _network_csv_inference(filepath)
            meta = _network_metadata(bundle)
        y_true, label_column = _extract_binary_ground_truth(df_clean)
        if y_true is None:
            return _api_error(
                "No supported label column found.",
                400,
                "MISSING_LABEL_COLUMN",
            )

        return jsonify(
            {
                "status": "ok",
                "label_column": label_column,
                "evidence": custody,
                "records": {"total": len(df_clean), "train": 0, "test": len(df_clean)},
                "metrics": evaluate_predictions(y_true, predictions, scores),
                "evaluation_mode": "fixed_supervised" if supervised else "fixed_baseline",
                "baseline": None if supervised else baseline_metadata(bundle),
                'supervised':supervised_metadata(bundle) if supervised else None,
                'inference_metadata':meta,
                'evaluation_scope':'Uploaded labeled evidence; no held-out independence asserted, no fitting or threshold tuning',
                "preprocessing": preprocessing,
                "drift": drift,
            }
        )
    except SupervisedDetectorError as exc:
        return _api_error(str(exc),503 if exc.code=='SUPERVISED_MODEL_MISSING' else 400,exc.code)
    except BaselineError as exc:
        return _api_error(str(exc), 503, exc.code)
    except NetworkInputError as exc:
        return _api_error(str(exc), 400, exc.code)
    except Exception:
        logger.error("Evaluation request failed")
        return _api_error("Evaluation failed. Please verify your labeled dataset.", 500, "EVALUATION_FAILED")
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


# ---------------------------------------------------------------------------
# Ingestion & artifacts endpoints (NEW — Requirement #2)
# ---------------------------------------------------------------------------

@api.route("/api/ingest", methods=["POST"])
def ingest():
    """Parse a forensic source (log / registry / pcap / file listing), score the
    artifacts, and persist them. Form fields: `file` (required), `kind`
    (evtx|registry|pcap|file, optional — sniffed from extension otherwise),
    `caseId` (optional — links artifacts to a case and updates its counts)."""
    if _native_upload():
        return forensics_ingest()
    filepath, custody, error_response = _save_uploaded_file()
    if error_response:
        return error_response

    kind = (request.form.get("kind") or "").strip().lower() or None
    case_id = request.form.get("caseId")
    try:
        evidence_type = screening.identify(filepath, kind)
        if evidence_type in ('invalid', 'unsupported'):
            return _api_error('Unsupported or invalid evidence structure.', 400, 'UNSUPPORTED_FILE_TYPE')
        if evidence_type == 'network_csv':
            # Exported flows must use the verified CSV contract, not packet statistics.
            request.files['file'].stream.seek(0)
            return analyze()
        if custody['size_bytes'] > current_app.config.get('SCREENING_LIMITS', {}).get('max_parse_bytes', 16*1024*1024):
            return _api_error('Export/capture exceeds bounded parser byte limit.', 413, 'PARSER_BYTE_LIMIT')
        if kind is None:
            kind = evidence_type.replace('_export', '')
        try:
            max_records = current_app.config.get('SCREENING_LIMITS', {}).get('max_records', 100000)
            records, parsing = screening.parse_export(filepath, kind, max_records,
                timeout=current_app.config.get('SCREENING_LIMITS', {}).get('max_parser_seconds', 60))
        except TimeoutError as exc:
            return _api_error(str(exc), 422, 'PARSER_TIMEOUT')
        except (ParserError, ValueError) as exc:
            return _api_error(str(exc), 400, "PARSE_FAILED")

        if not records:
            return _api_error("No records were parsed from the upload.", 400, "EMPTY_INPUT")

        max_records = current_app.config.get('SCREENING_LIMITS', {}).get('max_records', 100000)
        # Packet-derived statistics are rule-only, never sent to unverified ML.
        rule_started = time.monotonic()
        scored = scorer.score_records(records[:max_records])
        rule_seconds = time.monotonic()-rule_started
        summary = {
            "total_records": len(scored),
            "critical": sum(1 for a in scored if a["priority"] == "CRITICAL"),
            "high": sum(1 for a in scored if a["priority"] == "HIGH"),
            "medium": sum(1 for a in scored if a["priority"] == "MEDIUM"),
            "low": sum(1 for a in scored if a["priority"] == "LOW"),
        }
        iocs, yara_status = _scan_evidence(filepath, custody)
        unified = screening.summarize(filepath, custody, evidence_type, scored, current_app.config,
            iocs=iocs, yara=yara_status, rule_seconds=rule_seconds, parsing=parsing)
        stored = 0
        intake_id = None
        if _intake_database_available():
            try:
                db = get_db()
                intake_id, stored = persist_intake(db, scored, case_id, custody,
                                                   kind or "auto", {'yara': yara_status,
                                                       'screening_result':unified}, iocs=iocs)
            except HTTPException:
                raise
            except Exception:
                logger.error("Failed to persist ingested artifacts")
                return _api_error("Artifact persistence was not confirmed.", 503, "PERSISTENCE_FAILED")

        return jsonify({
            "kind": kind or "auto",
            "summary": summary,
            "stored": stored,
            "persisted": intake_id is not None,
            "intake_id": intake_id,
            "iocs": iocs,
            "yara": yara_status,
            "artifacts": [
                {k: v for k, v in a.items()} for a in scored[:100]
            ],
            "evidence": custody,
            **unified,
        })
    except BaselineError as exc:
        return _api_error(str(exc), 503, exc.code)
    except NetworkInputError as exc:
        return _api_error(str(exc), 400, exc.code)
    except DatabaseUnavailable:
        return _api_error("Case database became unavailable.", 503, "DB_UNAVAILABLE")
    except HTTPException:
        raise
    except Exception:
        logger.error("Ingestion failed")
        return _api_error("Ingestion failed. Check the file format and kind.", 500, "INGEST_FAILED")
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


@api.route("/api/artifacts", methods=["GET"])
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


# ---------------------------------------------------------------------------
# Case endpoints (NEW — MongoDB-backed)
# ---------------------------------------------------------------------------


@api.route('/api/cases/<case_id>/artifacts/<artifact_id>/review', methods=['PUT'])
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
    db.cases.update_one({'id':case_id, 'findings.id':artifact_id}, {'$set':{'findings.$':view}})
    return jsonify({'finding':view, 'review_history':doc.get('review_history', [])})

@api.route("/api/cases", methods=["GET"])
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


@api.route("/api/cases/<case_id>", methods=["GET"])
def get_case(case_id):
    """Fetch a single case by ID."""
    if not check_connection():
        return _api_error("Database not available", 503, "DB_UNAVAILABLE")

    db = get_db()
    case = db.cases.find_one({"id": case_id})
    if not case or _is_demo_case(case):
        return _api_error(f"Case {case_id} not found", 404, "CASE_NOT_FOUND")

    case = current_findings(db, case)
    pending = list(db.ingestions.find({'case_id':case_id, 'recoverable':True,
        'status':{'$in':['processing','failed']}}, {'_id':0,'id':1,'status':1,'recovery':1}))
    result = _case_response(case)
    result['pendingIntakes'] = pending
    if pending:
        result['ingestionStatus'] = 'INCOMPLETE / RECOVERY REQUIRED'
    return jsonify(result)


@api.route("/api/cases", methods=["POST"])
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


@api.route("/api/cases/<case_id>", methods=["PUT"])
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
    return jsonify(_case_response(db.cases.find_one({"id": case_id})))


@api.route("/api/cases/<case_id>/notes", methods=["POST"])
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


@api.route("/api/activity", methods=["GET"])
def list_activity():
    limit, offset = pagination()
    query = linked_case_query("caseId", request.args.get("case_id"))
    db = get_db()
    return jsonify({"events": list(db.activity.find(query, {"_id": 0}).sort("at", -1).skip(offset).limit(limit)),
                    "total": db.activity.count_documents(query)})


@api.route("/api/ingestions", methods=["GET"])
def list_ingestions():
    limit, offset = pagination()
    query = linked_case_query("case_id", request.args.get("case_id"))
    db = get_db()
    return jsonify({"ingestions": list(db.ingestions.find(query, {"_id": 0}).sort("created_at", -1).skip(offset).limit(limit)),
                    "total": db.ingestions.count_documents(query)})


# ---------------------------------------------------------------------------
# Dashboard endpoint (NEW — MongoDB-backed)
# ---------------------------------------------------------------------------

@api.route("/api/dashboard", methods=["GET"])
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


# ---------------------------------------------------------------------------
# Report endpoints (NEW — ReportLab PDF generation)
# ---------------------------------------------------------------------------

@api.route("/api/report", methods=["POST"])
def generate_report_post():
    """Generate a PDF report for a case (POST with JSON body)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("caseId"), str) or not data["caseId"]:
        return _api_error(
            "Request body must include 'caseId'",
            400,
            "MISSING_CASE_ID",
        )

    case_id = data["caseId"]
    return _generate_and_serve_report(case_id)


@api.route("/api/report/<case_id>", methods=["GET"])
def generate_report_get(case_id):
    """Generate and download a PDF report for a case (GET for direct download)."""
    return _generate_and_serve_report(case_id)


def _generate_and_serve_report(case_id):
    """Shared logic for both POST and GET report endpoints."""
    if not check_connection():
        return _api_error("Database not available", 503, "DB_UNAVAILABLE")

    db = get_db()
    case = db.cases.find_one({"id": case_id})
    if not case or _is_demo_case(case):
        return _api_error(f"Case {case_id} not found", 404, "CASE_NOT_FOUND")

    if db.ingestions.count_documents({'case_id':case_id,'recoverable':True,
                                      'status':{'$in':['processing','failed']}}):
        return _api_error('An intake is incomplete. Resume/reconcile it before generating a report.', 409, 'INTAKE_INCOMPLETE')
    case_record = _clean_mongo_doc(current_findings(db, case))
    case_record['event_report'] = event_report_context(db, case_id)
    latest = db.cases.find_one({'id':case_id}, {'scoredAt':1})
    if (not latest or latest.get('scoredAt') != case.get('scoredAt') or
            db.ingestions.count_documents({'case_id':case_id,'recoverable':True,'status':{'$in':['processing','failed']}}) or
            db.analysis_revisions.count_documents({'case_id':case_id,'status':{'$in':['processing','failed']}})):
        return _api_error('Case analysis changed or is incomplete; finish recovery and generate a new report.', 409, 'CASE_ANALYSIS_CHANGED')

    try:
        pdf_bytes = generate_case_report(case_record)
    except Exception:
        logger.error("Report generation failed for case %s", case_id)
        return _api_error(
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
        return _api_error("Report history could not be saved.", 503, "PERSISTENCE_FAILED")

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


@api.route('/api/reports/<case_id>/<report_id>', methods=['GET'])
def archived_report(case_id, report_id):
    if not check_connection():
        return _api_error('Database not available', 503, 'DB_UNAVAILABLE')
    db = get_db()
    if not db.cases.find_one({**LIVE_CASES, 'id':case_id}, {'_id':1}):
        return _api_error('Case not found', 404, 'CASE_NOT_FOUND')
    report = db.reports.find_one({'case_id':case_id, 'id':report_id})
    if not report or not report.get('pdf_archive'):
        return _api_error('This historical report was not archived.', 410, 'REPORT_NOT_ARCHIVED')
    from backend.archive import verified_path
    try:
        path = verified_path(report['pdf_archive'])
    except ValueError as exc:
        return _api_error(str(exc), 409, 'ARCHIVE_INTEGRITY_FAILED')
    return send_file(path, mimetype='application/pdf', as_attachment=True,
                     download_name=f'{report_id}.pdf', conditional=False)


@api.route('/api/cases/<case_id>/evidence/<intake_id>/original', methods=['GET'])
def original_evidence(case_id, intake_id):
    if not check_connection():
        return _api_error('Database not available', 503, 'DB_UNAVAILABLE')
    case = get_db().cases.find_one({**LIVE_CASES, 'id':case_id})
    if not case:
        return _api_error('Case not found', 404, 'CASE_NOT_FOUND')
    source = next((s for s in case.get('evidence', {}).get('sources', []) if s['id'] == intake_id), None)
    if not source or not source.get('archive'):
        return _api_error('Original not retained; provide the external hash-matching evidence.', 410, 'ORIGINAL_NOT_RETAINED')
    from backend.archive import verified_path
    try:
        path = verified_path(source['archive'])
    except ValueError as exc:
        return _api_error(str(exc), 409, 'ARCHIVE_INTEGRITY_FAILED')
    return send_file(path, mimetype='application/octet-stream', as_attachment=True,
                     download_name=secure_filename(source.get('label')) or 'evidence.bin', conditional=False)


@api.route("/api/reports/<case_id>", methods=["GET"])
def list_reports(case_id):
    """List previously generated reports for a case."""
    if not check_connection():
        return _api_error("Database not available", 503, "DB_UNAVAILABLE")

    db = get_db()
    if not db.cases.find_one({**LIVE_CASES, "id": case_id}, {"_id": 1}):
        return _api_error("Case not found", 404, "CASE_NOT_FOUND")
    reports = list(
        db.reports.find({"case_id": case_id}, {"_id": 0})
        .sort("generated_at", -1)
        .limit(20)
    )
    return jsonify({"reports": reports})


# ---------------------------------------------------------------------------
# Triage endpoint (NEW — serves triage summaries per case)
# ---------------------------------------------------------------------------

@api.route("/api/triage/<case_id>", methods=["GET"])
def get_triage_summary(case_id):
    """Return the triage summary for a case, or null if not yet scored."""
    if not check_connection():
        return _api_error("Database not available", 503, "DB_UNAVAILABLE")
    case = get_db().cases.find_one({"id": case_id})
    if not case or _is_demo_case(case):
        return _api_error("Case not found", 404, "CASE_NOT_FOUND")
    return jsonify(triage(case))


# ---------------------------------------------------------------------------
# PART C — forensic artifact ingestion (EVTX / registry / disk image / YARA IOC)
# ---------------------------------------------------------------------------

# Map file extension -> (parser callable, human artifact label). Registry hives
# are extension-less on disk (SYSTEM, NTUSER.DAT); ".dat"/".hiv" cover exports.
_DISK_EXTS = {".dd", ".raw", ".img", ".e01", ".001"}
_REGISTRY_EXTS = {".dat", ".hiv", ".hive", ".reg"}


def _dispatch_forensic_parser(filepath, ext):
    """Return (kind, DataFrame) for a supported forensic file, or (None, None)."""
    if ext == ".evtx":
        return "evtx", evtx_parser.parse_evtx(filepath)
    if ext in _REGISTRY_EXTS:
        return "registry", registry_parser.parse_registry_hive(filepath)
    if ext in _DISK_EXTS:
        return "disk_image", disk_image.ingest_disk_image(filepath)
    return None, None


@api.route('/api/forensics/rules', methods=['GET'])
def configured_rule_inventory():
    if not yara_scanner.AVAILABLE:
        return _api_error(yara_scanner.UNAVAILABLE_REASON, 503, 'YARA_UNAVAILABLE')
    try:
        inventory = yara_scanner.inventory(current_app.config.get('YARA_RULES_DIR') or yara_scanner.DEFAULT_RULES_DIR)
    except Exception:
        return _api_error('Configured YARA rules could not compile; inspect scanner diagnostics.', 503, 'YARA_RULES_INVALID')
    from ml.risk_scorer import RULES
    return jsonify({'yara':inventory, 'yara_enabled':current_app.config.get('SCREENING_YARA_ENABLED',True),
                    'forensic_heuristics':RULES, 'heuristic_source':'ml/risk_scorer.py'})


@api.route("/api/forensics/capabilities", methods=["GET"])
def forensics_capabilities():
    """Report which optional forensic parsers/providers are available on this host.

    The frontend uses this to enable/disable ingestion options rather than letting
    an upload fail on a missing native dependency.
    """
    import importlib.util
    pcap_available = bool(importlib.util.find_spec('scapy'))
    return jsonify({
        "pcap": {"available": pcap_available,
                 "reason": "" if pcap_available else "Install scapy for offline PCAP reading; exported flow CSVs remain supported."},
        "limits": {"max_upload_bytes": current_app.config['MAX_CONTENT_LENGTH'],
                   **current_app.config['SCREENING_LIMITS']},
        "evtx": {"available": evtx_parser.AVAILABLE, "reason": evtx_parser.UNAVAILABLE_REASON},
        "registry": {"available": registry_parser.AVAILABLE, "reason": registry_parser.UNAVAILABLE_REASON},
        "yara": {"available": yara_scanner.AVAILABLE and current_app.config.get('SCREENING_YARA_ENABLED', True),
                 "reason": yara_scanner.UNAVAILABLE_REASON or (None if current_app.config.get('SCREENING_YARA_ENABLED', True) else 'Disabled by deployment configuration')},
        "disk_image": {"available": disk_image.AVAILABLE, "reason": disk_image.UNAVAILABLE_REASON},
        "pe_malware_ml": disk_image.pe_malware_detector.get_model_metadata(
            (current_app.config.get('PE_ML_OPTIONS') or {}).get('model_path')),
        "threat_intel": threat_intel.providers_available(),
    })


@api.route("/api/forensics/ingest", methods=["POST"])
def forensics_ingest():
    """Ingest a non-network forensic artifact (EVTX / registry hive / disk image).

    Hashes the evidence on intake (chain of custody, NIST FIPS 180-4), parses it
    into normalized records, scores those records with the rule engine, and runs
    YARA over the raw file to surface IOCs. The heavy ML anomaly detector is only
    meaningful for numeric network flows, so parsed host artifacts are scored by
    the domain rules (see ml/risk_scorer.py) which already model system_log / file
    / registry artifact types.
    """
    backend_started = time.monotonic()
    filepath, custody, error_response = _save_uploaded_file()
    if error_response:
        return error_response

    ext = os.path.splitext(custody["original_filename"])[1].lower()
    try:
        evidence_type = screening.identify(filepath)
        disk_scan = None
        parsing = None
        try:
            if evidence_type == 'disk_image':
                disk_scan = screening.scan_disk_image(filepath,
                    limits=disk_image.ScanLimits(**current_app.config.get('DISK_SCAN_LIMITS', {})),
                    rules_dir=current_app.config.get('YARA_RULES_DIR'),
                    pe_options=current_app.config.get('PE_ML_OPTIONS'),
                    yara_enabled=current_app.config.get('SCREENING_YARA_ENABLED', True))
                for artifact in disk_scan['findings']:
                    artifact['evidence_sha256'] = custody['sha256']
                    artifact['evidence_source'] = custody['original_filename']
                kind, df = 'disk_image', pd.DataFrame(disk_scan['findings'])
            elif evidence_type == 'pe':
                maximum = min(2*1024*1024, current_app.config.get('SCREENING_LIMITS', {}).get('max_pe_bytes', 2*1024*1024))
                iocs, yara_status = _scan_evidence(filepath, custody)
                if custody['size_bytes'] > maximum:
                    pe = {'status':'SKIPPED_TOO_LARGE', 'reason':'Standalone PE byte limit exceeded'}
                else:
                    from ml.pe_malware_detector import predict_file
                    with open(filepath, 'rb') as source:
                        pe = predict_file(source.read(maximum+1), **current_app.config.get('PE_ML_OPTIONS', {}))
                kind = 'pe'
                df = pd.DataFrame([{'artifact_type':'file', 'FileName':custody['original_filename'],
                    'FilePath':custody['original_filename'], 'FileSizeBytes':custody['size_bytes'],
                    'sha256':custody['sha256'], 'evidence_sha256':custody['sha256'],
                    'yara_matches':iocs, 'pe_ml':pe,
                    'scan_status':'MATCHED' if iocs else 'SCANNED_NO_MATCH' if yara_status['status']=='COMPLETED' else yara_status['status']}])
            elif evidence_type in ('evtx', 'registry'):
                maximum = current_app.config.get('SCREENING_LIMITS', {}).get('max_parse_bytes', 16*1024*1024)
                if custody['size_bytes'] > maximum:
                    return _api_error(
                        f"Native {evidence_type.upper()} parser maximum is {maximum} bytes "
                        f"({maximum / 1024**2:g} MiB); file is {custody['size_bytes']} bytes. "
                        "This is separate from the HTTP upload limit. No records were parsed. "
                        "Export a smaller time range to a new file; preserve the original evidence.",
                        413, 'PARSER_BYTE_LIMIT')
                limit = current_app.config.get('SCREENING_LIMITS', {}).get('max_records', 100000)
                parser = evtx_parser if evidence_type == 'evtx' else registry_parser
                if not parser.AVAILABLE:
                    raise RuntimeError(parser.UNAVAILABLE_REASON)
                native_rows, parsing = screening.parse_export(filepath, 'native_'+evidence_type, limit,
                    timeout=current_app.config.get('SCREENING_LIMITS', {}).get('max_parser_seconds', 60))
                df = pd.DataFrame(native_rows)
                kind = evidence_type
            elif evidence_type == 'registry_export':
                if custody['size_bytes'] > current_app.config.get('SCREENING_LIMITS', {}).get('max_parse_bytes', 16*1024*1024):
                    return _api_error('Registry export exceeds bounded parser byte limit.', 413, 'PARSER_BYTE_LIMIT')
                limit = current_app.config.get('SCREENING_LIMITS', {}).get('max_records', 100000)
                native_rows, parsing = screening.parse_export(filepath, 'registry', limit,
                    timeout=current_app.config.get('SCREENING_LIMITS', {}).get('max_parser_seconds', 60))
                kind, df = 'registry', pd.DataFrame(native_rows)
            else:
                kind, df = None, None
        except ValueError as exc:
            return _api_error(str(exc), 400, 'INVALID_DISK_IMAGE' if evidence_type == 'disk_image' else 'INVALID_EVIDENCE')
        except RuntimeError as exc:
            # Parser's optional dependency is unavailable on this host.
            return _api_error(str(exc), 503, "PARSER_UNAVAILABLE")
        except TimeoutError as exc:
            return _api_error(str(exc), 422, 'PARSER_TIMEOUT')

        if kind is None:
            return _api_error(
                f"Unsupported forensic file type '{ext}'. Supported: .evtx, "
                "registry hive (.dat/.hiv/.reg), disk image (.dd/.raw/.img/.e01).",
                400, "UNSUPPORTED_FILE_TYPE",
            )

        records = disk_scan['findings'][:500] if disk_scan is not None else json.loads(df.head(500).to_json(orient="records"))

        if df.empty and disk_scan is None:
            return _api_error("No records were parsed from the evidence.", 400, "EMPTY_INPUT")
        rule_started = time.monotonic()
        all_scored = scorer.score_records(disk_scan['findings'] if disk_scan is not None else json.loads(df.to_json(orient="records")),
            pe_malicious_floor=current_app.config.get('PE_MALICIOUS_RISK_FLOOR', 50))
        rule_seconds = time.monotonic()-rule_started
        scored = [row for row in all_scored if row.get("matched_rules") != "None" or
                  ((row.get('pe_ml') or {}).get('status') == 'CLASSIFIED' and row['pe_ml'].get('prediction') == 'malicious')]

        # IOC surfacing: YARA-scan the raw evidence file if the engine is present.
        if disk_scan is not None:
            iocs = [dict(hit, evidence_sha256=custody['sha256'])
                    for row in disk_scan['findings'] for hit in row['yara_matches']]
            yara_status = {'status': disk_scan['yara_status'], 'ruleset_id': disk_scan['ruleset_id']}
        elif evidence_type != 'pe':
            iocs, yara_status = _scan_evidence(filepath, custody)

        unified = screening.summarize(filepath, custody, evidence_type, all_scored,
            current_app.config, disk=disk_scan, parsing=parsing, iocs=iocs,
            yara=yara_status if disk_scan is None else None, rule_seconds=rule_seconds)

        # Optional threat-intel enrichment on the evidence file hash (no-op w/o keys).
        intel = threat_intel.check_indicator(custody["sha256"], kind="hash")

        response_payload = {
            "kind": kind,
            "record_count": int(len(df)),
            "columns": list(df.columns),
            "records": records,
            "flagged_artifacts": scored[:100],
            "iocs": iocs,
            "yara": yara_status,
            "threat_intel": intel,
            "evidence": custody,
            **unified,
        }

        response_payload["custody_persisted"] = False
        if disk_scan is not None:
            disk_scan['timings']['backend_analysis_seconds'] = round(time.monotonic() - backend_started, 6)
            disk_scan['evidence_sha256'] = custody['sha256']
            disk_scan['findings'] = all_scored
            response_payload['disk_scan'] = disk_scan
        response_payload["persisted"] = False
        if _intake_database_available():
            # Preserve source fields and rule scores for every parsed record.
            intake_id, stored = persist_intake(get_db(), all_scored,
                request.form.get("caseId"), custody, kind,
                {"threat_intel": intel, "yara": yara_status,
                 'screening_result':unified,
                 **({'disk_scan': {k: v for k, v in disk_scan.items() if k != 'findings'}} if disk_scan else {})}, iocs=iocs)
            response_payload.update(persisted=True, stored=stored, intake_id=intake_id,
                                    custody_persisted=bool(request.form.get("caseId")))

        return jsonify(response_payload)
    except DatabaseUnavailable:
        return _api_error("Case database became unavailable.", 503, "DB_UNAVAILABLE")
    except HTTPException:
        raise
    except Exception:
        logger.error("Forensic ingestion failed")
        return _api_error("Forensic ingestion failed. Check the file and try again.", 500, "INGEST_FAILED")
    finally:
        if os.path.exists(filepath):
            os.remove(filepath)


def create_app(config=None):
    """Build an application without network access, schema writes or demo seeding."""
    application = Flask(__name__)
    application.config.update(load_config(config))
    CORS(application, origins=application.config["CORS_ORIGINS"])
    application.register_blueprint(api)

    @application.after_request
    def describe_intake_reuse(response):
        if getattr(g, 'intake_reused', False) and response.is_json and response.status_code < 300:
            data = response.get_json()
            data['intake_reused'] = True
            data['intake_message'] = 'Existing complete intake reused; no new artifacts or custody entries created.'
            response.set_data(application.json.dumps(data))
        return response

    @application.before_request
    def protect_api():
        # One policy also covers routes added later. Health checks expose no case data.
        if request.path.startswith("/api/") and request.path not in {
            "/api/health", "/api/ready", "/api/forensics/capabilities"
        } and request.method != "OPTIONS":
            token = current_app.config["API_TOKEN"]
            if token and not hmac.compare_digest(_request_token().encode(), token.encode()):
                return _api_error("Missing or invalid API token.", 401, "UNAUTHORIZED")
        if request.path in {"/api/analyze", "/api/ingest", "/api/forensics/ingest"} and request.method == "POST":
            case_id = request.form.get("caseId")
            if case_id:
                if not check_connection():
                    return _api_error("Case intake requires an available database.", 503, "DB_UNAVAILABLE")
                if not get_db().cases.find_one({**LIVE_CASES, "id": case_id}, {"_id": 1}):
                    return _api_error("Case not found.", 404, "CASE_NOT_FOUND")

    @application.errorhandler(PyMongoError)
    @application.errorhandler(DatabaseUnavailable)
    def database_error(error):
        logger.warning("Database operation failed (%s)", type(error).__name__)
        return _api_error("Database unavailable; the operation was not confirmed.", 503, "DB_UNAVAILABLE")

    @application.errorhandler(HTTPException)
    def http_error(error):
        return _api_error(error.description, error.code, f"HTTP_{error.code}")

    @application.errorhandler(Exception)
    def unexpected_error(error):
        logger.error("Request failed (%s)", type(error).__name__)
        return _api_error("Request failed. Check server diagnostics.", 500, "INTERNAL_ERROR")

    @application.cli.command("check-config")
    def check_config_command():
        """Validate configuration without connecting to services or printing secrets."""
        import click
        click.echo(f"Configuration valid: environment={application.config['APP_ENV']}, "
                   f"database={application.config['DB_MODE']}, "
                   f"auth={'enabled' if application.config['API_TOKEN'] else 'disabled'}")

    @application.cli.command("init-db")
    def init_database_command():
        """Explicitly create indexes; never insert sample investigations."""
        import click
        try:
            init_db()
            click.echo("Database indexes initialized.")
        except (PyMongoError, DatabaseUnavailable):
            raise click.ClickException("Database unavailable; check configuration and service.") from None
        finally:
            close_db(application)

    @application.cli.command('recover-intake')
    @__import__('click').argument('intake_id')
    def recover_intake_command(intake_id):
        """Unlock a crashed local intake, only after its owning process has exited."""
        import click
        import socket
        db = get_db()
        doc = db.ingestions.find_one({'id':intake_id, 'recoverable':True})
        if not doc or doc.get('worker_host') != socket.gethostname():
            raise click.ClickException('No stalled intake owned by this host.')
        pid = doc.get('worker_pid')
        if type(pid) is not int or pid <= 0:
            raise click.ClickException('Owning process identity unavailable; manual reconciliation required.')
        if os.name == 'nt':
            import ctypes
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.restype = ctypes.c_void_p
            handle = kernel.OpenProcess(0x1000, False, pid)
            if handle:
                kernel.CloseHandle(ctypes.c_void_p(handle))
                raise click.ClickException('Owning process still exists; stop it before recovering this intake.')
            if ctypes.get_last_error() != 87:  # invalid PID; access denied is not proof of death
                raise click.ClickException('Cannot verify that owning process has exited.')
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                pass
            except PermissionError:
                raise click.ClickException('Cannot verify owning process.') from None
            else:
                raise click.ClickException('Owning process still exists; stop it before recovering this intake.')
        if doc['status'] == 'processing':
            db.ingestions.update_one({'_id':doc['_id'], 'status':'processing', 'worker_pid':pid},
                {'$set':{'status':'failed','recovered_at':now(),
                     'recovery':'Retry the same evidence/request key to resume without duplicates.'}})
        db.intake_locks.delete_one({'intake_id':intake_id, 'worker_pid':pid})
        click.echo('Stalled intake unlocked. Retry the same file/request key; existing records retain their IDs.')

    return application


# Keep the existing WSGI entry point and imports compatible; construction is inert.
app = create_app()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    logger.info("Starting Cyber Triage: environment=%s, database=%s, auth=%s",
                app.config["APP_ENV"], app.config["DB_MODE"], bool(app.config["API_TOKEN"]))
    try:
        app.run(host="127.0.0.1", port=5001, debug=app.config["DEBUG"])
    finally:
        close_db(app)
