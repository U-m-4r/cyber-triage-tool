"""Model availability, inference helpers and evaluation endpoints."""
import hashlib
import json
import logging
import os
import time
from pathlib import Path

import numpy as np
from flask import Blueprint, current_app, g, jsonify, request

from backend import screening
from backend.routes.shared import _api_error, _save_uploaded_file
from evaluation.evaluate import evaluate_predictions, extract_binary_ground_truth
from ml.attack_family import AttackFamilyError, attribute_attack_family, load_attack_family_model
from ml.baseline import BaselineError, baseline_metadata, infer_network, load_baseline
from ml.preprocessor import NETWORK_FEATURES, NetworkInputError, read_network_csv
from ml.risk_scorer import RiskScorer
from ml.supervised_detector import (
    SupervisedDetectorError, infer_supervised_network, load_supervised_detector, supervised_metadata,
)
from ml.triage_engine import evaluate_triage_signals


logger = logging.getLogger(__name__)
scorer = RiskScorer()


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


def get_cached_supervised_detector(path):
    # Keep the public helper name for compatibility; load the current file on each
    # request so replacement/removal cannot serve a stale artifact.
    return load_supervised_detector(path)


def _get_attack_family_bundle():
    model_path = current_app.config.get("ATTACK_FAMILY_MODEL_PATH")
    if not model_path:
        raise AttackFamilyError("ATTACK_FAMILY_MODEL_PATH is not configured", code="MODEL_NOT_CONFIGURED")
    return load_attack_family_model(model_path)


def create_models_blueprint(*, check_connection):
    blueprint = Blueprint("models", __name__)

    @blueprint.route('/api/evaluations', methods=['GET'])
    def saved_evaluations():
        from backend.evaluation_results import catalog
        return jsonify(catalog())


    @blueprint.route('/api/evaluations/<key>', methods=['GET'])
    def saved_evaluation_source(key):
        from backend.evaluation_results import SOURCES, read_source
        if key not in SOURCES:
            return jsonify({'status':'VERIFICATION DATA UNAVAILABLE'}),404
        try:
            data,provenance=read_source(key)
            return jsonify({'source':data,'provenance':provenance})
        except (OSError,ValueError,KeyError):
            return jsonify({'status':'VERIFICATION DATA UNAVAILABLE'}),503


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


    @blueprint.route("/api/health", methods=["GET"])
    def health():
        """Liveness stays 200; readiness and component state are explicit."""
        components = _readiness()
        return jsonify({"status": "ok", "service": "cyber-triage-backend", "max_upload_bytes": current_app.config["MAX_CONTENT_LENGTH"], **components})


    @blueprint.route("/api/session", methods=["GET"])
    def session_status():
        return jsonify({"authenticated": True,
                        "authMode": "shared-token" if current_app.config["API_TOKEN"] else "development",
                        "identityScope": "shared workspace; investigator labels are not authenticated identities"})


    @blueprint.route("/api/model", methods=["GET"])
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


    @blueprint.route("/api/model/supervised", methods=["GET"])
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


    @blueprint.route("/api/ready", methods=["GET"])
    def readiness():
        components = _readiness()
        return jsonify(components), 200 if components["ready"] else 503


    @blueprint.route("/api/model/attack-family", methods=["POST"])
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


    @blueprint.route("/api/triage/signals", methods=["POST"])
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


    @blueprint.route("/api/evaluate", methods=["POST"])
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

    return blueprint
