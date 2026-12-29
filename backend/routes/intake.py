"""Native evidence and network CSV intake, custody and ingestion history."""
import json
import logging
import os
import time
from pathlib import Path

import pandas as pd
from flask import Blueprint, current_app, g, jsonify, request, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from backend import screening, yara_management
from backend.db import DatabaseUnavailable
from backend.integration import LIVE_CASES, linked_case_query, now, pagination
from backend.routes.models import (
    _extract_binary_ground_truth, _get_attack_family_bundle, _network_csv_inference,
    _network_metadata, _scored_network_records, _selected_network_detector,
    _supervised_csv_inference, scorer,
)
from backend.routes.shared import _api_error, _save_uploaded_file
from evaluation.evaluate import evaluate_predictions
from forensics import disk_image, evtx_parser, registry_parser, threat_intel, yara_scanner
from ml import pe_malware_detector
from ml.attack_family import attribute_attack_family
from ml.baseline import BaselineError, baseline_metadata
from ml.ingestion import ParserError
from ml.preprocessor import NetworkInputError
from ml.supervised_detector import SupervisedDetectorError, supervised_metadata
from ml.triage_engine import build_anomaly_signal, build_attack_family_signal, build_binary_signal, evaluate_triage_signals


logger = logging.getLogger(__name__)
_DISK_EXTS = {".dd", ".raw", ".img", ".e01", ".001"}


def _scan_evidence(filepath, custody):
    return screening.raw_yara(filepath, custody, current_app.config)


def _pe_screening_options():
    options = current_app.config.get('PE_ML_OPTIONS') or {}
    ceiling = pe_malware_detector.DEFAULT_MAX_BYTES
    screening_limit = current_app.config['SCREENING_LIMITS'].get('max_pe_bytes', ceiling)
    return {**options, 'max_bytes': min(ceiling, screening_limit, options.get('max_bytes', ceiling))}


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


def create_intake_blueprint(*, check_connection, get_db, persist_intake):
    blueprint = Blueprint("intake", __name__)

    def _intake_database_available():
        available = check_connection()
        if not available and request.form.get("caseId"):
            raise DatabaseUnavailable("Case database became unavailable during processing.")
        return available


    @blueprint.route("/api/analyze", methods=["POST"])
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


    @blueprint.route("/api/ingest", methods=["POST"])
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


    @blueprint.route("/api/ingestions", methods=["GET"])
    def list_ingestions():
        limit, offset = pagination()
        query = linked_case_query("case_id", request.args.get("case_id"))
        db = get_db()
        return jsonify({"ingestions": list(db.ingestions.find(query, {"_id": 0}).sort("created_at", -1).skip(offset).limit(limit)),
                        "total": db.ingestions.count_documents(query)})


    @blueprint.route('/api/cases/<case_id>/evidence/<intake_id>/original', methods=['GET'])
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


    @blueprint.route('/api/forensics/rules', methods=['GET', 'POST'])
    def configured_rule_inventory():
        if not yara_scanner.AVAILABLE:
            return _api_error(yara_scanner.UNAVAILABLE_REASON, 503, 'YARA_UNAVAILABLE')
        directory = current_app.config.get('YARA_RULES_DIR') or yara_scanner.DEFAULT_RULES_DIR
        try:
            if request.method == 'POST':
                if current_app.config['DB_MODE'] != 'mongo':
                    return _api_error('Rule changes require MongoDB.', 503, 'DATABASE_UNAVAILABLE')
                payload = request.get_json(silent=True)
                if not isinstance(payload, dict):
                    return _api_error('Expected a JSON object.', 400, 'INVALID_RULE')
                inventory = yara_management.save(directory, get_db(), payload)
            else:
                inventory = yara_management.catalog(directory, yara_management.load_state(directory))
        except yara_management.StaleRules:
            return _api_error('Rules changed elsewhere. Reload the list before saving.', 409, 'STALE_RULES')
        except ValueError as exc:
            return _api_error(str(exc), 400, 'INVALID_RULE')
        except Exception:
            return _api_error('Configured YARA rules could not compile; inspect scanner diagnostics.', 503, 'YARA_RULES_INVALID')
        from ml.risk_scorer import RULES
        return jsonify({'yara':inventory, 'yara_enabled':current_app.config.get('SCREENING_YARA_ENABLED',True),
                        'forensic_heuristics':RULES, 'heuristic_source':'ml/risk_scorer.py'})


    @blueprint.route("/api/forensics/capabilities", methods=["GET"])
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
                       **current_app.config['SCREENING_LIMITS'],
                       "max_pe_bytes": _pe_screening_options()['max_bytes']},
            "evtx": {"available": evtx_parser.AVAILABLE, "reason": evtx_parser.UNAVAILABLE_REASON},
            "registry": {"available": registry_parser.AVAILABLE, "reason": registry_parser.UNAVAILABLE_REASON},
            "yara": {"available": yara_scanner.AVAILABLE and current_app.config.get('SCREENING_YARA_ENABLED', True),
                     "reason": yara_scanner.UNAVAILABLE_REASON or (None if current_app.config.get('SCREENING_YARA_ENABLED', True) else 'Disabled by deployment configuration')},
            "disk_image": {"available": disk_image.AVAILABLE, "reason": disk_image.UNAVAILABLE_REASON},
            "pe_malware_ml": pe_malware_detector.get_model_metadata(
                (current_app.config.get('PE_ML_OPTIONS') or {}).get('model_path')),
            "threat_intel": threat_intel.providers_available(),
        })


    @blueprint.route("/api/forensics/ingest", methods=["POST"])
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
                        pe_options=_pe_screening_options(),
                        yara_enabled=current_app.config.get('SCREENING_YARA_ENABLED', True))
                    for artifact in disk_scan['findings']:
                        artifact['evidence_sha256'] = custody['sha256']
                        artifact['evidence_source'] = custody['original_filename']
                    kind, df = 'disk_image', pd.DataFrame(disk_scan['findings'])
                elif evidence_type == 'pe':
                    pe_options = _pe_screening_options()
                    maximum = pe_options['max_bytes']
                    iocs, yara_status = _scan_evidence(filepath, custody)
                    if custody['size_bytes'] > maximum:
                        pe = {'status':'SKIPPED_TOO_LARGE', 'reason':'Standalone PE byte limit exceeded'}
                    else:
                        with open(filepath, 'rb') as source:
                            pe = pe_malware_detector.predict_file(source.read(maximum+1), **pe_options)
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

    return blueprint
