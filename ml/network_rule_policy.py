"""Frozen, model-bound network heuristic policy; no fitting during uploads."""
import hashlib
import json
from pathlib import Path


POLICY_PATH = Path(__file__).parent / 'policies' / 'network_rule_policy_v1.json'


def policy_for(metadata):
    # Formula: benign-training-range network rules | Ref: project policy | see FORMULAS.md#benign-training-range-network-rules
    if metadata.get('detector_type') != 'anomaly_baseline' or 'external_dataset' in metadata:
        return None
    payload = POLICY_PATH.read_bytes()
    policy = json.loads(payload)
    if (metadata.get('model_id') != policy['model_id'] or
            metadata.get('model_artifact_sha256') != policy['baseline_model_sha256']):
        return None
    if not policy['deployment_eligible'] or not policy['selected']['gate']:
        raise ValueError('Network heuristic policy did not pass its validation gates')
    return {'id':'benign-training-range-v1', 'sha256':hashlib.sha256(payload).hexdigest(),
            'thresholds':policy['selected']['thresholds'],
            'scope':'Approved CICIDS2017 IF bundle only; no external-generalization claim',
            'interpretation':'Indicators outside the observed benign-training range. No matched rules is a valid result; this policy adds no demonstrated Top-K benefit over IF alone.'}
