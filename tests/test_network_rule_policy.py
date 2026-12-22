import json
import numpy as np
import pandas as pd
import pytest

from ml.network_rule_policy import policy_for, POLICY_PATH
from ml.risk_scorer import RiskScorer
from scripts.calibrate_network_rules import rule_values


def approved_metadata():
    policy = json.loads(POLICY_PATH.read_text())
    return {'detector_type':'anomaly_baseline', 'model_id':policy['model_id'],
            'model_artifact_sha256':policy['baseline_model_sha256']}


def test_policy_is_bound_to_frozen_model_and_excludes_external_sources():
    metadata = approved_metadata()
    assert policy_for(metadata)['id'] == 'benign-training-range-v1'
    assert policy_for({**metadata, 'model_artifact_sha256':'wrong'}) is None
    assert policy_for({**metadata, 'external_dataset':{'compatibility':'conditional'}}) is None
    assert policy_for({**metadata, 'detector_type':'supervised_binary'}) is None


def test_runtime_rules_equal_validated_policy_and_keep_real_positive():
    thresholds = policy_for(approved_metadata())['thresholds']
    negative = dict(thresholds)
    positive = {**negative, 'Flow Packets/s':negative['Flow Packets/s']+1}
    scorer = RiskScorer(network_thresholds=thresholds)
    assert scorer.apply_rules(negative, 'network') == (0., [])
    assert scorer.apply_rules(positive, 'network')[1] == ['High Packet Rate']
    frame = pd.DataFrame([negative, positive])
    np.testing.assert_array_equal(rule_values(frame,thresholds), [0,80])
    actual = scorer.score_records([negative,positive], [1.,-1.])
    assert actual[0]['risk_score'] == 92.  # .6*100 + .4*80
    assert actual[1]['risk_score'] == 0.


def test_invalid_policy_thresholds_are_rejected():
    with pytest.raises(ValueError):
        RiskScorer(network_thresholds={'Flow Duration':float('nan')})
