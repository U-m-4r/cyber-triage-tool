"""Protect validation selection and parity with deployed network heuristics."""
import numpy as np
import pandas as pd
from scripts.improve_isolation_forest import select_threshold, metrics, rule_scores, rankings
from ml.risk_scorer import RiskScorer


def test_threshold_matches_exhaustive_search_with_ties():
    rng = np.random.default_rng(42)
    for _ in range(25):
        y = np.r_[np.zeros(30, dtype=int), np.ones(20, dtype=int)]
        scores = rng.integers(-5, 6, len(y)).astype(float)
        choices = [(t, metrics(y, scores, t)) for t in np.unique(scores)]
        choices = [(t, m) for t, m in choices if m['recall'] >= .7]
        expected = max(choices, key=lambda v: (v[1]['f1'], -v[1]['fpr'], v[0]))[0]
        assert select_threshold(y, scores) == expected


def test_vectorized_rules_preserve_real_conditions_and_boundaries():
    frame = pd.DataFrame({
        'Flow Packets/s': [0, 10000, 10001, 0, 0, 10001],
        'Flow Duration': [0, 100000000, 0, 100000001, 0, 100000001],
        'Flow Bytes/s': [0, 1000000, 0, 0, 1000001, 1000001],
        'Packet Length Mean': [10, 10, 9, 10, 10, 9]})
    expected = [RiskScorer().apply_rules(row, 'network')[0] * 100
                for row in frame.to_dict('records')]
    np.testing.assert_allclose(rule_scores(frame), expected)


def test_metrics_keep_no_match_zero_and_real_positive():
    result = metrics(np.array([0, 0, 1, 1]), np.array([0., 0., 1., 2.]), 1.)
    assert (result['tn'], result['fp'], result['fn'], result['tp']) == (2, 0, 0, 2)
    assert result['f1'] == 1.


def test_original_if_zero_margin_is_normal():
    # sklearn IsolationForest.predict marks decision_function < 0 anomalous.
    y = np.array([0, 0, 1, 1])
    result = metrics(y, np.array([0., -1., 1., 2.]), 0., inclusive=False)
    assert (result['tn'], result['fp'], result['fn'], result['tp']) == (2, 0, 0, 2)


def test_topk_ties_are_stable_and_counts_are_saved():
    frame = pd.DataFrame({'Flow Packets/s': [0] * 20, 'Flow Duration': [0] * 20,
                          'Flow Bytes/s': [0] * 20, 'Packet Length Mean': [20] * 20})
    y = np.r_[np.ones(5, dtype=int), np.zeros(15, dtype=int)]
    result = rankings(y, frame, np.zeros(20))
    for method in result.values():
        assert method['0.1'] == dict(reviewed=2, attacks_found=2, recall=.4)
        assert method['0.25'] == dict(reviewed=5, attacks_found=5, recall=1.)
