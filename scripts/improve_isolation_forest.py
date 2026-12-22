"""Offline, validation-selected IF experiment; never replaces deployed artifacts.

Run: python -m scripts.improve_isolation_forest --output .test-artifacts/if-improvement/RUN
The selection objective and eight configurations are recorded before fitting.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (confusion_matrix, precision_recall_curve, roc_auc_score,
                             average_precision_score, roc_curve)
from sklearn.preprocessing import StandardScaler

from ml.baseline import BASELINE_PATH, load_baseline
from ml.cleaning import iter_eligible_chunks, load_cleaning_record
from ml.detector import minmax_normalize_scores
from ml.holdout import split_masks, SPLIT_POLICY
from ml.preprocessor import NETWORK_FEATURES, prepare_network_frame


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2, default=str), encoding='utf-8')


def select_threshold(y, scores, minimum_recall=.70):
    """Exact unique-score cutoffs, including ties; positive iff score >= cutoff.

    Maximize attack F1 subject to recall. Tie break: lower FPR, then higher cutoff.
    """
    p, r, thresholds = precision_recall_curve(y, scores)
    f1 = 2 * p[:-1] * r[:-1] / np.maximum(p[:-1] + r[:-1], 1e-300)
    feasible = np.flatnonzero(r[:-1] >= minimum_recall)
    if not len(feasible):
        raise ValueError('No feasible validation threshold')
    # At equal F1, the largest cutoff has the fewest false positives.
    best = feasible[np.flatnonzero(f1[feasible] == f1[feasible].max())[-1]]
    return float(thresholds[best])


def metrics(y, scores, threshold, *, inclusive=True):
    prediction = scores >= threshold if inclusive else scores > threshold
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return dict(rows=len(y), benign=int((y == 0).sum()), attacks=int(y.sum()),
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
                accuracy=float((tn + tp) / len(y)),
                precision=float(tp / max(1, tp + fp)), recall=float(tp / max(1, tp + fn)),
                f1=float(2 * tp / max(1, 2 * tp + fp + fn)),
                fpr=float(fp / max(1, fp + tn)),
                roc_auc=float(roc_auc_score(y, scores)),
                pr_auc=float(average_precision_score(y, scores)))


def rule_scores(frame):
    # Exact current RiskScorer network conditions and capped weights.
    return np.minimum(1., .8 * (frame['Flow Packets/s'].to_numpy() > 10000)
                      + .6 * (frame['Flow Duration'].to_numpy() > 100000000)
                      + .7 * (frame['Flow Bytes/s'].to_numpy() > 1000000)
                      + .4 * (frame['Packet Length Mean'].to_numpy() < 10)) * 100


def rankings(y, frame, scores):
    """Stable ranking of continuous scores, before dashboard rounding to 2 decimals."""
    rules = rule_scores(frame)
    hybrid = .6 * minmax_normalize_scores(-scores) + .4 * rules
    result = {}
    for name, values in [('rules_only', rules), ('if_only', scores), ('fusion_60_40', hybrid)]:
        order = np.argsort(-values, kind='stable')
        result[name] = {}
        for budget in (.10, .25):
            n = max(1, int(round(len(y) * budget)))
            found = int(y[order[:n]].sum())
            result[name][str(budget)] = dict(reviewed=n, attacks_found=found,
                                            recall=found / int(y.sum()))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    started = time.perf_counter()
    baseline = load_baseline()
    record = load_cleaning_record()
    baseline_sha = sha(BASELINE_PATH)
    configs = [dict(n_estimators=t, max_samples=s, max_features=f)
               for t, s, f in itertools.product((100, 300), (1024, 16384), (.7, 1.))]
    write(out / 'protocol.json', dict(
        objective='maximize validation attack F1 subject to recall >= 0.70',
        tie_break='lower validation FPR, then baseline before grid order',
        configurations=configs, random_state=42, n_jobs=4,
        features=NETWORK_FEATURES, split_policy=SPLIT_POLICY,
        baseline_model_sha256=baseline_sha, baseline_parameters=baseline['model'].get_params(),
        baseline_provenance=baseline['provenance'], cleaning_record=record,
        sklearn_version=sklearn.__version__,
        ranking_semantics='Continuous scores before dashboard risk rounding; stable source-order ties.',
        comparison_boundary='Original sklearn anomaly score > 0; calibrated anomaly score >= selected cutoff.',
        limitations='Previously examined test partition; feature-group holdout is not time/host/site separation. '
                    'Previously audited float32 input collisions cross partitions. No independent generalization claim.',
        deployment='Research output only; deployed model and thresholds are untouched.'))
    parts = {name: [] for name in ('train', 'validation', 'test')}
    digests = {name: hashlib.sha256() for name in parts}
    counts = dict.fromkeys(parts, 0)
    for chunk in iter_eligible_chunks('data/sample/cicids2017_cleaned.csv',
                                     usecols=lambda c: c.strip() in (*NETWORK_FEATURES, 'Attack Type'),
                                     chunk_rows=100000):
        clean, _, report = prepare_network_frame(chunk)
        assert report['dropped_invalid_rows'] == 0
        for name, mask in split_masks(clean).items():
            digests[name].update(np.asarray(clean.index[mask], dtype='<i8').tobytes())
            counts[name] += int(mask.sum())
            subset = clean.loc[mask]
            if name == 'train':
                subset = subset.loc[subset['Attack Type'].eq('Normal Traffic'), list(NETWORK_FEATURES)]
            parts[name].append(subset)
        print('Loaded eligible rows:', sum(counts.values()), flush=True)
    actual_split = {**SPLIT_POLICY, 'partitions': {
        name: dict(rows=counts[name], source_indices_sha256=digests[name].hexdigest()) for name in counts}}
    assert actual_split == baseline['provenance']['split']
    assert record['source']['sha256'] == baseline['provenance']['sha256']
    train = pd.concat(parts.pop('train')).drop_duplicates()
    validation = pd.concat(parts.pop('validation'))
    # Kept sealed from metrics/selection until selected.json is written.
    test = pd.concat(parts.pop('test'))
    scaler = StandardScaler().fit(train)
    assert len(train) == int(baseline['scaler'].n_samples_seen_)
    assert np.allclose(scaler.mean_, baseline['scaler'].mean_, rtol=1e-8, atol=1e-8)
    assert np.allclose(scaler.var_, baseline['scaler'].var_, rtol=1e-7, atol=1e-7)
    # Use the original frozen scaler to avoid any numerical pipeline change.
    scaler = baseline['scaler']
    xt = pd.DataFrame(scaler.transform(train), columns=NETWORK_FEATURES, index=train.index)
    xv = pd.DataFrame(scaler.transform(validation[list(NETWORK_FEATURES)]),
                      columns=NETWORK_FEATURES, index=validation.index)
    yv = validation['Attack Type'].ne('Normal Traffic').to_numpy(dtype=int)
    write(out / 'data-audit.json', dict(split=actual_split, benign_unique_training_rows=len(train),
                                      scaler_moments_verified=True, dataset_hash_verified=True,
                                      training_contains_only_benign=True, feature_units=baseline['feature_schema']))
    baseline_v = -baseline['model'].decision_function(xv)
    calibrated = select_threshold(yv, baseline_v)
    candidates = [dict(name='baseline_calibrated', threshold=calibrated,
                       validation=metrics(yv, baseline_v, calibrated),
                       rankings=rankings(yv, validation, baseline_v))]
    write(out / 'baseline-validation.json', dict(
        original=metrics(yv, baseline_v, 0., inclusive=False), calibrated=candidates[0]))
    print('Baseline validation:', json.dumps(candidates[0]), flush=True)
    best_model, best_scores, best_index = baseline['model'], baseline_v, 0

    def key(c):
        return (c['validation']['f1'], -c['validation']['fpr'])

    for i, config in enumerate(configs, 1):
        tick = time.perf_counter()
        model = IsolationForest(**config, contamination=.1, random_state=42, n_jobs=4).fit(xt)
        scores = -model.decision_function(xv)
        threshold = select_threshold(yv, scores)
        candidate = dict(name=f'grid_{i}', config=config, threshold=threshold,
                         validation=metrics(yv, scores, threshold),
                         rankings=rankings(yv, validation, scores),
                         elapsed_seconds=time.perf_counter() - tick)
        candidates.append(candidate)
        if key(candidate) > key(candidates[best_index]):
            best_model, best_scores, best_index = model, scores, i
        write(out / 'validation-search.json', candidates)
        print('Completed candidate:', json.dumps(candidate), flush=True)
    selected = candidates[best_index]
    # Freeze receipt and estimator before the first test score is computed.
    model_path = out / 'selected-research-model.joblib'
    joblib.dump(dict(model=best_model, scaler=scaler, anomaly_threshold=selected['threshold'],
                     feature_schema=baseline['feature_schema'], selection=selected,
                     production_compatible=False), model_path)
    write(out / 'selected.json', dict(candidate=selected, model_sha256=sha(model_path),
                                     candidate_index=best_index, selected_using='validation only'))
    print('Selection frozen; starting final test comparison.', flush=True)
    xx = pd.DataFrame(scaler.transform(test[list(NETWORK_FEATURES)]),
                      columns=NETWORK_FEATURES, index=test.index)
    y = test['Attack Type'].ne('Normal Traffic').to_numpy(dtype=int)
    original_scores = -baseline['model'].decision_function(xx)
    assert np.array_equal(baseline['model'].predict(xx) == -1, original_scores > 0)
    final_scores = original_scores if best_index == 0 else -best_model.decision_function(xx)
    result = dict(
        original=metrics(y, original_scores, 0., inclusive=False),
        threshold_only=metrics(y, original_scores, calibrated),
        selected=metrics(y, final_scores, selected['threshold']),
        original_rankings=rankings(y, test, original_scores),
        selected_rankings=rankings(y, test, final_scores),
        selected_candidate=selected, validation_candidates=len(candidates),
        ranking_semantics='Continuous scores before dashboard risk rounding; stable source-order ties.',
        by_attack_type={str(label): dict(rows=int((test['Attack Type'] == label).sum()),
            predicted_attack_rate=float(np.mean(final_scores[test['Attack Type'] == label] >= selected['threshold'])))
            for label in sorted(test['Attack Type'].unique())},
        deployed_model_unchanged=sha(BASELINE_PATH) == baseline_sha,
        elapsed_seconds=time.perf_counter() - started)
    assert result['deployed_model_unchanged']
    write(out / 'test-results.json', result)
    np.savez_compressed(out / 'predictions.npz', source_rows=test.index.to_numpy(), y=y,
                        baseline_scores=original_scores, selected_scores=final_scores,
                        threshold=selected['threshold'], validation_y=yv,
                        validation_selected_scores=best_scores)
    make_figures(out, y, original_scores, final_scores, selected['threshold'], test)
    print('FINAL', json.dumps(result), flush=True)


def make_figures(out, y, old, scores, threshold, frame):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.size': 17, 'axes.spines.top': False, 'axes.spines.right': False})

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(out / (name + '.png'), dpi=150)
        fig.savefig(out / (name + '.svg'))
        plt.close(fig)

    fig, ax = plt.subplots(figsize=(16, 9))
    cm = confusion_matrix(y, scores >= threshold, labels=[0, 1])
    ax.imshow(cm, cmap='Blues')
    for (i, j), value in np.ndenumerate(cm):
        ax.text(j, i, f'{value:,}', ha='center', va='center', fontsize=25,
                color='white' if value > cm.max() / 2 else 'black')
    ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=['Benign', 'Attack'],
           yticklabels=['Benign', 'Attack'], xlabel='Predicted class', ylabel='Actual class',
           title='Validation-selected Isolation Forest — test confusion matrix')
    save(fig, 'confusion_matrix')
    fig, ax = plt.subplots(figsize=(16, 9))
    for label, values in [('Original IF', old), ('Selected IF', scores)]:
        fpr, tpr, _ = roc_curve(y, values)
        ax.plot(fpr, tpr, linewidth=2.5, label=f'{label}: AUC {roc_auc_score(y, values):.4f}')
    ax.plot([0, 1], [0, 1], '--', color='gray')
    ax.set(xlabel='False positive rate', ylabel='Attack recall', title='Test ROC — unchanged 11-feature approach')
    ax.legend()
    save(fig, 'roc_curve')
    fig, ax = plt.subplots(figsize=(16, 9))
    rules = rule_scores(frame)
    for label, values in [('Rules only', rules), ('Selected IF only', scores),
                          ('60/40 fusion', .6 * minmax_normalize_scores(-scores) + .4 * rules)]:
        order = np.argsort(-values, kind='stable')
        positions = np.unique(np.linspace(1, len(y), 501).astype(int))
        recall = np.cumsum(y[order])[positions - 1] / y.sum()
        ax.plot(positions / len(y) * 100, recall * 100, linewidth=2.5, label=label)
    ax.plot([0, 100], [0, 100], '--', color='gray', label='Random review expectation')
    ax.set(xlabel='Events reviewed (%)', ylabel='Attacks retrieved (%)',
           title='Test Top-K triage recall — actual ranked predictions', xlim=(0, 100), ylim=(0, 100))
    ax.legend()
    save(fig, 'topk_recall_curve')


if __name__ == '__main__':
    main()
