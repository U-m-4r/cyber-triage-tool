"""Train-benign heuristic thresholds; select by validation Top-K, freeze before test.

Preserves frozen IF, eleven features and the independent 60/40 formula. This is
an internal triage experiment, not evidence of external model generalization.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

import numpy as np
import pandas as pd

from ml.baseline import load_baseline, BASELINE_PATH
from ml.cleaning import iter_eligible_chunks, load_cleaning_record
from ml.holdout import split_masks
from ml.preprocessor import NETWORK_FEATURES, prepare_network_frame
from ml.detector import minmax_normalize_scores
from scripts.improve_isolation_forest import sha, write

FIELDS = ['Flow Packets/s','Flow Duration','Flow Bytes/s','Packet Length Mean']


def rule_values(frame, thresholds):
    values = .8 * (frame[FIELDS[0]].to_numpy() > thresholds[FIELDS[0]])
    values += .6 * (frame[FIELDS[1]].to_numpy() > thresholds[FIELDS[1]])
    values += .7 * (frame[FIELDS[2]].to_numpy() > thresholds[FIELDS[2]])
    values += .4 * (frame[FIELDS[3]].to_numpy() < thresholds[FIELDS[3]])
    return np.minimum(1., values) * 100


def topk(y, values):
    order = np.argsort(-values, kind='stable')
    return {str(q):float(y[order[:round(len(y)*q)]].sum()/y.sum()) for q in (.1,.25)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--quantiles', type=float, nargs='+', default=[.95,.99,.995,.999])
    args = parser.parse_args()
    out = args.output; out.mkdir(parents=True, exist_ok=False)
    quantiles = tuple(args.quantiles)
    if any(not .5 < q <= 1 for q in quantiles):
        raise ValueError('Quantiles must be greater than .5 and at most 1')
    write(out/'protocol.json', dict(quantiles=quantiles, low_packet_modes=['quantile','disabled'],
        training='Unique numeric benign vectors in original training partition only',
        selection='Maximize mean(validation recall@10%, recall@25%); ties prefer fewer changed rule thresholds',
        gate='Both validation recalls must be at least IF-only and better than original fusion; no model/decision-threshold change',
        limitations='Previously inspected group-hash test; internal triage only, not independent external validation.'))
    train, val, sealed_test = [], [], []
    bundle = load_baseline()
    assert load_cleaning_record()['source']['sha256'] == bundle['provenance']['sha256']
    for chunk in iter_eligible_chunks('data/sample/cicids2017_cleaned.csv',
            usecols=lambda c:c.strip() in (*NETWORK_FEATURES,'Attack Type'), chunk_rows=100000):
        frame, _, _ = prepare_network_frame(chunk)
        masks = split_masks(frame)
        train.append(frame.loc[masks['train'] & frame['Attack Type'].eq('Normal Traffic'), list(NETWORK_FEATURES)])
        val.append(frame.loc[masks['validation']])
        sealed_test.append(frame.loc[masks['test']])
    training = pd.concat(train).drop_duplicates()
    validation = pd.concat(val)
    expected = bundle['provenance']['split']['partitions']['validation']
    assert hashlib.sha256(np.asarray(validation.index,dtype='<i8').tobytes()).hexdigest() == expected['source_indices_sha256']
    assert len(training) == int(bundle['scaler'].n_samples_seen_)
    x = pd.DataFrame(bundle['scaler'].transform(validation[list(NETWORK_FEATURES)]), columns=NETWORK_FEATURES)
    anomaly = minmax_normalize_scores(bundle['model'].decision_function(x))
    y = validation['Attack Type'].ne('Normal Traffic').to_numpy(dtype=int)
    incumbent = dict(zip(FIELDS,[10000.,100000000.,1000000.,10.]))
    original = topk(y,.6*anomaly+.4*rule_values(validation,incumbent))
    if_only = topk(y,anomaly)
    candidates = []
    for q, low in itertools.product(quantiles, (True,False)):
        thresholds = {f:float(training[f].quantile(q)) for f in FIELDS[:3]}
        thresholds[FIELDS[3]] = float(training[FIELDS[3]].quantile(1-q)) if low else 0.
        ranks = topk(y,.6*anomaly+.4*rule_values(validation,thresholds))
        candidate = dict(quantile=q, low_packet_enabled=low, thresholds=thresholds, validation=ranks,
                         gate=all(ranks[k] >= if_only[k] and ranks[k] > original[k] for k in ranks))
        candidates.append(candidate)
        print(json.dumps(candidate),flush=True)
    selected = max([c for c in candidates if c['gate']] or candidates,
                   key=lambda c:sum(c['validation'].values()))
    receipt = dict(schema_version='network-rule-policy-v1', selected=selected, candidates=candidates,
        split=bundle['provenance']['split'], features=list(NETWORK_FEATURES),
        baseline_model_sha256=sha(BASELINE_PATH), model_id=bundle['provenance']['model_id'],
        dataset_sha256=bundle['provenance']['sha256'], training_rows=len(training),
        original_validation=original, if_only_validation=if_only,
        formula='0.6 * batch minmax IF anomaly + 0.4 * capped heuristic score',
        deployment_eligible=selected['gate'])
    write(out/'selected.json',receipt)  # Freeze before reading/evaluating test labels.
    test=pd.concat(sealed_test)
    assert hashlib.sha256(np.asarray(test.index,dtype='<i8').tobytes()).hexdigest() == bundle['provenance']['split']['partitions']['test']['source_indices_sha256']
    x=pd.DataFrame(bundle['scaler'].transform(test[list(NETWORK_FEATURES)]),columns=NETWORK_FEATURES)
    a=minmax_normalize_scores(bundle['model'].decision_function(x))
    yt=test['Attack Type'].ne('Normal Traffic').to_numpy(dtype=int)
    results = dict(original_fusion=topk(yt,.6*a+.4*rule_values(test,incumbent)),
        selected_fusion=topk(yt,.6*a+.4*rule_values(test,selected['thresholds'])), if_only=topk(yt,a))
    write(out/'test-results.json',results)
    print('FINAL',json.dumps(results),flush=True)


if __name__=='__main__':
    main()
