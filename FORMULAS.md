# Scoring and evaluation formulas

These formulas document the current implementation. Keep the existing anchors
when revising a section. The named functions and the pinned model and policy
files govern runtime behavior.

## <a name="isolation-forest"></a>Isolation Forest

The frozen forest in [ml/baseline.py](ml/baseline.py) emits predictions `-1` for
anomaly and `+1` for normal. A lower `decision_function` value is more anomalous.
The saved estimator supplies the decision boundary. The offline trainer fits on
benign feature vectors. Its contamination setting controls the training
threshold policy and supplies no measurement of attack prevalence. See Liu,
Ting and Zhou, *Isolation Forest*, ICDM 2008.

## <a name="anomaly-normalization"></a>Network score normalization

[ml/detector.py](ml/detector.py) negates the Isolation Forest decision margin
and scales the resulting batch values using
`100 × (value - batch_min) / (batch_max - batch_min)`. A batch range below
`1e-12`, including a singleton, yields zero relative anomaly severity.
Classification and drift still use the model outputs. XGBoost review scoring
uses `100 × attack_score` directly.

## <a name="risk-fusion"></a>Network risk fusion

[RiskScorer](ml/risk_scorer.py) combines default weights as
`min(100, 0.6 × ml_severity + 0.4 × 100 × rule_score)`. The rule score is the
sum of matching weights capped at 1.0. The weights are operational policy. The
stored artifact risk and binary model decision have different meanings.

## <a name="priority-bands"></a>Priority bands

Artifact risk of at least 75 is CRITICAL, at least 50 is HIGH, and at least 25
is MEDIUM. Lower scores are LOW. These bands belong to this application.
[Case summary aggregation](backend/integration.py) takes the maximum of saved
artifact risk, positive saved screening-finding risk, and any qualifying
container review floor. An empty case has a null score and INFO severity.

## <a name="standard-scaler"></a>StandardScaler

A saved scaler transforms each ordered numeric feature with
`z = (x - training_mean) / training_scale`. Each frozen detector has its own
fitted scaler. Apply the selected transform once to raw eligible input. See
[baseline inference](ml/baseline.py) and
[supervised inference](ml/supervised_detector.py).

## <a name="classification-metrics"></a>Classification metrics

[evaluate_predictions](evaluation/evaluate.py) maps Isolation Forest `-1` to
attack `1`. The API adapts XGBoost outputs to the same input convention. Accuracy
is `(TP + TN) / n`, attack precision is `TP / (TP + FP)`, recall is
`TP / (TP + FN)`, and F1 is their harmonic mean. The helper returns a confusion
matrix and per-class metrics with support. Undefined precision, recall, and F1
use zero. False-positive rate is `FP / (FP + TN)` when negatives exist.

## <a name="roc-auc"></a>ROC AUC and average precision

The same metric helper uses continuous scores oriented with larger values
indicating more attack-like observations. For Isolation Forest it negates the
raw decision margin. The API passes negated XGBoost attack scores to the helper,
which negates them back. ROC AUC is null when only one class exists. Average
precision is null when there are no positive labels.

## <a name="top-k"></a>Top-K review metrics

[compute_top_k_metrics](evaluation/evaluate.py) ranks by descending attack
likelihood. For each percentage `k` (10 and 25 by default), it reviews
`max(1, floor(n × k / 100))` rows from a nonempty set. Precision is attack hits
divided by reviewed rows. Recall is attack hits divided by all attacks, with zero
returned when the set contains no attacks. API evaluation ranks by detector
score. Separate policy experiments may rank by fused review risk and must name
that ranking explicitly.

## <a name="flow-features"></a>Flow features and native capture measurements

The [CSV schema](docs/preprocessing.md) orders eleven model measurements.
[The PCAP parser](ml/ingestion/pcap_parser.py) groups supported packets into
flows and measures elapsed time in microseconds. It divides byte and packet
counts by elapsed seconds when duration is positive and uses per-direction
aggregates for packet lengths. A zero-duration flow has unavailable rate
measurements. Native capture summaries go through source-specific review. The
CSV model requires the compatible input contract.

## <a name="rules-only-risk"></a>Rules-only and evidence-specific risk

Without a network model score, artifact risk is `min(100, 100 × rule_score)`.
A genuine match can raise risk. A completed no-match artifact can score zero.
A classified malicious PE may raise risk to the configured review floor
(default 50) by taking the maximum of that floor and rule risk. Eligible
file-level YARA contributes through forensic rules. A supplementary container
YARA match sets a separate review floor of 25. It does not attach a finding to
each event or flow. Coverage records skipped, failed, and unavailable analysis.

## Benign-training-range network rules

[The frozen policy](ml/policies/network_rule_policy_v1.json) applies to the
approved CICIDS2017 Isolation Forest model ID and bundle digest. External
dataset requests are excluded.
Packet rate, duration and byte rate match strictly above the stored benign
training maxima. Mean packet length matches strictly below the stored training
minimum. The rule weights remain 0.8, 0.6, 0.7 and 0.4, with the same cap and
fusion weights. Other model and dataset combinations use the default cutoffs.
See [policy selection](ml/network_rule_policy.py) and the
[measured scoring comparison](docs/project-hardening.md#network-scoring-measured-change-and-its-limits).
