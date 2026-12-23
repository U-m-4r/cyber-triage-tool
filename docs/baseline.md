# Frozen CICIDS2017 baseline

## Use the reviewed bundles

The default network detector is Isolation Forest. The optional supervised
detector is XGBoost. `NETWORK_DEFAULT_DETECTOR` controls the default and callers
can explicitly select either available model. The approved IDs, asset sizes,
SHA-256 digests, and binary thresholds are in the
[network artifact manifest](../models/network-artifacts.json).

```powershell
.venv\Scripts\python.exe -m pip install -r requirements/network-ml.txt
.venv\Scripts\python.exe -m scripts.acquire_network_models
```

The [acquisition script](../scripts/acquire_network_models.py) validates the
exact size and SHA-256 before writing a new artifact. It verifies existing files
and refuses to overwrite a mismatch. Supply `--source-dir` for an operator-owned
offline copy. Joblib loading can execute serialized code. Use reviewed bundles
from the manifest or a separately reviewed operator-controlled offline build.
Keep the model directory outside the evidence upload workflow.

`GET /api/model` describes both detectors and the configured default.
`GET /api/ready` checks MongoDB and the configured default detector. The active
model transforms raw eligible inputs with the fitted scaler from that bundle.
Inference returns the model ID, score, and decision separately from priority.
See [the deployment guide](network_reliability.md) and
[preprocessing](preprocessing.md).

## Reproduce the baseline offline

The [dataset source module](../ml/dataset_source.py) defines the reviewed
CICIDS2017 dataset identity and paths. The acquisition script can fetch a copy
or record provenance for an existing local CSV via `--from-local`. Inspect
`data/provenance/cicids2017_cleaned.provenance.json` for the source version and
`csv.sha256` before training. The review workflow keeps the original CSV
immutable. The optional cleaner writes a separate exclusion ledger and review
record. The committed [cleaning record](../data/provenance/cicids2017_cleaning.json)
documents the policy and fingerprints.

Run these steps from the repository root only when reproducing the experiment.
Use the actual local file, reviewed version, and verified digest in place of the
example values.

```powershell
$dataset = 'data/sample/cicids2017_cleaned.csv'
.venv\Scripts\python.exe -m scripts.download_dataset --from-local $dataset
.venv\Scripts\python.exe -m scripts.train_baseline --data $dataset --validate-only
.venv\Scripts\python.exe -m scripts.clean_dataset --data $dataset
.venv\Scripts\python.exe -m scripts.train_baseline --data $dataset --dataset-version REVIEWED_VERSION --expected-sha256 VERIFIED_SHA256 --eligible --holdout
```

The last command writes a reviewed baseline only when the target is absent.
Keep the production bundle aside or use a separate research checkout for this
step. The trainer requires the reviewed source and explicit approval metadata.
It selects benign fitting rows and uses the reviewed holdout split when
requested. The bundle includes the estimator, scaler, ordered schema,
provenance, and drift reference together. The baseline loader validates these
fields and the compatible scikit-learn version.

## Interpret results

Upload handlers only perform inference and calculate metrics against supplied
ground truth when available. They never fit, retune, or publish a model.
Uploaded labeled evidence need not be independent of training data. Use
[committed holdout results](../evaluation/baseline_holdout.json) and
[the measured review-policy comparison](project-hardening.md#network-scoring-measured-change-and-its-limits)
when describing the frozen model and ranking results. Keep external validation
and research-only threshold experiments scoped to their own runs.
