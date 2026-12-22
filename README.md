# Cyber Triage Tool

Current engineering status and measured scoring changes (22 November 2026):
[project hardening and verification](docs/project-hardening.md).

AI-assisted cyber triage tool for early-stage digital forensic analysis.

For evidence-aware screening, supported formats, coverage states and reproducible
live checks, see [unified screening](docs/unified-screening.md) and the
[Issue 5 verification report](test-results/issue-5/REPORT.md).

Issue 6's [network generalization study](docs/network-generalization.md) records
real recall gains that failed the prespecified false-positive and attack-family
deployment gates. The research challenger is not a production detector.

For the current frozen network detectors, model download, explicit detector
selection and measured limitations, see [network deployment](docs/network_reliability.md)
and the [Issue 3 verification report](test-results/issue-3/REPORT.md).

For the frozen-model CSE-CIC-IDS2018 experiment, see
[external validation setup](docs/external_validation.md) and the
[Issue 4 report](test-results/issue-4/REPORT.md). It uses a declared two-day subset
and conditional feature compatibility; it does not retrain the models.

Start with [development setup and verification](docs/development.md) and the
[current Phase 1 results/checklist](docs/phase1-progress.md). Older handoff notes
describe historical states; the current source and these documents take precedence.

## Phase 1 baseline and safe inference

Network uploads now require an approved bundle at `models/cicids2017_baseline.joblib`.
The offline trainer reads only `data/cicids2017_cleaned.csv`, fits on valid benign
flows, and saves the model, fitted scaler, feature schema, dataset provenance,
and frozen drift reference together. API uploads never train or replace it.
Missing/invalid models return 503; missing network features return 400.
Basic per-batch PSI reports drift without retraining. Host forensic workflows
continue using their source-specific parsers and rules.

The original Phase 1 implementation did not have the real dataset. Subsequent
training and frozen-artifact verification are documented in the Issue 3 report;
the older setup notes below describe that earlier development stage.
See [baseline training, commands, and remaining work](docs/baseline.md),
[preprocessing](docs/preprocessing.md), and [API contracts](docs/flask_api.md).

Cyber Triage Tool for Digital Forensic Investigation
(National Investigation Agency, Anti-Cyber Terrorism Division). See
[plan.md](plan.md) for the full requirement breakdown and roadmap.

## Codebase Verification & Testing Suite

Tests cover ML lifecycle, dataset integrity, textual parsers, scoring and API
foundation behavior. Native forensic engines and live database workflows need
separate integration verification; see the progress checklist for actual coverage.

### Quick Verification Commands

```bash
# After activating the project-local environment (or using its Python explicitly):
python scripts/check.py --all
python -m pytest -q --cov
# MongoDB integration is opt-in and uses only a dedicated disposable test database.
python -m pytest -q -m integration --run-integration
```

### Tested Modules & Behaviors

| Test Module | Component Description & Verified Behaviors |
| :--- | :--- |
| [`tests/test_ml_core.py`](tests/test_ml_core.py) | **ML Pipeline Core**: `ForensicPreprocessor` NaN/inf drop and StandardScaler z-score normalization; `AnomalyDetector` batch min-max score mapping to [0, 100]; `RiskScorer` 60/40 ML-rule weighted fusion; project-defined review priority banding (LOW / MEDIUM / HIGH / CRITICAL). |
| [`tests/test_baseline.py`](tests/test_baseline.py) | **Approved baseline lifecycle**: benign-only training, provenance/checksum, complete bundle loading, transform-only uploads, clear model/feature errors, and fixed-reference drift without retraining. Synthetic fixtures never publish a production model. |
| [`tests/test_dataset_download.py`](tests/test_dataset_download.py) | **Explicit Kaggle download & provenance** (all network calls mocked): CSV discovery without filename assumptions, manifest identity/version reuse, `PROVENANCE_MISMATCH` gating on `--force-download`, credential/network/service/not-found failures, ambiguous or missing CSVs, protected source-file refusal, and validation/training never downloading. |
| [`tests/test_parsers.py`](tests/test_parsers.py) | **Forensic Artifact Parsers**: Windows EVTX logs (Event ID 4625 brute force aggregation), Windows Registry `.reg` hives & hex data, Network flow CSV column mappings, File system directory listings (CSV/JSON), and parser dispatcher auto-sniffing. |
| [`tests/test_scoring.py`](tests/test_scoring.py) | **Risk Scoring Engine**: Priority triage ranking, 0–100 risk score bounds enforcement, sorting by descending risk, and rule-only fallback scoring. |
| [`tests/test_chain_of_custody.py`](tests/test_chain_of_custody.py) | **Forensic Chain of Custody**: SHA-256 evidence hashing (NIST FIPS 180-4), chunked streaming, deterministic re-reads, tamper verification, and hash injection into analysis responses. |
| [`tests/test_forensics.py`](tests/test_forensics.py) | **Forensics Capabilities & Reputation**: Threat-intel provider fallbacks (OTX/VirusTotal), rule weight bumping on malicious reputation verdicts, EVTX flattening, and `/api/forensics/capabilities` reporting. |
| [`tests/test_evaluation.py`](tests/test_evaluation.py) | **Evaluation Mathematics**: Ground truth extraction for CICIDS2017 schema, Top-K triage lift calculation, confusion matrix precision/recall/F1/accuracy recomputation, and ROC-AUC curve generation. |
| [`tests/test_endpoints.py`](tests/test_endpoints.py) | **Backend REST API**: Flask `/api/ingest`, `/api/analyze`, `/api/health`, `/api/cases`, authentication token validation, and MongoDB artifact persistence. |
| [`tests/test_provenance_reconciliation.py`](tests/test_provenance_reconciliation.py) | **Deterministic Provenance & Regression Protection**: Cross-platform semantic fingerprint invariance (`cleanfp-v1-`), tamper sensitivity, substantive field validation, raw-hash divergence allowance, legacy bundle compatibility, and model immutability. |

## Tech Stack

**Implemented**

- Python, scikit-learn, pandas — preprocessing, anomaly detection, risk scoring
- Flask + flask-cors — backend API
- React 19 + Vite + react-router-dom — investigator frontend
- Plain CSS with custom properties — no CSS framework
- MongoDB / pymongo — case persistence and dashboard data
- ReportLab — PDF triage report generation
- python-evtx + xmltodict, python-registry, yara-python, pytsk3 — forensic
  artifact parsing (Windows Event Logs, registry hives, YARA IOC scanning, disk
  images). Each is an optional dependency: the API degrades gracefully and
  reports capability via `/api/forensics/capabilities` if a library is absent.
- requests — OTX / VirusTotal threat-intel lookups (API keys via `OTX_API_KEY` /
  `VT_API_KEY`; skipped when unset)

**Available with explicit scope limits**

- Evidence upload calls `/api/forensics/ingest` for native logs, hives, PE files
  and supported disk images. Disk scanning uses a killable worker; partial and
  unavailable checks remain separate from negative detections.
- New successful intakes preserve hash-addressed originals. New reports archive
  their PDF and case snapshot. Older deleted originals/PDFs cannot be recreated.

## Setup

### Prerequisites

- Python 3.14 (verified: 3.14.7), project-local `.venv`
- Node.js >=22.12 (verified: 24.20.0)
- MongoDB for persisted cases; separate disposable MongoDB for integration tests

### MongoDB

The development default is `mongodb://127.0.0.1:27017`, database `cyber_triage`.
Copy `.env.example` to `.env` only if you do not already have local configuration.
Startup never initializes or seeds the database. Run the explicit `init-db`
command after configuring your development service. Tests ignore these settings
and cannot use this database. See [test isolation](docs/development.md#test-database-isolation).

### Backend

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements/dev.txt
.venv\Scripts\python.exe -m flask --app backend.app check-config
.venv\Scripts\python.exe -m flask --app backend.app init-db
.venv\Scripts\python.exe -m backend.app
```

Serves on `http://127.0.0.1:5001`. On POSIX use `.venv/bin/python`.
`requirements.txt` installs locked runtime dependencies; `requirements/dev.txt`
adds tests/quality tools. Native engines are separate in `requirements/optional.txt`.
Set `DB_MODE=disabled` for explicit stateless operation; readiness remains 503.

### Frontend

```bash
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run dev
```

Serves on `http://localhost:5173`. The Vite dev server proxies `/api/*` to Flask
on port 5001, so run the backend too if you need live data.

Production build:

```bash
npm --prefix frontend run check
```

## API Endpoints

| Method | Endpoint              | Status                                                                      |
| ------ | --------------------- | --------------------------------------------------------------------------- |
| GET    | `/api/health`         | Working — service liveness check (includes MongoDB status)                  |
| GET    | `/api/ready`          | 200 only with database and approved baseline ready; otherwise 503 |
| POST   | `/api/analyze`        | Working — upload a CSV, returns priority summary + top 100 scored artifacts |
| POST   | `/api/evaluate`       | Working — evaluate fixed baseline on a labeled network CSV; never trains |
| GET    | `/api/cases`          | Working — list all cases from MongoDB                                       |
| GET    | `/api/cases/:caseId`  | Working — fetch a single case by ID                                         |
| POST   | `/api/cases`          | Working — create a new case                                                 |
| PUT    | `/api/cases/:caseId`  | Working — update an existing case                                           |
| GET    | `/api/dashboard`      | Working — metrics, investigations, triage summaries, recent activity        |
| POST   | `/api/report`         | Working — generate and download a PDF report for a case                     |
| GET    | `/api/report/:caseId` | Working — direct PDF download link                                          |
| GET    | `/api/reports/:caseId`| Working — list previously generated reports for a case                      |
| GET    | `/api/triage/:caseId` | Working — triage summary for a case                                         |
| GET    | `/api/forensics/capabilities` | Working — reports which optional forensic parsers/providers are available |
| POST   | `/api/forensics/ingest` | Working — ingest EVTX / registry hive / disk image → parsed records, rule scoring, YARA IOCs, threat-intel |

`/api/analyze` and `/api/evaluate` both take a multipart upload in the form field
named `file`. See [docs/flask_api.md](docs/flask_api.md) for request and response
details.

## Frontend Screens

| Route            | Status                                                                  |
| ---------------- | ----------------------------------------------------------------------- |
| `/`              | Landing page                                                            |
| `/login`         | Development access: display label and optional shared API token; no user identity system |
| `/dashboard`     | Investigation overview: metrics, active cases, triage preview, activity  |
| `/cases/:caseId` | Case workspace — six enabled tabs; Analysis and AI Triage remain disabled |
| everything else  | Placeholder telling you which phase builds that module                   |

### Case Workspace (`/cases/:caseId`)

Opened from the dashboard: in **Active Investigations**, click a case ID or the
**Open** control at the end of the row — for example `CASE-2026-0147` navigates to
`/cases/CASE-2026-0147`. Clicking anywhere else in the row still just selects the
case so its triage preview loads beside the list, as before. **Back to Dashboard**
at the top left of the workspace returns to `/dashboard`.

The workspace shows a case header (ID, description, threat score, severity,
status, evidence / artifact / IOC counts, last activity) above an eight-tab strip:
`Overview · Evidence · Artifacts · Analysis · AI Triage · Timeline · IOC Graph ·
Reports`.

**`Overview`, `Reports`, `Evidence`, `Artifacts`, `Timeline` and `IOC Graph` are implemented.**
The remaining tabs (`Analysis`, `AI Triage`) are visible but disabled,
each labelled `Planned` with a tooltip naming what it is waiting on.

Overview contains six sections:

1. **Investigation Summary** — written narrative plus fixed case metadata
2. **Threat Assessment** — weighted score composition, artifact priority
   distribution, indicator split, MITRE tactic coverage
3. **Priority Findings** — findings ranked by severity then risk score, each with
   its rationale, source artifact, host and technique
4. **Recommended Next Action** — what to do, and separately why it comes first
5. **Recent Activity** — case event feed, newest first
6. **Evidence Status** — acquired sources with hash, custodian and processing
   state, plus outstanding acquisitions listed separately

Reports allows the investigator to generate a comprehensive PDF triage report
containing: cover page, case summary, threat assessment, priority findings table,
recommended actions, evidence status, and activity log. Previously generated
reports are listed for download.

### Data Flow

Case data flows from **MongoDB → Flask API → React frontend**. The frontend
services call the backend and surface failures. Local fixtures require explicit
`VITE_DEMO_MODE=true`; they are never substituted after a backend error.

Four sample cases exist (`CASE-2026-0147`, `-0143`, `-0139`, `-0136`). They are
available through explicit demo mode or the guarded `seed-demo` command. The two that the sample data marks as still
ingesting or correlating deliberately show no assessment and no ranked findings,
rather than inventing them. In live mode case records come from MongoDB. A true
404 shows a missing-case screen; database/network failures show an error.

## Project Layout

```
backend/     Flask API (app.py), MongoDB helper (db.py), report generator
ml/          Preprocessing, approved baseline inference, drift, risk scorer
forensics/   Optional parsers: EVTX, registry hive, YARA, threat intel, disk image
rules/       YARA rule files (*.yar) compiled by the IOC scanner
frontend/    React + Vite investigator UI
docs/        Per-module design notes
scripts/     train_baseline.py (production), run_evaluation.py (historical experiment)
tests/       pytest suite (ML core, chain of custody, forensics, evaluation)
data/        Datasets (gitignored — never commit the CSV/zip)
models/      Approved .joblib bundle and legacy .pkl models (gitignored)
reports/     Generated PDFs (gitignored)
evaluation/  evaluate.py (pure metric logic) + committed results.json / artifacts
```

## How Scoring Works

Network flow CSVs are validated and transformed with the approved fitted scaler.
IsolationForest scores and network rules are combined 60/40 into a 0–100 risk
score. Other evidence uses its source-specific forensic rules and IOC workflows,
without the network model. Risk scores map to these priority bands:

| Risk score | Priority |
| ---------- | -------- |
| ≥ 75       | CRITICAL |
| ≥ 50       | HIGH     |
| ≥ 25       | MEDIUM   |
| < 25       | LOW      |

The model is trained offline by explicit operator command and served from
`models/cicids2017_baseline.joblib`. Uploads never train it.
See [docs/risk_scoring.md](docs/risk_scoring.md) and
[docs/anomaly_detection.md](docs/anomaly_detection.md).

## Extracted Features

The preprocessor requires all 11 numeric CICIDS2017 network-flow features. Rows
with invalid required values are dropped with counts reported. Training removes
duplicate benign feature vectors and fits z-score statistics once. Inference
preserves duplicate flows and reuses those fitted statistics.

| Feature | Description |
| ------- | ----------- |
| `Flow Duration` | Total lifetime of the bidirectional flow (microseconds). |
| `Total Fwd Packets` | Number of packets sent in the forward (client→server) direction. |
| `Total Length of Fwd Packets` | Sum of payload bytes across all forward packets. |
| `Fwd Packet Length Max` | Largest forward-packet size (bytes). |
| `Fwd Packet Length Min` | Smallest forward-packet size (bytes). |
| `Fwd Packet Length Mean` | Mean forward-packet size (bytes). |
| `Bwd Packet Length Max` | Largest backward-packet (server→client) size (bytes). |
| `Bwd Packet Length Min` | Smallest backward-packet size (bytes). |
| `Flow Bytes/s` | Byte throughput = total bytes / flow duration. |
| `Flow Packets/s` | Packet rate = total packets / flow duration. |
| `Packet Length Mean` | Mean size of all packets (both directions) in the flow. |

## Formulae and References

| Stage | Formula | Reference |
| ----- | ------- | --------- |
| Feature scaling (z-score) | `z = (x − μ) / σ` per column (mean 0, unit variance) | Han, Kamber & Pei, *Data Mining* 3rd ed. §3.5; sklearn `StandardScaler` |
| Isolation Forest score (canonical) | `s(x, n) = 2^(−E(h(x)) / c(n))` — `E(h(x))` mean path length across iTrees, `c(n)` avg unsuccessful-BST-search length; `s → 1` anomalous | Liu, Ting & Zhou, "Isolation Forest", ICDM 2008 |
| Batch score normalization | `a = −d(x)`; `score = (a − min a) / (max a − min a) · 100` (0 for a degenerate batch) | this repo — `ml/detector.py` |
| Hybrid risk fusion | `Risk = w_ml·anomaly + w_rule·(rule_score·100)`, capped at 100; default `w_ml = 0.6`, `w_rule = 0.4` (configurable) | Kittler et al. 1998 (classifier combination); NIST SP 800-30 Rev. 1 |
| Priority band | 0–100 risk → CRITICAL ≥ 75 / HIGH ≥ 50 / MEDIUM ≥ 25 / LOW below | Project review policy; not CVSS |
| Precision / Recall / F1 | `P = TP/(TP+FP)`, `R = TP/(TP+FN)`, `F1 = 2·P·R/(P+R)` | Sokolova & Lapalme 2009 |
| Accuracy | `(TP + TN) / (TP + TN + FP + FN)` | — |
| ROC-AUC | area under the TPR-vs-FPR curve, computed on `−d(x)` | Fawcett 2006 |
| Top-K triage | `precision@k = hits / k_count`, `recall@k = hits / total_attacks` over the anomaly-ranked queue at k = 10 %, 25 % | information-retrieval precision@k / recall@k |
| Chain of custody | `SHA-256` digest of each uploaded file, streamed in 1 MiB chunks, opened read-only | NIST FIPS 180-4 |

## Dataset Setup

This project uses the reviewed CICIDS2017 cleaned dataset for offline baseline
training and evaluation. See [baseline setup](docs/baseline.md) for checksum and
version requirements before training.

### Explicit download (only network step)

Retrieval is an operator command. Validation, cleaning, and training never fetch
data, so a missing dataset stays a reported error:

```bash
# credentials once: KAGGLE_USERNAME + KAGGLE_KEY, ~/.kaggle/kaggle.json, or kagglehub.login()
python scripts/download_dataset.py                   # download + provenance manifest
python scripts/download_dataset.py --force-download  # re-fetch and replace a reviewed record
```

- Files land in `data/kaggle/` (gitignored). The CSV is found by scanning the
  download tree — its filename is never assumed — and recorded in
  `data/provenance/cicids2017_cleaned.provenance.json` with source handle/URL,
  Kaggle version metadata (`unavailable` is reported, never guessed), retrieval
  time, the actual path, size, and streamed SHA-256.
- An existing download is reused only when its identity (handle, CSV path, size,
  SHA-256) and every available version field match the manifest; a mismatch
  fails with `PROVENANCE_MISMATCH` and overwrites nothing without
  `--force-download`.
- Distinct failures: `CREDENTIALS_MISSING`, `NETWORK_FAILURE`,
  `SERVICE_FAILURE`, `DATASET_NOT_FOUND`, `KAGGLEHUB_MISSING`, `CSV_NOT_FOUND`,
  `CSV_AMBIGUOUS` (resolve with `--csv-path`), `SOURCE_PROTECTED`.
- `data/sample/cicids2017_cleaned.csv` is protected: the download never writes,
  replaces, or re-records it.

### Validate, then clean (offline, explicit)

```bash
# read-only report; no cleaning, no fitting (107 negative-measurement rows and
# duplicate rows stay in the file as findings for review)
python scripts/train_baseline.py --validate-only --data '<csv.path from the manifest>'

# separate offline step: refuses to run without a matching provenance manifest
python scripts/clean_dataset.py                        # source = the manifest's csv.path
python scripts/clean_dataset.py --data '<csv.path>' --chunk-rows 20000
python scripts/clean_dataset.py --force                # replace a mismatching ledger/record
```

- Policy `cicids2017-offline-cleaning` v1.0.0 excludes, from offline training and
  evaluation only: finite negative values in the 11 required features, exact
  full-row duplicates beyond the first occurrence, and every row of an 11-feature
  vector whose `Attack Type`/`Label` conflicts. Nothing is imputed, clipped, or
  relabelled; a row may carry several reasons, so the union (`unique_rows`) is
  always ≤ the sum of `by_reason`.
- Publishes `data/provenance/cicids2017_cleaning_ledger.csv` (source row index +
  reasons, deterministic bytes with a recorded SHA-256) and
  `data/provenance/cicids2017_cleaning.json` (policy version, source identity,
  per-column counts, overlaps, retained rows, ledger digest). No cleaned CSV is
  written: `ml.cleaning.load_eligible_frame()` derives the eligible view from the
  immutable source at load time and keeps source row indexes.
- Two chunked passes, so memory does not scale with the 717 MB file, and counts
  never depend on `--chunk-rows`. Refusals include `PROVENANCE_MISSING`,
  `PROVENANCE_MISMATCH`, `SOURCE_SHA_MISMATCH`, `LEDGER_MISMATCH`,
  `RECORD_MISMATCH`, `COUNT_MISMATCH`, `SOURCE_PROTECTED`.
- Live inference is unaffected: uploads keep duplicates and finite negative rows.
  The historical evaluation script now splits before scaling and fits the scaler
  on training rows only.

### Train

```bash
# copy dataset_version and csv.sha256 from the manifest
python scripts/train_baseline.py --dataset-version '<version.value>' --expected-sha256 '<csv.sha256>'
```

Manual alternative: download from
https://www.kaggle.com/datasets/ericanacletoribeiro/cicids2017-cleaned-and-preprocessed
and place the file at `cyber-triage-tool/data/cicids2017_cleaned.csv`
(label column: `Attack Type`; benign rows are `Normal Traffic`).

The `data/` folder is gitignored — never commit the CSV (~717 MB, 2.52M rows)
or its `.zip` to this repo.

## Reproducible Evaluation

`scripts/run_evaluation.py` is a historical offline split experiment. It shares
metric helpers with the API, but its fitting and preprocessing differ from the
new fixed-baseline upload evaluation. It never publishes the production bundle.
Its prior outputs are historical evidence, not Phase 1 baseline metrics:

```bash
python scripts/run_evaluation.py                 # full dataset (~2.52M rows)
python scripts/run_evaluation.py --rows 400000   # faster subset for iteration
```

Outputs (committed):

- `evaluation/results.json` — full metric bundle (accuracy, precision, recall,
  F1, ROC-AUC, confusion matrix, Top-K triage recall) + run metadata
- `evaluation/artifacts/confusion_matrix.png`
- `evaluation/artifacts/roc_curve.png`
- `evaluation/artifacts/topk_recall_curve.png`

Metric references: ROC-AUC — T. Fawcett, "An introduction to ROC analysis"
(2006); precision/recall/F1 — Sokolova & Lapalme, "A systematic analysis of
performance measures for classification tasks" (2009).

Historical committed run (full dataset, 1,829,580 rows after cleaning; unsupervised
IsolationForest on the 11 features above): accuracy **0.746**, ROC-AUC **0.620**,
top-25 % triage recall **0.304**. This is a historical run, not the current frozen
holdout. Current reproduced IF test values are accuracy **81.55%**, ROC-AUC
**0.7568**, and IF-only Top-25% recall **70.85%** (345,892 records). The separately
calibrated decision threshold achieved 82.24% accuracy but remains experimental.
The model-bound benign-training-range rule policy preserves 60/40 scoring and
restores Top-25% fusion recall from 14.65% to 70.85% on this previously inspected
test set. It demonstrates no extra Top-K benefit over IF alone and no external
generalization improvement. See the hardening report for gates and limitations.

## Current Limitations

- Live mode is the default. Evidence, artifacts, case analysis, review actions
  and report history use saved data. Analyst confidence is not inferred from a
  triage score; cross-dataset generalization remains a measured limitation.
- Disk images are uploaded from the Evidence tab. Scope is allocated/default
  streams; deleted-file recovery and segmented EWF web upload are unsupported.
- Native PCAP aggregation is simplified and needs validation; use compatible
  CICFlowMeter flow CSV exports for reliable baseline feature semantics.
- Threat-intel lookups (OTX / VirusTotal) require `OTX_API_KEY` / `VT_API_KEY`;
  without them those providers are skipped.
- Forensic parsers depend on optional native libraries (yara-python, pytsk3,
  python-registry, python-evtx); `/api/forensics/capabilities` reports what is
  available on the host.
- API token checks apply consistently when `CYBER_TRIAGE_API_TOKEN` is set;
  CORS defaults to local frontend origins. The access screen accepts that token,
  but real user identity and case authorization remain unimplemented.
- Flask debug defaults off. Dedicated host anomaly models, rolling drift
  telemetry, and reviewed retraining workflows remain future work.

## Contributors

Pull requests welcome. Please open an issue first to discuss changes.
