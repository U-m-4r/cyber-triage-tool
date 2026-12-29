# Cyber Triage Tool architecture

This is the project’s architecture reference. Runtime contracts live in the
source and tests linked here. Setup and verification are in
[Development and verification](docs/development.md), and the full route
inventory is in [Flask API](docs/flask_api.md).

## Stack and entry points

- **Frontend** uses React 19, React Router 7, JSX, Vite 8, and CSS.
  [main.jsx](frontend/src/main.jsx) mounts the router and
  [App.jsx](frontend/src/App.jsx) defines routes. Vite serves port 5173 and
  proxies `/api` to the local Flask dev server on port 5001.
- **Backend** uses Python, Flask, Flask-CORS, PyMongo, and ReportLab.
  [backend/app.py](backend/app.py) exports `app` and `create_app`. It configures
  request hooks and errors, registers blueprints, and exposes `check-config`,
  `init-db`, and `recover-intake`. Startup does not seed, fit models, or
  initialize database indexes.
- **Detection** uses NumPy and pandas for data handling, scikit-learn Isolation
  Forest and optional XGBoost for compatible network flow CSVs, and optional
  EMBER2024 LightGBM for static PE classification. Native engines cover
  supported EVTX, registry, image, and capture inputs.

## Directory ownership

| Path | Responsibility |
| --- | --- |
| [frontend/src](frontend/src) | Case workflow, dashboard, evaluation viewer, validated API transport, and authenticated downloads. |
| [backend/routes](backend/routes) | HTTP contracts. `shared.py` implements shared intake and response helpers. |
| [backend/integration.py](backend/integration.py) | Case validation, intake publication, recovery records, saved findings, and the shared case-summary aggregation. |
| [backend/screening.py](backend/screening.py) | Evidence-type dispatch, bounded parser and disk workers, scanner applicability, and coverage aggregation. |
| [backend/archive.py](backend/archive.py) | Content-addressed evidence, PDF, and snapshot storage with integrity-checked reads. |
| [backend/reports](backend/reports) | ReportLab layout, case sections, and EVTX sections. `backend/report_generator.py` is the PDF entry point. |
| [forensics](forensics) and [ml/ingestion](ml/ingestion) | Native engines and normalized export/capture parsers. |
| [ml](ml), [rules](rules), and [models/network-artifacts.json](models/network-artifacts.json) | Model inference, separate forensic and YARA rule sets, scoring policy, and pinned network artifact identities. |
| [evaluation](evaluation), [tests](tests), and [frontend/tests](frontend/tests) | Shared metrics, saved experiment results, backend verification, and frontend contract tests. |
| [scripts](scripts) | Explicit acquisition, offline research, integration verification, report diagnostics, and operator actions. |

## Blueprint boundaries

| Blueprint | API ownership |
| --- | --- |
| [cases](backend/routes/cases.py) | Case CRUD, artifact queries and review, notes, triage summaries, dashboard, and activity. |
| [intake](backend/routes/intake.py) | Network analysis and evidence intake, ingestion history, original downloads, capabilities, and rule inventory. |
| [models](backend/routes/models.py) | Model selection and metadata, readiness, session checks, evaluation, and optional attack-family and signal endpoints. |
| [reports](backend/routes/reports.py) | Generation from the saved case, archive download, and saved report history. |

JSON routes return structured objects and errors. The frontend rejects an
unexpected response type and validates the case identity and field shape
before rendering a loaded case. A missing case and an unavailable API take
different UI paths. No automatic sample-data fallback exists. The server
labels legacy demo cases and excludes them from live listings.

## Intake, review, and reporting

1. [IntakePanel](frontend/src/components/case/IntakePanel.jsx) sends multipart
   evidence through [apiClient.js](frontend/src/services/apiClient.js).
   The backend checks the case and upload bounds and records SHA-256 of the
   submitted bytes before processing.
2. The selected parser or frozen detector emits source-specific fields.
   The screening result records which items were examined, matched, skipped,
   unavailable, or failed. Native disk scans inspect supported allocated file
   streams read-only in a bounded worker. Supplementary YARA on a container
   describes the container. Files found on disk retain their own paths and
   applicable scanner results.
3. `persist_intake` saves the original, artifacts, IOC relationships, and
   intake receipt. Completed duplicate intakes can be reused. Failed writes
   are rolled back where possible or marked recoverable. `refresh_case_summary`
   computes saved counts and risk from MongoDB for intake and explicit EVTX
   reanalysis. New case writes store priority artifact IDs and per-source
   scanner summaries with counts and peak risk. Screening finding previews
   live in intake receipts or EVTX analysis revisions. Case detail reads
   resolve those previews and still support older inline records. A new
   intake removes older inline copies only when they match a retained preview.
   The dashboard sums compact `artifactPriorities` and `artifactTypes` counts
   from all live cases, including closed cases. Missing or inconsistent
   distributions fall back to grouping the affected cases' artifacts on read.
   For older installations, run `python -m scripts.backfill_dashboard` once
   to add missing type counts after checking saved priorities and totals.
4. The workspace refetches on case or tab changes, relevant return-to-window
   events, and after upload succeeds or fails. Investigator workflow status is
   separate from ingestion completion and recovery warnings.
5. The report route reads current saved findings and event summaries, checks
   that analysis is complete and consistent, then archives the PDF and case
   snapshot. Opening a historical archive verifies the saved bytes without
   rerunning analysis or generating a replacement. `backend/report_generator.py`
   caps finding details at 30 across a PDF, with limits of 10 priority findings,
   10 matching events, and 20 screening findings, including at most 3 per
   source. Scanner and case totals remain visible, with omitted counts in each
   section. Evidence identities and coverage summaries remain available for every
   source.

EVTX reanalysis is an explicit operator action through
[scripts/reanalyze_evtx.py](scripts/reanalyze_evtx.py). It checks the saved
evidence digest and record identity, updates the corresponding artifacts,
and keeps prior analysis in revision history. Case reads and report downloads
never initiate reanalysis.

## Scoring and evaluation

- Network inference uses the selected bundle’s feature order, fitted scaler,
  and binary decision boundary. Detector output, review priority, and
  classification accuracy have separate meanings.
- Forensic rules score supported host and file records using actual fields.
  Completed no-match records can score zero. YARA and PE results have
  evidence-specific semantics. Unavailable scanners contribute coverage
  limitations.
- The YARA rules page manages workspace-wide changes through the intake
  blueprint. MongoDB stores overrides in `yara_settings` per configured rules
  directory. Uploads and disk workers compile enabled rules and record the
  effective ruleset ID. The five bundled definitions remain available for
  restoration. Rule management uses the same access policy as other workspace
  edits. Existing results keep their recorded ruleset.
- [Static PE classification](docs/pe_malware.md) uses a 4 MiB worker input
  ceiling for standalone uploads and complete files read from disk images.
  Deployments can lower that ceiling. The Issue 7 evaluation keeps its
  original 2 MiB eligibility subset for reproducibility.
- [FORMULAS.md](FORMULAS.md) explains network fusion, review floors, priority
  bands, and shared evaluation calculations. [evaluation/evaluate.py](evaluation/evaluate.py)
  owns the API metric calculation. The dashboard reads validated saved
  evaluations through the models blueprint.
- Label-based upload evaluation uses the retained rows from the upload.
  Offline holdouts, external experiments, and research-only candidates keep
  their own provenance and limits. Use [measured results](docs/project-hardening.md)
  for performance claims.

## Legacy patterns to keep out

- Route implementations in `backend/app.py`, duplicate case-summary formulas,
  and circular imports between intake persistence and reanalysis.
- Mock fallback after an API error, sample-case seeding on startup, and
  demo data mixed with live case totals.
- Training or publishing models inside upload routes, loading a bare legacy
  `.pkl` as a production bundle, or silently switching the selected detector.
- Treating project risk bands as CVSS, a review score as probability, or
  missing scan coverage as a clean verdict.
- Automatic reanalysis on refresh, reconstruction of historical originals,
  and score or report changes without recorded evidence.
