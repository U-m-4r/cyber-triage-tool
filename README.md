# Cyber Triage Tool

Review, prioritize, and document evidence in a case workspace. The React frontend
uses a Flask API backed by MongoDB. Case intake records the evidence SHA-256,
persists analysis and coverage, and makes saved findings available for review
and PDF generation.

## Run locally

From the repository root on Windows, with
[the pinned Python](.python-version), [the pinned Node](.node-version), and MongoDB
running on loopback port 27017:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements/dev.txt -r requirements/network-ml.txt
npm --prefix frontend ci --ignore-scripts
if (-not (Test-Path -LiteralPath .env)) { Copy-Item -LiteralPath .env.example -Destination .env }
.venv\Scripts\python.exe -m scripts.acquire_network_models
.venv\Scripts\python.exe -m flask --app backend.app check-config
.venv\Scripts\python.exe -m flask --app backend.app init-db
.venv\Scripts\python.exe -m backend.app
```

Copy `.env.example` only on initial setup. Keep an existing `.env` and review its
settings instead. Acquiring the reviewed network bundles is only necessary for
network model workflows. Optional native bindings, isolated tests, and archive
configuration are documented in [Development and verification](docs/development.md).

In a second terminal, run `npm --prefix frontend run dev` and open
[localhost:5173](http://localhost:5173). Vite proxies `/api` to Flask on port
5001. The access screen validates the configured shared API token when one is
required. Open **Cases**, create or select a case, and choose the evidence type
under **Evidence**. Use **Artifacts** and **Analysis & triage** to inspect saved
results. Use **Reports** to generate a PDF from the saved case or download a
previously archived PDF.

## Supported workflows

| Evidence | Processing |
| --- | --- |
| Compatible CICIDS2017 or CSE-CIC-IDS2018 flow CSV | Frozen Isolation Forest or XGBoost, with separate model decisions and review risk |
| Native EVTX and registry hives, supported exports and captures | Source-specific fields, bounded parsing, and forensic rules |
| Supported PE files | Static EMBER2024 LightGBM classification when configured, alongside applicable rules and YARA |
| Supported disk images | Bounded, read-only filesystem traversal and scanning of eligible file content. Segmented EWF requires the separate local workflow. |

Check the Evidence view or `GET /api/forensics/capabilities` for what is available
on the current machine. Coverage distinguishes a completed examination with
zero matches from skipped, unavailable, and failed analysis. The investigator
controls case status separately from ingestion status.

The reviewed CICIDS2017 holdout results, internal scoring experiment, and
limits on comparison are in [Project hardening](docs/project-hardening.md#network-scoring-measured-change-and-its-limits).
Use that record and the associated saved evaluation when citing metrics. An API
evaluation measures the submitted labeled rows. New successful case intakes and
reports retain originals in the configured archive. Back up the archive together
with MongoDB.

## Project references

- [Architecture](ARCHITECTURE.md) covers module ownership, data flows, and guardrails.
- [Flask API](docs/flask_api.md) lists routes, request contracts, and error handling.
- [Frozen CICIDS2017 baseline](docs/baseline.md) covers deployment, provenance, and offline reproduction.
- [Scoring and evaluation formulas](FORMULAS.md) explains implemented metrics and review policies.
- [Native EVTX](docs/evtx-upload.md), [NTFS and EWF](docs/ntfs-ewf.md), and [Static PE analysis](docs/pe_malware.md) cover evidence-specific workflows.

Run `.venv\Scripts\python.exe scripts/check.py --all` for the default project
checks, backend tests, frontend tests, and production build. The
[dedicated MongoDB tests](docs/development.md#test-database-isolation) run separately.
