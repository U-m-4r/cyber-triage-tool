# Development and verification

Use the versions in [.python-version](../.python-version) and
[.node-version](../.node-version). Run the commands from the repository root.
PowerShell examples use the virtual environment directly. On Unix use
`.venv/bin/python`.

## Install

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements/dev.txt -r requirements/network-ml.txt
npm --prefix frontend ci --ignore-scripts
```

[Runtime requirements](../requirements.txt) use the repository dependency
constraints. The development manifest adds test and verification tools.
[Network ML](../requirements/network-ml.txt) adds XGBoost. Install
[optional native dependencies](../requirements/optional.txt) for EVTX, registry,
disk-image, YARA, and capture workflows supported on the host.
[EWF](ntfs-ewf.md) and [PE classification](pe_malware.md) have separate setup
requirements. Check `/api/forensics/capabilities` for effective availability
and limits. Use [the baseline guide](baseline.md) to acquire the reviewed
bundles for network inference.

## Configure and run

Copy [.env.example](../.env.example) to `.env` for a fresh checkout and keep
credentials out of Git. Start your local MongoDB on loopback port 27017. The
default database is `cyber_triage`. The application factory does not initialize
MongoDB indexes at import time. Run the management command explicitly.

```powershell
.venv\Scripts\python.exe -m flask --app backend.app check-config
.venv\Scripts\python.exe -m flask --app backend.app init-db
.venv\Scripts\python.exe -m backend.app
```

The dev server binds `127.0.0.1:5001`. `python backend/app.py` and the WSGI
entry point `backend.app:app` are supported. Production configuration requires
a shared API token, explicit origins, and disabled debug mode. The shared token
is an application access control and represents no individual user identity.

In a second terminal, run `npm --prefix frontend run dev`. Vite serves port
5173 and proxies `/api` to `127.0.0.1:5001`. See
[frontend/.env.example](../frontend/.env.example) for changing the API base or
dev proxy target. The browser session holds the access token when required.
The dashboard always uses the configured API. Legacy demo records are marked
by the server and excluded from live case lists.

## Evidence custody and recovery

Keep the configured archive and MongoDB backed up together. The archive defaults
to `storage/` and retains new successful case evidence, report PDFs, and report
snapshots. Preserve older evidence externally when an original is unavailable.
Temporary upload cleanup does not remove archived originals. See
[archive behavior and limits](project-hardening.md#preservation-and-reports).

Interrupted intake publication may leave a recoverable record. Review its
warnings before running the recovery command with the affected intake ID. It
refuses recovery while the owning process is active or cannot be verified.

```powershell
.venv\Scripts\python.exe -m flask --app backend.app recover-intake IN-EXAMPLE
```

EVTX reanalysis is a separate operator action. Pass the case ID and the
hash-matching native EVTX file to `scripts.reanalyze_evtx`. The command requires
a complete parse and matching saved record identities. It preserves prior
analysis in revision history and refuses incompatible records or changed
container IOC results. See [native EVTX upload](evtx-upload.md).

## Verification

```powershell
.venv\Scripts\python.exe scripts/check.py
.venv\Scripts\python.exe scripts/check.py --all
.venv\Scripts\python.exe -m pytest -q
npm --prefix frontend run check
```

The default check validates syntax, dependencies, scoped Ruff checks and
formatting, and app configuration. `--all` adds pytest and the frontend test
suite and Vite build. The [default CI workflow](../.github/workflows/verify.yml)
uses these checks. The [native workflow](../.github/workflows/native.yml)
provides a dedicated MongoDB service for opt-in integration tests.

## Test database isolation

Ordinary pytest blocks network and disables MongoDB. Integration tests use a
dedicated loopback MongoDB instance on port 27018 and create isolated,
ownership-checked test databases. Provision it separately from investigation
MongoDB on 27017.

```powershell
$env:TEST_MONGO_URI = 'mongodb://127.0.0.1:27018'
.venv\Scripts\python.exe -m pytest -q --run-integration
```

Tests that use the native EVTX or primary disk image may require a local
fixture. Read the skip reason before selecting an existing file. Keep raw
evidence and generated test artifacts out of Git.

For a controlled file-level YARA check, run
`.venv\Scripts\python.exe -m scripts.verify_file_yara` with the optional
disk and YARA dependencies, `pyfatfs==1.1.0`, and `setuptools<81`.
[The verification script](../scripts/verify_file_yara.py) builds a harmless
FAT12 fixture and checks a marker and a negative file. Run it from a disposable
checkout if preserving the original Issue 1 receipt, since the script writes
`test-results/issue-1/actual-api-result.json`.
For an end-to-end NTFS fixture, use the procedure in the
[Issue 8 verification record](../test-results/issue-8/REPORT.md#reproduction).
