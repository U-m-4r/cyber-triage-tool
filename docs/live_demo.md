# Five-minute live demonstration

## Before the timer

Use the latest `main`. On a fresh checkout, follow
[development setup](development.md#install) for the Python and React
dependencies, including the optional native scanners. Follow the
[network bundle guide](baseline.md) and the
[PE model setup](pe_malware.md#setup-and-reproduction) to install the frozen
bundles. Use the existing Sysmon and CICIDS2018 inputs listed below. In a new
checkout, copy those inputs from your local demo files to the listed paths.

Create the harmless disk and its demo YARA rule locally if needed. This step
uses `pyfatfs==1.1.0` and `setuptools<81`.

```powershell
if (-not (Test-Path .test-artifacts/live-demo/pe-fixture/harmless-fat12.img)) {
    rtk proxy .venv/Scripts/python.exe -B -c "from pathlib import Path; from scripts.verify_issue2 import make_pe_fixture; make_pe_fixture(Path('.test-artifacts/live-demo/pe-fixture'))"
}
```

Run the startup commands from the repository root in three PowerShell windows.
The demo has a dedicated loopback MongoDB instance, database, and evidence
archive. Leave the terminals running until the presentation ends.

**Terminal 1 — MongoDB**

```powershell
$demoDb = New-Item -ItemType Directory -Force .test-artifacts/live-demo/mongo
rtk proxy 'C:\Program Files\MongoDB\Server\9.0\bin\mongod.exe' --bind_ip 127.0.0.1 --port 27018 --dbpath $demoDb.FullName
```

Wait for MongoDB to report that it is listening on port 27018.

**Terminal 2 — Flask and the frozen models**

```powershell
$env:APP_ENV = 'development'
$env:FLASK_DEBUG = 'false'
$env:CYBER_TRIAGE_TESTING = 'false'
$env:DB_MODE = 'mongo'
$env:MONGO_URI = 'mongodb://127.0.0.1:27018'
$env:MONGO_DB = 'cyber_triage_live_demo'
$env:CYBER_TRIAGE_ARCHIVE_DIR = (New-Item -ItemType Directory -Force .test-artifacts/live-demo/storage).FullName
$env:CYBER_TRIAGE_API_TOKEN = ' '
$env:SUPERVISED_DETECTOR_ENABLED = 'true'
$env:NETWORK_DEFAULT_DETECTOR = 'supervised'
$env:SCREENING_YARA_ENABLED = 'true'
$env:SCREENING_MAX_PE_BYTES = '4194304'
$env:YARA_RULES_DIR = (Resolve-Path .test-artifacts/live-demo/pe-fixture/rules).Path
rtk proxy .venv/Scripts/python.exe -m flask --app backend.app check-config
rtk proxy .venv/Scripts/python.exe -m flask --app backend.app init-db
rtk proxy .venv/Scripts/python.exe -m backend.app
```

This loopback demo uses a dedicated rules directory with the single
`Harmless_File_Marker` rule. The fixture contains a positive text marker and
two harmless native PE launchers. Static scanners inspect the files without
executing them.

**Terminal 3 — React**

```powershell
$env:BACKEND_PROXY_TARGET = 'http://127.0.0.1:5001'
$env:VITE_API_BASE_URL = '/api'
rtk proxy npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Open [service readiness](http://127.0.0.1:5173/api/ready) and confirm
`ready: true`, `mongo: connected`, and `network_supervised.status: ready`.
Open [forensic capabilities](http://127.0.0.1:5173/api/forensics/capabilities)
and check EVTX, disk-image, YARA, and PE ML availability and
`limits.max_pe_bytes: 4194304`. Keep the following paths ready for the file
picker. Paths under `.test-artifacts` are relative to the checkout.

| Evidence | Verified local file |
| --- | --- |
| Sysmon | `%USERPROFILE%\Downloads\UACME_59_Sysmon.evtx` |
| 60 CICIDS2018 flows | `.test-artifacts\issue4\demo.csv` |
| Harmless PE and YARA disk | `.test-artifacts\live-demo\pe-fixture\harmless-fat12.img` |

Verify the copied CICIDS2018 CSV using the SHA-256 in the
[60-record fixture manifest](../test-results/issue-4/demo-manifest-summary.json).
The Sysmon fixture SHA-256 is
`1de3775180143fd5d956bae48f572367534ae8c10f6ffbe98dd4b4e0e47e0fa1`.

## Five-minute walkthrough

Wait for the **Stored** confirmation after each upload. Keep all three files
in the same new case.

| Time | What to do and show |
| --- | --- |
| 0:00–0:30 | Open [Investigations](http://127.0.0.1:5173/cases). Choose **Create investigation**, enter a title such as `Mixed evidence demonstration`, click **Create case**, and open **Evidence**. |
| 0:30–1:25 | Under **Evidence type**, choose **Native forensic evidence (.evtx / hive / disk image)**. Select `UACME_59_Sysmon.evtx` and click **Upload and process**. Show **7 stored events**, the file SHA-256, and the case threat score of **75/100**. In **Artifacts**, point to **Elevated Process With Akagi Parent**, the Sysmon Event ID **1** finding for Record ID **2164889**. Explain that 75 is the forensic rule's review score. |
| 1:25–2:25 | Return to **Evidence**. Choose **CSE-CIC-IDS2018 external network-flow CSV**, select **XGBoost — Supervised Intrusion Detection**, and upload `demo.csv`. Show **60 stored flows**, **3 attack decisions**, **57 benign decisions**, and **CONDITIONALLY_COMPATIBLE**. Under **Selected detector provenance**, point to `xgb-bin-12ad91fa39` and the frozen decision threshold of approximately **0.43434**. These are decisions on the demo rows. |
| 2:25–3:30 | In **Evidence**, choose **Native forensic evidence (.evtx / hive / disk image)** again and upload `harmless-fat12.img`. Show **6 files scanned**, two benign LightGBM classifications, and the separate YARA match for `Harmless_File_Marker` in `/POSITIVE.TXT`. This illustrates how one disk image can supply independent file-level results. |
| 3:30–4:25 | Open **Reports** and click **Generate PDF Report**. Open the downloaded `CyberTriage_CASE-…pdf`. Match its case ID to the dashboard. Find Sysmon, XGBoost, and PE/YARA in the same PDF. Point out evidence SHA-256 and scan coverage. The rehearsal ended with **3 evidence sources**, **73 artifacts**, and **94.2/100 case risk** after network triage. The Sysmon finding keeps its own **75/100**. |
| 4:25–5:00 | Use the metrics below. Mention that evidence ingestion can show **COMPLETE** while investigation status remains examiner-managed. |

Generate and keep a local rehearsal PDF as a backup. Identify it as the
rehearsal report if you show it.

## Metrics to say aloud

| Detector and evaluation population | Accuracy | ROC-AUC |
| --- | ---: | ---: |
| Frozen network XGBoost, CICIDS2017 feature-group holdout of 345,892 flows | **99.77%** | **0.9999** |
| Frozen Isolation Forest, same holdout | **81.55%** | **0.7568** |
| Frozen PE LightGBM, 479,987 unique EMBER2024 Win32/Win64 benchmark identities | **98.12%** | **0.9983** |

- **PE at 4 MiB:** The size-budget replay recovered **167,889 of 240,000**
  malicious benchmark identities for **69.95% end-to-end recall**, counting
  unscanned and ineligible identities as missed. Coverage was estimated from
  feature-archive sizes and native header metadata. The model and 0.5 threshold
  were frozen. The accuracy and AUC above use the full benchmark.
- **Cross-capture domain shift:** “The tested CICIDS2018 captures had different
  traffic-feature distributions and attack mix from CICIDS2017, with only
  conditional extractor compatibility, and the frozen models recovered far
  fewer attacks on that external subset.”

Metric sources include the [paired CICIDS2017 holdout](../test-results/issue-3/REPORT.md),
the [external CICIDS2018 evaluation](../test-results/issue-4/REPORT.md), and the
[full PE benchmark](../test-results/issue-7/REPORT.md).
