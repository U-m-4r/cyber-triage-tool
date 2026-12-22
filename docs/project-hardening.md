# Project hardening — 22 November 2026

This describes the current local implementation. Earlier Issue reports and PDF
figures remain historical evidence. No original investigation artifacts, saved
scores, model binaries or decision thresholds were rewritten by this work.

## Correctness and recovery

- EVTX findings prefer the actual `TimeCreated`. Ingestion time is a labelled
  fallback. Single-case reads hydrate cached findings from canonical artifacts;
  no historical event payload is silently edited.
- New intakes have a durable receipt, deterministic artifact IDs and idempotent
  writes. Repeating the same evidence, kind, case and analysis configuration
  reuses a completed intake. Failed writes resume without duplicate artifacts,
  evidence sources, custody entries or intake activity events.
- An optional `Idempotency-Key` binds a deliberate request identity; using that
  key for different evidence/configuration returns a conflict. Omit the header
  for normal automatic content/configuration reuse. A different explicit key
  permits a deliberate separate intake, rather than silently discarding it.
- Per-case publication locks serialize intake summary updates. Incomplete new
  intakes are visible in the case and block new report generation. The journal
  is recoverable multi-document persistence, not an ACID transaction: partial
  records can remain visible with the recovery warning until retried.
- A crashed process cannot keep the case permanently locked: stop the owning
  backend process, then run `python -m flask --app backend.app recover-intake
  IN-...` and retry the original upload. This command verifies that the recorded
  local process no longer exists before changing its receipt/releasing its lock.
  An unverifiable owner requires manual reconciliation, not unsafe takeover.

## Native processing

Disk-image API scans run in `backend.disk_worker`. The parent enforces the full
wall-clock limit around native opening, enumeration, reading and scanning; on
timeout it terminates the worker tree and saves no completed/zero-match result.
The lower-level forensic library retains cooperative limits for explicit local
tooling. Allocated default streams are supported; deleted-file recovery, ADS,
logical LEF and segmented EWF web upload are not claimed.

Offline PCAP reading uses Scapy's raw file reader, without importing live
Windows/Npcap interface discovery. Ethernet (including VLAN tags) and raw IPv4
address-pair summaries are supported. Unsupported links, invalid headers and
missing timestamps are excluded and reported. These are not validated
CICFlowMeter five-tuple features and are not sent to the network ML models.

## Preservation and reports

New successful intakes preserve exact original bytes in a content-addressed
`storage/evidence/` archive. New reports preserve original PDF bytes and the
JSON case/event snapshot used to generate them under `storage/pdf/` and
`storage/snapshot/`. Atomic create-without-replacement prevents application
overwrites; every download recomputes SHA-256. This is application-level
immutability and tamper detection, not hardware WORM storage.

Back up **both MongoDB and `storage/` together**. Never delete that directory
as a temporary-file cleanup. It is ignored by Git and contains private evidence.
An archive failure never confirms successful persistence/generation. Orphaned
content-addressed blobs after a failed receipt write are retained for recovery;
there is no automatic destructive cleanup.

The authenticated evidence download returns an attachment, never executes or
serves recovered content inline. Original files deleted by older versions and
historical metadata-only PDFs cannot be reconstructed. They remain explicitly
unavailable; downloading a historical report never substitutes a new PDF.

## Examiner review

Artifacts can be marked reviewed or reopened from Artifacts and Analysis.
Review state, server timestamp and an append-only transition history are saved
atomically on the canonical artifact. Repeating the same state is idempotent.
Neither review action changes model decisions, risk, severity or case workflow
status. Shared-token/development access identifies a workspace operator, not a
verified individual examiner; per-user authorization remains outside this scope.

## Network scoring: measured change and its limits

The approved CICIDS2017 IF model, fitted scaler, eleven features and decision
threshold stay frozen. The independent `0.6 × anomaly + 0.4 × rules` formula and
rule weights are unchanged. New matching-model CICIDS2017 analyses use
`ml/policies/network_rule_policy_v1.json`: high packet rate, duration and byte
rate are indicators only beyond their observed unique benign-training maxima;
the lower packet-size bound is zero and does not flag valid nonnegative flows.
This conservatively removes broad heuristic flags on ordinary training traffic.
Thresholds are learned from benign **training** values only, never test labels.

The first validation search failed the declared gates. A documented conservative
refinement passed: both Top-10% and Top-25% validation retrieval must be at least
IF-only retrieval and better than the old fusion. The selected policy was frozen
before its test comparison. This is exploratory work on a previously inspected
test partition, not a new independent evaluation. Numeric feature groups do not
prove host/time/site independence; float32 aliases across partitions remain a
documented limitation.

| Test population: 345,892 flows | Old fusion | New range-policy fusion | IF only |
|---|---:|---:|---:|
| Attack recall at 10% review | 4.60% | 15.10% | 15.10% |
| Attack recall at 25% review | 14.65% | 70.85% | 70.85% |

These are continuous-score rankings before two-decimal dashboard rounding.
There is **no demonstrated extra Top-K benefit over IF alone**. High network
classification accuracy, better rare-attack detection and external generalization
were not established by this policy. The frozen IF classification remains
81.55% accuracy / 70.76% recall / 0.7568 ROC-AUC on this test partition. The
separate threshold-only experiment reached 82.24% accuracy / 70.44% recall;
that decision-threshold change is still research-only and is not deployed.

Archived CICIDS2018 experiments show poor external attack recall. The application
now states this scope explicitly. The new heuristic policy is bound to the
approved model checksum and excluded from external-data and supervised paths.
Historical artifacts retain their original policy/scores. Explicit reanalysis
or a new comparison intake is required to obtain new analysis.

Reproduce into fresh directories, with the approved source CSV, cleaning ledger
and IF bundle present (no downloads or model training occur in this command):

```powershell
python -m scripts.calibrate_network_rules --output .test-artifacts/rule-search-new
python -m scripts.calibrate_network_rules --quantiles 0.9995 0.9999 1.0 --output .test-artifacts/rule-refinement-new
```

Each run records its protocol, all validation candidates, selection receipt and
test comparison. Existing output directories are refused rather than overwritten.

## Detection-rule coverage

`GET /api/forensics/rules` inventories actual compiled YARA rules, their source,
metadata, enablement and ruleset identifier; forensic heuristics are returned
separately. Upload UI exposes this inventory. Currently five rules compile:

| Rule | Category | Exact scope |
|---|---|---|
| EICAR_Test_File | Controlled demonstration | Standard harmless marker bytes |
| Suspicious_PowerShell_EncodedCommand | Starter demonstration/review | PowerShell plus encoded/hidden/bypass switch |
| Executable_Dropped_In_Temp | Starter demonstration/review | Temp executable path reference |
| PowerShell_Download_And_Expression_Execution | Investigation indicator | At most 1 MiB; PowerShell/pwsh, download primitive, expression-execution string co-occur |
| PHP_Direct_Request_Command_Execution | Investigation indicator | At most 1 MiB; PHP opener and direct GET/POST/REQUEST input to a listed OS-command function |

Both new rules have positive and negative harmless text tests against the actual
configured ruleset. Text is never executed. Co-occurrence may be documentation
or authorized administration; these are review indicators, not malware-family
attribution. Narrow literal/regex patterns can miss obfuscation, aliases,
unsupported encodings and larger files. A zero-match result is not a clean bill
of health. Supplementary container-byte matches do not identify an event/process.

## Verification

Full backend/native/MongoDB/lifecycle regression testing uses only disposable
databases on port 27018 and temporary model artifacts. Set
`EVTX_POSITIVE_FIXTURE` to the existing hash-preserved Sysmon sample to include
its genuine positive/no-match and audited reanalysis tests. The primary external
forensic-image integration remains conditional on its local manifest fixture.
Frontend service/coverage tests, production build, Python syntax, dependency
consistency, configured lint checks and whitespace checks are also required.
See the final run receipt under `test-results/project-hardening/` for actual
counts and any unavailable acceptance checks; source changes are local only.
