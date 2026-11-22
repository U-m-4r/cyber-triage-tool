# Native EVTX upload

Choose **Cases > Evidence > Native forensic evidence > Upload and process**.
The service publishes its active limits at `/api/forensics/capabilities` under
`limits`, and the Evidence form displays them. HTTP upload size and parser size
are separate protections. Defaults are 128 MiB for HTTP requests and 16 MiB for
native EVTX/registry parsing; deployment configuration can change these values.
The HTTP limit covers the entire multipart request, including its overhead.

Oversized native evidence returns HTTP 413 / `PARSER_BYTE_LIMIT`, including the
configured byte maximum, before starting the parser. It is not stored as a
successful analysis. Keep the original file and export a smaller time range to
a new filename. Never overwrite the original evidence.

On Windows, this exports genuine Application events from the last 24 hours:

```powershell
$target = Join-Path $env:USERPROFILE 'Downloads/application-small.evtx'
if (Test-Path -LiteralPath $target) { throw 'Choose a new filename; evidence exists.' }
wevtutil epl Application $target '/q:*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]'
if ($LASTEXITCODE -ne 0) { throw 'Export failed' }
Get-Item -LiteralPath $target | Select-Object Length
Get-FileHash -LiteralPath $target -Algorithm SHA256
```

If oversized, use a new filename and a shorter interval (for example, 3600000
milliseconds for one hour). An export may contain no events: verify nonzero
parsed records, not just file existence or size.

The existing parser iterates EVTX records but accumulates normalized rows into
a DataFrame; the worker also serializes them for the parent process. This is
not a constant-memory streaming ingestion pipeline. Keep the byte protection,
100,000-record default cap and 60-second worker deadline. Parsing coverage must
explicitly report malformed records or incomplete enumeration as partial.

After upload, check the source SHA-256, stored count and parsing coverage in
Evidence; inspect EventID, TimeCreated and RecordID in the retrieved artifacts
and record details; review forensic-rule matches in Artifacts / Analysis & triage.
Reports > Generate PDF Report creates a report from the current saved case.
Zero rule or YARA findings are valid measured results, not proof of safety.
Container YARA matches do not identify a particular event record.

Native EVTX normalization provides event identity and timestamps. Current rules
explicitly recognize 1102 (audit log cleared), 7045 (service installation),
and 4625 (a single failed-logon review indicator). A 4625 event alone is not a
failed-logon threshold detection: that separate rule requires an
explicit FailedLogins value greater than five, which native normalization does
not aggregate. LoginHour is derived for 4624/4625 and can trigger the existing
odd-hour rule. No malicious activity is needed to verify rule logic in tests.

Keep personal EVTX records, API responses, database files and PDFs out of Git.
Use ignored `.test-artifacts/` for local verification receipts.
