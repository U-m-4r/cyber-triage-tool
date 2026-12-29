# Flask API

The default local base is `http://127.0.0.1:5001/api`. Flask registers the four
blueprints described below. When a shared API token is configured, send it as
`Authorization: Bearer <token>` or `X-API-Key`. The public probes are
`/api/health`, `/api/ready`, and `/api/forensics/capabilities`.
Errors use `{"error":{"code":"...","message":"..."}}`. Intake errors may
also include `overall_scan_status` and `warnings`.

## Case queries and review

| Method and route | Contract |
| --- | --- |
| `GET /api/cases` | Paginated live case listing with supported filters and sort order. |
| `POST /api/cases` | Create a validated case from a JSON object. |
| `GET /api/cases/<case_id>` | Saved case with current findings and separate workflow `status` and `ingestionStatus`. |
| `GET /api/cases/<case_id>?view=timeline` or `?view=ioc-graph` | Case with a projected `visual` object (`view`, `records`, `truncated`). Returns up to 5,000 timestamp records or 150 relationship records by descending risk and artifact ID for ties. Skips custody and screening previews. |
| `PUT /api/cases/<case_id>` | Apply permitted case changes from a JSON object. |
| `POST /api/cases/<case_id>/notes` | Append a note using `{"text":"..."}`. |
| `GET /api/artifacts` | Paginated artifacts. Supports `caseId` or `case_id`, `type`, `severity`, `from`, `to`, `q`, and `view`. Views `all`, `if_anomaly`, `network_flags`, and `rule_matches` filter before pagination. |
| `PUT /api/cases/<case_id>/artifacts/<artifact_id>/review` | Set boolean `reviewed` and an optional `note`. Returns the finding and review history. A review does not change risk. |
| `GET /api/activity` | Persisted activity feed. |
| `GET /api/dashboard` | Aggregate counts, recent activity, and ten open case summaries with up to five ranked findings each. Use case detail for custody, intake results and analyst notes. |
| `GET /api/triage/<case_id>` | Saved case triage summary. |

## Evidence intake

All three intake uploads use multipart field `file` and accept optional
`caseId`. A case-scoped request requires a live case in an available database.
Inspect returned persistence fields before treating an analysis-only result as
saved. The upload size limit defaults to 128 MiB for the whole multipart
request. Per-parser limits are separate and visible in capabilities.

| Method and route | Contract |
| --- | --- |
| `POST /api/analyze` | Analyze compatible flow CSV. Accepts `detector=baseline\|supervised` and dataset selection for the CICIDS2018 adapter. Returns a summary, up to 100 response artifacts, model metadata, coverage and custody. Labeled input may also produce evaluation metrics. |
| `POST /api/ingest` | Parse supported exports or captures, with optional multipart `kind`. Returns artifacts, summary, stored count, custody, and screening information. A compatible network input uses the selected frozen model. |
| `POST /api/forensics/ingest` | Screen supported native evidence such as EVTX, registry hives, disk images, and PE files. Return parsing and scanner coverage, analyzed artifacts, findings and custody. |
| `GET /api/ingestions` | Paginated saved intake records. |
| `GET /api/cases/<case_id>/evidence/<intake_id>/original` | Download verified archived bytes. Returns 410 for an original that is unavailable and 409 on archive integrity failure. |
| `GET /api/forensics/capabilities` | Available parsers, optional scanners and providers, and effective limits. |
| `GET /api/forensics/rules` | YARA inventory including disabled rules, active count, ruleset identity, editable source, revision and base ID, plus the separate forensic heuristic inventory. |
| `POST /api/forensics/rules` | Save one rule with JSON fields `text`, `enabled`, `revision` and `base_id` from the current inventory. Supply `name` for edits and toggles. Returns the updated inventory, 400 for invalid rules or 409 for stale edits. |

Duplicate successful case intakes reuse the existing intake when the same
identity is found. Failed publication rolls back writes where possible or
retains a recoverable state. See [custody and recovery](development.md#evidence-custody-and-recovery).

## Models, readiness, and evaluation

| Method and route | Contract |
| --- | --- |
| `GET /api/health` | Liveness, database status, and model readiness. |
| `GET /api/ready` | 200 when MongoDB and the configured default network detector are ready. Otherwise 503. |
| `GET /api/session` | Validate access to the configured API. |
| `GET /api/model` | Current detector inventory, default, artifact provenance, and decision thresholds. |
| `GET /api/model/supervised` | Supervised model availability and metadata. |
| `POST /api/model/attack-family` | Conditional attribution for supported network features sent as JSON or an uploaded CSV. |
| `POST /api/triage/signals` | Derive a triage recommendation from structured detector signals. |
| `POST /api/evaluate` | Evaluate the selected frozen network detector on uploaded labeled rows. |
| `GET /api/evaluations` | List validated saved evaluation sources. |
| `GET /api/evaluations/<key>` | Retrieve one validated saved evaluation source. |

Evaluation takes multipart `file`, an optional detector selector, and an
optional `label_column` query override. `records.train` is always zero.
`evaluation_mode` identifies `fixed_baseline` or `fixed_supervised`. The
response carries observed metrics and the selected model metadata. The
supervised path accepts an explicit supported threshold override for eligible
inputs. External dataset analysis rejects threshold overrides. Requests do
not fit or save estimators or establish holdout independence.

## Reports

| Method and route | Contract |
| --- | --- |
| `POST /api/report` | Generate a PDF for the current saved case from JSON `{"caseId":"..."}`. |
| `GET /api/report/<case_id>` | Generate and download a new report via the legacy URL. |
| `GET /api/reports/<case_id>` | List up to 20 recent report records. |
| `GET /api/reports/<case_id>/<report_id>` | Return the original archived PDF after SHA-256 verification. |

New reports save the PDF bytes and the case snapshot. A generation request
returns 409 if intake or reanalysis is incomplete or the case changes while
being read. Archived downloads return 410 when the historical PDF was never
archived and 409 on integrity failure. PDF and evidence downloads are
attachments. The frontend uses its authenticated download path for both.
