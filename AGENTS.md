# Repository instructions

Read [ARCHITECTURE.md](ARCHITECTURE.md) before making changes. Trace the affected
entry point, data flow, and tests from that reference, then check the source
for the current contract.

- Keep `backend/app.py` focused on app construction, hooks, management commands,
  and blueprint registration. Put endpoint logic in the owning blueprint.
- Reuse `backend.integration.refresh_case_summary` for persisted case counts
  and risk. Keep ingestion completion, recovery, and investigator workflow status
  separate.
- Keep evaluation consumers, tests, and documentation aligned with
  `evaluation/evaluate.py`. Preserve model identity, provenance, thresholds,
  and the distinction between uploaded results and independent holdouts.
- Keep live React state backed by the API. Demo fixtures belong only in an
  explicitly isolated and labeled demo workflow. Never fall back to mock data
  after a request fails or silently substitute a different model.
- Keep evidence archives and historical report bytes immutable through
  application workflows. Reanalysis requires an explicit operator action and
  a hash-matching original. Preserve scanner coverage and measured zero separately.
- Keep fitting and experimental outputs outside upload handlers. Use isolated
  test data and the dedicated MongoDB test instance documented in
  [Development and verification](docs/development.md#test-database-isolation).
- Never restore retired architecture diagram generators or regenerate their
  legacy HTML, PDF, or PNG outputs. Base any new architecture diagram on the
  current source and [ARCHITECTURE.md](ARCHITECTURE.md).
