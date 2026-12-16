# Architecture and roadmap

## Current layout (2.1)

The current tool is deliberately a self-contained PowerShell script for straightforward copying and WinRM execution.

```
Audit-IISSecurity.ps1
  controller
    parameter sets → AD or explicit targets → bounded parallel WinRM jobs
  worker
    OS and update inventory → file evidence → reboot chronology
    IIS configuration and workers → optional threat triage → WUA
    per-CVE evidence and overall status
  aggregation
    per-target results → CSV snapshots → final JSON and HTML
```

The worker runs locally or on authorized targets. Reports are written by the controller. No external telemetry is implemented. Configuration reads and process inventory are evidence collection, not exploit validation. The script can contact the configured update source when online WUA search is enabled.

## Planned next version (not implemented)

- External schema-versioned baseline JSON with source provenance and explicit OS servicing branch/architecture selectors.
- Separate collector, evaluator and reporting modules with a backward-compatible CLI.
- Distinct patch, configuration, restart, scan coverage and incident triage status fields; do not hide urgent findings behind a single overall label.
- Better local/offline update evidence and an approved solution for WUA remote restrictions.
- Unit tests for unknown baselines, supersedence, missing features, pending reboot and inaccessible files.
- Sanitized report fixtures, CSV formula-injection defense, versioned JSON schema and reproducible Windows integration tests.
- Release signing/checksums and verified update-baseline workflow.

Do not create empty module/baseline placeholders that imply implemented capabilities. Introduce them together with working code and tests.

## Restart evidence pipeline (v2.2)

General registry indicators and WUA reboot flag are independent of patch chronology. Both Event ID 19 channels and WUA history are collected, with a bounded installed-CBS-package fallback; QFE date-only evidence remains distinguishable. Parent/component mapping is OS-build-specific. Chronology and coverage are exported separately from patch and incident findings.

An optional local SYSTEM task reads only the reboot flag when direct remote COM fails. It is not enabled by default; no task payload or output file is written. Cleanup is best-effort if the run is forcibly interrupted. Full WUA search and history retain their original direct-call paths.
