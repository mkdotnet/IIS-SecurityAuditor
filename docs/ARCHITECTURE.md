# Architecture and roadmap

## Current layout (2.5)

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
- Further separation of incident triage from Overall; restart chronology and general reboot coverage are already separate in v2.2.
- Better local/offline update evidence and an approved solution for WUA remote restrictions.
- Unit tests for unknown baselines, supersedence, missing features, pending reboot and inaccessible files.
- Sanitized report fixtures, CSV formula-injection defense, versioned JSON schema and reproducible Windows integration tests.
- Release signing/checksums and verified update-baseline workflow.

Do not create empty module/baseline placeholders that imply implemented capabilities. Introduce them together with working code and tests.

## Restart evidence pipeline (v2.2)

General registry indicators and WUA reboot flag are independent of patch chronology. Both Event ID 19 channels and WUA history are collected, with a bounded installed-CBS-package fallback; QFE date-only evidence remains distinguishable. Parent/component mapping is OS-build-specific. Chronology and coverage are exported separately from patch and incident findings.

An optional local SYSTEM task reads only the reboot flag when direct remote COM fails. It is not enabled by default; no task payload or output file is written. Cleanup is best-effort if the run is forcibly interrupted. Full WUA search and history retain their original direct-call paths.

## Offline interactive report (v2.3)

The controller writes standalone CSV/JSON and embeds UTF-8 base64 summary and full detail JSON into the self-contained HTML. Browser code uses textContent and DOM construction (not untrusted innerHTML); exported data never becomes executable markup. The browser builds a selectable, sortable and filterable table, field/state help dialogs and local Blob downloads. It has no network dependencies. Full detailed data remains embedded regardless of visible columns.

The worker formats human timestamps in target-local Windows time to the minute but preserves precise UTC fields and original UTC comparison logic. Initial and final WUA reboot results are separate; successful fallback suppresses the obsolete Notes warning.

In v2.4, the worker queries IP-enabled network adapters locally via CIM and exports IPv4/IPv6 inventories plus coverage. The offline report embeds parallel English/Persian help catalogs; only explanatory paragraphs and recommended actions switch language and direction. Raw report field names and state codes remain stable.

## Optional controller-side network discovery

The single-file controller builds an authorized bounded IPv4 address plan from explicit CIDRs or private configured adapter subnets. It combines pre/post neighbor cache, existing audit identity, optional DHCP/import data, Nmap host discovery (native parallel fallback), bounded name resolution and AD candidate correlation. Results remain independent of patch audit rows and are embedded as base64 JSON with a separate safe DOM table. See [network discovery architecture and limitations](NETWORK-DISCOVERY.md).

## v2.7 preview: advisory engine

The existing worker collects modern runtime and hosting evidence plus installed KBs; the controller optionally retrieves official CVRF and release-index metadata. The new parser, product mapping and assessment functions are independent of legacy Overall. [Design and acceptance guide](MSRC-ASSESSMENT.md).
