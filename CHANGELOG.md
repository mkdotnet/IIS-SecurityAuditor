# Changelog

## 2.2 — 2026-12-16

### Fixed
- Treat remote WUA SystemInfo access denied as UNAVAILABLE_REMOTE; preserve independent WUA search/history.
- Read successful installation Event ID 19 from both System and WindowsUpdateClient/Operational; distinguish absent records, disabled logs and access failures.
- Resolve offering/component KB relationships for supported December 2026 mappings only with independent component installation evidence.
- Use exact WUA/event timestamps and installed CBS package timestamps where available, with explicit QFE date-only fallback and UTC normalization.

### Added
- CBS PackagesPending and independent general reboot, security-patch restart chronology, IIS worker chronology and evidence coverage fields.
- Nullable PendingReboot when available evidence is incomplete and no positive/review indicator exists.
- Optional -LocalWuaCollector for the reboot flag via a temporary local SYSTEM task; bounded wait and cleanup reporting. Default remains non-mutating.
- New CSV/JSON/HTML/console evidence fields; retain legacy report fields and existing CVE baseline thresholds.
- Pure regression assertions and updated CI, operations, report semantics, security and Persian guides.

### Limitations
- Live Windows/WinRM and Scheduled Task integration tests are still required. The opt-in task is not a general WUA search fallback. Forced interruption may leave an on-demand task to review.


## 2.1 — 2026-12-16

Initial repository import of the existing v2.1 script.
- Improved HTML: horizontal scrolling, sticky server and header columns, sortable headers, status/search filters and expandable notes.
- Added restart evidence, configuration and worker status to the main HTML table.
- No intentional change to the v2.0 audit engine.

## 2.0 — 2026-12-16 (pre-repository)

- General inventory and WUA search without a fixed OS allowlist.
- Per-CVE evidence, System.Web file inventory, NetFx3, worker inspection, IIS configuration checks and optional threat triage.
- CSV/JSON/HTML reporting.

## 1.0 — pre-repository

- Centralized AD/WinRM discovery, Windows/.NET KB checks, reboot evidence and general WUA search.

These entries describe the prior script history; Git tags/releases and comprehensive integration testing have not been established.
