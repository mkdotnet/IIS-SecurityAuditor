# Changelog

## 2.7-preview — 2026-12-16

### Added
- Opt-in data-driven MSRC CVRF XML normalization and per-product vendor-fix assessments with online monthly retrieval and offline file input.
- Conservative Windows Server/Framework/runtime product correlation, explicit review outcomes for uncertain applicability, KB/servicing conflicts and composite or SDK versions.
- Modern .NET/ASP.NET Core shared runtime inventory, channel patch/EOL assessment using official release-index metadata, Hosting Bundle and ANCM inventory.
- Independent extended CSV/JSON and searchable offline HTML with bilingual help, source coverage and provenance.
- Bounded read-only December 15 campaign hash, task-name and Defender detection triage in ThreatHunt.
- Synthetic tests on Windows PowerShell 5.1 and PowerShell 7, separate live official metadata smoke test and manual acceptance guide.

### Preview boundaries
- Legacy three-CVE Overall retained for comparison. No blanket CVE pass from absent data. Exact ANCM/package/self-contained coverage and full servicing/supersedence mapping still require validation. User approval required before merge.


## 2.6 — 2026-12-16

### Added
- Optional DiscoveryOSDetection: scoped Nmap OS fingerprinting for responsive, unverified devices, with bounded targets and time, no new logins.
- DiscoveryWindowsOnly: initial Windows-only HTML and console filter; full discovery CSV/JSON remain unfiltered.
- OS-family classification, evidence source, confidence, conflict and fingerprint candidates; weak/conflicting results remain Unknown.
- Bilingual OS help, recommended official Nmap/Npcap download links in Quick Start, updated guides and synthetic tests.

### Limitations
- Active OS fingerprinting requires installed Nmap and suitable privileges/Npcap. Results are estimates, not verified OS builds. Live Windows/network/browser testing remains necessary.


## 2.5 — 2026-12-16

### Added
- Opt-in NetworkDiscovery with explicit IPv4 CIDRs or bounded automatic private adapter subnets, route/interface metadata, and configurable concurrency/address/time budgets.
- Nmap host discovery priority when installed; native bounded ICMP/TCP fallback, ARP/neighbor cache, system reverse/forward resolver, NetBIOS fallback, AD correlation, optional authorized Windows DHCP and imported management CSV.
- Evidence-based device identity, confidence/source, name conflict, online observation, AD-match status and independent audit coverage. No automatic logins or security audit of newly discovered devices.
- Separate NetworkDiscovery.csv/JSON and interactive HTML section with bilingual field/status help; existing security audit result meaning preserved.
- Synthetic regression and mocked provider pipeline tests under Windows PowerShell 5.1 and PowerShell 7, method/operations guides and Persian README.

### Limitations
- Active discovery is IPv4 only; routed/VPN scopes must be explicitly authorized. Provider data can be stale, name resolution incomplete, and silent devices undiscovered. No direct MikroTik, SNMP, Linux management or vCenter connectors; optional CSV import is supported. Actual Windows/network/browser integration still requires pilot validation.


## 2.4.1 — 2026-12-16

### Improved
- Rewrote Persian descriptions and recommended actions for all 78 columns, 68 enumerated statuses, and dynamic values in clear, natural Persian for Windows/network administrators.
- Clarified distinctions between successful collection and a secure result, verified patch chronology and general reboot requirements, incomplete evidence and negative indicators, and initial versus final WUA results.
- Retained English titles, identifiers and status codes, and fully offline operation.

### Scope
- Text and help presentation only; no changes to audit collection logic, CVE baselines or export schema.


## 2.4 — 2026-12-16

### Added
- Target-local IPv4 and IPv6 adapter address inventories and IP collection coverage, exported in CSV and JSON. IPv4 is visible in the 13-column essential view; IPv6 and IP inventory coverage are selectable.
- Offline English/Persian help switch in the toolbar and help dialog, covering all 78 summary fields and 68 enumerated states plus dynamic values. Titles and status codes remain English; Persian descriptions and actions are right-to-left.
- Updated dashboard contract tests and bilingual documentation.

### Notes
- IP inventory excludes loopback and unspecified addresses, retains multiple addresses, and never infers an address from controller DNS for unreachable targets.
- Windows adapter integration and browser interaction tests remain required.


## 2.3 — 2026-12-16

### Documentation
- Added prominent English/Persian navigation at the top of both READMEs and reorganized Quick Start into two explicit acquisition options with a shared execution step.
- Added direct standalone script and ZIP downloads, PowerShell Invoke-WebRequest instructions and update guidance for users without Git.
- Added explicit standalone/workgroup instructions in English and Persian, including quick/full/threat-triage local commands and local WUA behavior.

### Added
- Offline HTML dashboard with 12 essential default columns, selectable full summary schema, sorting, search across hidden fields, status filters and presets.
- Per-column and per-status interactive explanations and recommended actions.
- Full detailed JSON and filtered summary JSON downloads; embedded evidence remains confidential.
- Human-readable target-local timestamps to the minute, target Windows time-zone ID and offset, and separate exact UTC machine fields.
- HighFindingsCount independent of Overall; initial WuaDirectStatus and WuaDirectError diagnostics.

### Fixed
- Successful optional local WUA reboot fallback no longer leaves the obsolete remote access-denied warning in Notes. Failed probes remain visible.
- Long interpretation/limitation text moved into an expandable section.
- Date-only QFE timestamps remain date-only; raw UTC evidence is preserved for ordering.
- Embedded report JSON is base64 encoded and rendered as text, not executable markup.

### Validation
- Updated restart evidence assertions, report metadata checks, JavaScript syntax check and documentation. Actual browser/Windows fleet validation remains necessary.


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
