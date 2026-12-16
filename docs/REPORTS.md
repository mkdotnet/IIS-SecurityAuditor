# Report interpretation

Use Servers.csv for triage and the detailed files for evidence. A value in a CVE column is a dated baseline assessment, not an exploit test.

| Overall status | Meaning |
| --- | --- |
| UPDATE_REQUIRED | Missing baseline or security updates offered |
| REBOOT_REVIEW | At least one restart/chronology indicator |
| INVESTIGATE | High-severity process-event triage finding, if no higher-priority status took precedence |
| REVIEW | Incomplete, unknown or potentially unsafe evidence |
| BASELINE_PASS_ONLY | Baseline checks passed; online update search skipped |
| SCAN_INCOMPLETE | Full update search did not succeed |
| PASS_CONFIGURED_SOURCE | Baseline checks passed and no security/critical updates were reported by configured source |
| REMOTE_FAILED | No usable remote result |
| AUDIT_ERROR | Collector error |

The current engine prioritizes UPDATE_REQUIRED and REBOOT_REVIEW ahead of INVESTIGATE; always review Findings.csv even if Overall has another value. MissingSecurity is the count of offered security/critical updates, not the number of CVEs. FindingsCount includes informational and coverage findings.

```powershell
$dir = Get-ChildItem -Directory -Filter 'IIS-Audit-*' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$r = Import-Csv (Join-Path $dir.FullName 'Servers.csv')
$r | Group-Object Overall | Select-Object Name,Count
$r | Where-Object Overall -eq 'REMOTE_FAILED' | Format-List Target,Notes
$r | Where-Object PendingReboot -eq 'True' | Format-List Target,LastBoot,RebootEvidence,InstallEvidence
$f = Import-Csv (Join-Path $dir.FullName 'Findings.csv')
$f | Group-Object Severity,Kind | Sort-Object Count -Descending
$f | Where-Object Severity -eq 'High' | Format-List Target,Kind,Location,Detail
```

## Reading specific evidence

- Framework is the installed .NET Framework family inferred from Release, not the application Target Framework. IIS CLR v4.0 does not identify .NET Framework 4.6.2 vs 4.8/4.8.1.
- Apps.csv reports configuration-level target values. These do not independently establish the compiled target of each assembly.
- Files.csv reports System.Web file versions and comparisons against embedded minimums. Check branch applicability and the official package manifest independently.
- Workers.csv reports module backing-file metadata, not verified in-memory bytes. An absent module is not proof of safety.
- StaticMachineKey indicates an explicit key was found; it is not automatically a vulnerability or evidence of theft.
- Recent file modifications may be legitimate deployments. Treat them as leads, not proof of compromise.
- WUA status reflects the configured update source, not a comprehensive third-party product inventory or the complete Microsoft Update Catalog.
- Restart checks can be incomplete when COM/history/events are unavailable. Review Notes even when the summary is green.

Handle exports as confidential. Redact examples before sharing; spreadsheet applications may interpret values beginning with formula characters.

## v2.2 independent restart fields

| Field | Semantics |
|---|---|
| SecurityPatchRestartStatus | VERIFIED (exact installation chronology before boot), DATE_ONLY_BEFORE_BOOT, RESTART_REQUIRED, SAME_DAY_UNVERIFIED, UNVERIFIED or HOTPATCH_REVIEW |
| GeneralRebootStatus | INDICATORS_FOUND, NO_INDICATORS_FOUND or UNVERIFIED |
| WuaRebootStatus | REQUIRED, NOT_REQUIRED, UNAVAILABLE_REMOTE, ACCESS_DENIED, ERROR, TIMEOUT or NOT_CHECKED |
| WuaRebootSource | WINRM_COM, LOCAL_COM or LOCAL_SYSTEM_TASK |
| RebootEvidenceCoverage | COMPLETE only when all four registry probes and the WUA reboot flag are known; PARTIAL or UNAVAILABLE otherwise |
| LocalWuaCleanup | NOT_REQUESTED, NOT_NEEDED, NOT_CREATED, REMOVED, FAILED or PENDING (interrupted probe) |
| WorkerRestartStatus | REVIEW, NO_OLDER_WORKER_OBSERVED, NOT_APPLICABLE, UNVERIFIED or NOT_CHECKED |
| CBSRebootPending, WindowsUpdateRebootRequired, PendingFileRenameOperations, CBSPackagesPending | Boolean observations; blank means unknown |
| WindowsPatchInstalledAt / DotNetPatchInstalledAt | Target-local yyyy-MM-dd HH:mm for exact evidence; local yyyy-MM-dd for date-only QFE |
| WindowsPatchTimePrecision / DotNetPatchTimePrecision | EXACT, DATE_ONLY or UNKNOWN |
| DotNetParentKB / DotNetComponentKB | Offering KB (if mapped) and installed-framework-specific baseline KB |
| InstallEvidence / InstallEvidenceSource | Matched KB, source, timestamp and precision |
| WuaHistoryStatus / SystemEventStatus / OperationalEventStatus / CBSInventoryStatus | Source-specific coverage, including NO_EVENTS versus unavailable/denied/disabled/capped |

`PendingReboot` remains a compatibility roll-up: True for positive general, chronology or older-worker review indicators; False only if no such indicators and general coverage is complete; blank for incomplete general coverage with no positive/review evidence. Review the separate chronology and worker fields even if False. `BASELINE_PASS_ONLY` may coexist with partial general reboot coverage because it is explicitly a baseline-only result; `PASS_CONFIGURED_SOURCE` additionally requires complete general reboot coverage. Neither certifies absence of compromise.

Parent event/history evidence is accepted only when the component KB is independently corroborated by QFE or an installed CBS package. Exact evidence older than the component QFE date is excluded. The newest eligible exact installation timestamp wins; when no exact evidence is available, QFE can establish calendar-date ordering but not a same-day ordering. CBS timestamp fallback matches installed package identities containing the KB; not all cumulative package identities expose a KB, so absence remains inconclusive. Supersedence is not inferred solely from chronology.

## Dashboard and time display (v2.3)

The default table shows essential triage fields only. Expand Choose columns to add or remove any summary field (Server stays visible). Use the two preset buttons to restore essential columns or show all. Column headers sort; status cards, status dropdown and search filter the target rows. Each header and state includes a ? explanation and recommended action. The interpretation/limitations text is collapsed below the table.

Full JSON downloads all detailed target records, not only visible rows or columns. Filtered JSON downloads all summary properties of the current matching rows. Both are generated locally from embedded data without a server or external service. Hidden columns are not redaction. HTML is confidential.

Human timestamps (LastBoot, ScanTimeLocal, WindowsPatchInstalledAt, DotNetPatchInstalledAt and worker Started) use each target's Windows time zone, with minute precision. Exact raw UTC fields (LastBootUtc, ScanTimeUtc, WindowsPatchInstalledAtUtc, DotNetPatchInstalledAtUtc and StartedUtc) preserve precise machine evidence. Date-only values never receive an invented time. For hosts in different time zones, compare UTC fields. TimeZoneOffset records offset at scan, not at every historical event. A remote-failed target has no verified target-local time.

WuaDirectStatus / WuaDirectError preserve the initial COM diagnostic. WuaRebootStatus / WuaRebootSource report the final result. If local fallback succeeds, Notes no longer repeats the original expected access-denied error. If it fails, Notes reports the final failure and direct status. HighFindingsCount counts High findings independently of the Overall precedence; it does not count confirmed incidents.

## IP inventory and bilingual help (v2.4)

IPAddress contains the comma-separated IPv4 addresses reported by IP-enabled target adapters, excluding loopback and unspecified addresses. IPv6Address includes reported IPv6 addresses (including link-local) with the same exclusions. IPInventoryStatus distinguishes SUCCESS, NO_ADDRESSES and UNAVAILABLE. Failed remote targets have no verified IP inventory. These values do not identify a unique management interface or prove connectivity. Treat address data as confidential. IPv4 is visible by default; IPv6 and inventory coverage are optional columns.

Help: فارسی / Help: English switches only descriptions, status explanations and recommended actions. Column titles, status codes, report controls and export schema stay English. Persian prose is right-to-left. Both language catalogs are embedded for offline operation.

## Persian help wording (v2.4.1)

All Persian column and state descriptions and actions were rewritten for practical administrator use rather than literal translation. Technical identifiers and field titles remain English. Count-based messages distinguish high findings, hidden security updates and offered security updates. The audit engine, statuses and export schema are unchanged.

## Network discovery (v2.5)

NetworkDiscovery.csv and NetworkDiscovery.json are independent of Servers.csv and Details.json. The HTML section has a separate JSON download and search/filter controls. An AD name match is only a candidate, no AD name match does not assert workgroup membership, and an unobserved address is not classified offline. A matched existing audit result is not a PASS. See [field/status semantics](NETWORK-DISCOVERY.md#outputs).

## Network discovery OS filter (v2.6)

OSFamily, OSConfidence, OSDetectionSource, OSDetectionStatus, OSIdentityConflict, NmapMatchAccuracy and OSCandidates describe OS evidence. VERIFIED requires actual audit/local OS evidence without recorded identity conflict. Nmap matches are estimates. Unknown includes conflicts and insufficient evidence. Windows-only changes initial HTML and console display; full CSV/JSON retain every observed device. Audit coverage and AD filters remain independent.

## v2.7 preview reports

ExtendedAssessment.json, CVEAssessment.csv, MsrcCatalog.csv, ModernRuntimes.csv and HostingInventory.csv are separate from legacy Overall and CVE columns. Source status, revision and evidence are retained. The HTML has searchable extended tables and bilingual help; no catalog or unmapped product is not a PASS. See [interpretation](MSRC-ASSESSMENT.md#interpretation).
