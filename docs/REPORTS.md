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
