# IIS Security Auditor

Read-only by default PowerShell auditing for Windows patch compliance, IIS, ASP.NET and Active Directory estates.

**Version 2.2 | CVE baseline: 2026-12-16 | Preview**

Designed for administrators managing multiple Windows servers, including hosts without IIS. Collects local or authenticated remote evidence and produces CSV, JSON and a self-contained HTML report. It does not exploit vulnerabilities, install updates, restart servers, recycle pools or change security settings.

## Quick start

Review the source before running it with administrative privileges. Use 64-bit Windows PowerShell 5.1 on Windows.

```powershell
git clone https://github.com/mkdotnet/IIS-SecurityAuditor.git
cd IIS-SecurityAuditor
Unblock-File .\Audit-IISSecurity.ps1

# Local, urgent baseline assessment (no online WUA search)
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport

# Pilot two authorized servers
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test,IIS-02.example.test -FastOnly -ThrottleLimit 2 -OpenReport

# Discover enabled Windows Server computer objects in AD
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -ThrottleLimit 16 -OpenReport
```

For a full update assessment, omit `-FastOnly`. The online Windows Update Agent (WUA) search uses the configured update source (including WSUS) and may refresh local WUA metadata. Use a staged rollout before scanning an entire estate.

## Features

- Active Directory discovery, OU filtering, explicit host lists and parallel Kerberos/WinRM collection.
- OS build, installed KBs, CBS inventory, reboot evidence and available installation chronology.
- .NET Framework runtime release, System.Web versions in Framework directories and GAC, and NetFx3 feature inventory.
- Separate dated baseline assessments for CVE-2026-142748, CVE-2026-105519 and CVE-2026-145705.
- IIS application/pool inventory, effective ASP.NET settings, selected compatibility switches, debug, Forms Authentication and presence of explicit MachineKey settings (not actual keys).
- Active IIS worker process and backing module file inventory.
- General software update discovery, including hidden updates, with security/critical classification.
- Optional bounded threat triage using available process creation events and recent web-content file metadata.
- CSV snapshots after each batch, detailed JSON and sortable/filterable HTML.

## Requirements

- Windows PowerShell 5.1 or compatible Windows host; 64-bit recommended.
- Administrative read access to authorized targets. Domain Admin is not inherently required.
- ActiveDirectory module (RSAT) on the controller for AD discovery.
- Working DNS, Kerberos and WinRM for remote runs. Local mode does not require remoting.
- Applicable Windows/IIS components and WUA access. Older OS versions may not provide every API or feature.

There is no OS build allowlist for general inventory and WUA scanning. Specific CVE checks depend on dated, embedded servicing baselines. Unsupported or unknown combinations require review rather than automatic clearance. This is not a claim that every OS is supported by Microsoft or tested by this project.

## More examples

```powershell
# Full online update search from configured update source
.\Audit-IISSecurity.ps1 -AllDomainServers -ThrottleLimit 8 -OpenReport

# Restrict discovery to a server OU
.\Audit-IISSecurity.ps1 -SearchBase "OU=WebServers,DC=example,DC=test" -FastOnly -OpenReport

# Explicit host list, one DNS hostname per line
.\Audit-IISSecurity.ps1 -ComputerName (Get-Content .\hosts.txt) -FastOnly

# Include enabled AD computer objects even without server OS metadata
.\Audit-IISSecurity.ps1 -AllDomainComputers -FastOnly

# Optional threat triage, only on approved targets
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test -ThreatHunt -HuntDays 30 -BatchTimeoutSeconds 1800 -OpenReport
```

## Reports

The default output is `IIS-Audit-yyyyMMdd-HHmmss` under the current directory.

| File | Contents |
| --- | --- |
| Report.html | Filterable server summary |
| Servers.csv | One summary per target, including failed remoting |
| MissingUpdates.csv | Updates offered by the configured source |
| Files.csv | Framework/GAC System.Web file evidence |
| Apps.csv | IIS application configuration and pool inventory |
| Workers.csv | Observed worker modules and backing file versions |
| Findings.csv | Configuration, coverage and optional threat triage findings |
| Details.json | Structured per-target evidence |

**Do not publish audit outputs.** They can contain internal hostnames, application paths, version information and security findings. Treat CSV/JSON/HTML as sensitive operational data; use trusted local viewers and avoid spreadsheet formula execution on untrusted CSV values.

## Interpretation and limitations

A baseline PASS is not proof of no compromise, a supported OS lifecycle or universal patch compliance. A WUA success only covers updates offered by the configured source. WSUS synchronization, approvals, supersedence, product selection and policies affect coverage. Remote COM access can fail with 0x80070005; the script records incomplete scans. Module file versions describe backing files, not memory integrity. A non-running worker cannot be assessed. Findings are not a vulnerability count.

Version 2.2 is an initial public preview, not a certified vulnerability scanner. Thresholds must be independently checked against official advisories and relevant servicing branches. No comprehensive Windows integration test matrix has been completed. Do not rely on its output alone for incident closure or emergency patch decisions.

## Documentation

- [Operations guide](docs/OPERATIONS.md)
- [Report interpretation](docs/REPORTS.md)
- [Baseline maintenance and references](docs/BASELINES.md)
- [Architecture and roadmap](docs/ARCHITECTURE.md)
- [Validation checklist](docs/VALIDATION.md)
- [راهنمای فارسی](docs/README.fa.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE). Use only on systems you own or are authorized to administer.

## Restart evidence in v2.2

The security patch restart chronology and general pending-reboot indicators are assessed independently.

- `SecurityPatchRestartStatus`: compares Windows and .NET component installation evidence with the last boot. Exact timestamps are exported in UTC; QFE date-only evidence is local and is not labeled exact.
- `GeneralRebootStatus`: records whether any available general reboot indicator is positive.
- `WuaRebootStatus` and `RebootEvidenceCoverage`: distinguish a successful WUA probe from restricted or incomplete access. WinRM access denied (0x80070005) is reported as `UNAVAILABLE_REMOTE`, not as a negative reboot flag.
- `PendingReboot`: True for positive/review evidence; False only when all general reboot probes succeed and no pending evidence is detected; blank when those probes are incomplete and no positive evidence exists.
- Both System and WindowsUpdateClient/Operational Event ID 19, WUA successful installation history, component QFE and CBS installation timestamps provide chronology evidence. Parent KBs are used only with independent evidence that the component is installed.

Default collection does not register scheduled tasks. For an explicitly authorized remote scan, optionally request the WUA reboot flag using a short-lived local SYSTEM scheduled task:

```powershell
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test -FastOnly -LocalWuaCollector -OpenReport
```

This optional probe is for the reboot flag only, not a workaround for WUA update search/history failures. It does not install updates or reboot the host. It registers and starts a unique task, then attempts cleanup in a finally block; review cleanup status and check for orphan tasks if the scan is interrupted. See [operations](docs/OPERATIONS.md) and [report semantics](docs/REPORTS.md).

Regression assertions: `powershell.exe -NoProfile -File .\tests\Test-RestartEvidence.ps1`. The assertions exercise the pure evidence helpers without executing a server audit. Windows integration validation remains required.
