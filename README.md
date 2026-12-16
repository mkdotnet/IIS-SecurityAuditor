# IIS Security Auditor

**[English](README.md) | [راهنمای فارسی (Persian)](docs/README.fa.md)**

Read-only by default PowerShell auditing for Windows patch compliance, IIS, ASP.NET and Active Directory estates.

**Version 2.7-preview | CVE baseline: 2026-12-16 | Preview**

Designed for administrators managing multiple Windows servers, including hosts without IIS. Collects local or authenticated remote evidence and produces CSV, JSON and a self-contained HTML report. It does not exploit vulnerabilities, install updates, restart servers, recycle pools or change security settings.

## v2.7 preview — MSRC and modern .NET

The experimental data-driven engine is on the preview branch. Keep the existing three-CVE baseline for comparison; new assessment data is independent. See [MSRC assessment guide](docs/MSRC-ASSESSMENT.md).

```powershell
.\Audit-IISSecurity.ps1 -Local -FastOnly -MsrcAssessment -MsrcMonth '2026-Dec' -OpenReport
```

Download the [preview script](https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/msrc-cve-engine-v2.7/Audit-IISSecurity.ps1) or [preview ZIP](https://github.com/mkdotnet/IIS-SecurityAuditor/archive/refs/heads/msrc-cve-engine-v2.7.zip) for PR testing, not the main-branch script. Optional ThreatHunt includes December 15 campaign indicators. Real Windows and live-source validation are separate acceptance requirements.

## Quick Start

Use 64-bit Windows PowerShell 5.1. Choose **either Option A or Option B**, then continue to Step 2. Git is not required.

### Step 1 — Get the script

#### Option A — Direct download (without Git)

[Download Audit-IISSecurity.ps1](https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1) · [Download full project ZIP](https://github.com/mkdotnet/IIS-SecurityAuditor/archive/refs/heads/main.zip)

Save the script in your working directory, or download it directly with PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1' `
    -OutFile '.\Audit-IISSecurity.ps1'
```

#### Option B — Clone with Git

```powershell
git clone https://github.com/mkdotnet/IIS-SecurityAuditor.git
cd IIS-SecurityAuditor
```

### Recommended optional tools

- [Nmap — official download](https://nmap.org/download.html): improves network discovery and enables optional OS fingerprinting.
- [Npcap — official download](https://npcap.com/#download): needed for raw-packet features on Windows. Neither is required for basic auditing or installed automatically.

### Step 2 — Run the audit (both options)

Review the source and verify that you trust it before running as Administrator. Open PowerShell in the directory containing the script.

```powershell
# Review the script before unblocking and running it
Unblock-File .\Audit-IISSecurity.ps1

# Audit this server only (domain membership is not required)
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport

# Pilot two authorized domain servers
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test,IIS-02.example.test -FastOnly -ThrottleLimit 2 -OpenReport

# Discover and audit all enabled Windows Server computer objects in AD
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -ThrottleLimit 16 -OpenReport
```

For a full update assessment, omit `-FastOnly`. The online Windows Update Agent (WUA) search uses the configured update source (including WSUS) and may refresh local WUA metadata. Use a staged rollout before scanning an entire estate.

The download links track the latest main branch, not an immutable versioned release. To update, download the script again or use `git pull --ff-only` for a Git clone. Review changes before execution. If GitHub access is blocked on the target, download on an authorized management computer and transfer the file securely.

## Features

- Optional network discovery with Nmap priority and native fallback; separate inventory of devices without an IP-matched security audit or matching AD name.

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

## Optional network discovery (v2.5)

Identify observed Windows, Linux and other devices not present in the selected audit/AD results. This is separate from security auditing and does not attempt to log in to newly discovered hosts.

```powershell
# Explicitly authorized networks (replace example CIDRs):
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24','10.20.2.0/24' -OpenReport
```

Omit DiscoveryCidr only if all private subnets configured on IP-enabled local adapters, including VPN/virtual adapters, are authorized. Automatic discovery never expands the routing table/default route. Nmap is optional: the script uses it if installed, otherwise uses native ICMP/TCP, neighbor cache and name resolution. Optional Windows DHCP/CSV enrichment is supported. NetworkDiscovery.csv, NetworkDiscovery.json and a separate HTML section show observed devices, name evidence, AD comparison and audit coverage. An absent AD match is not proof of workgroup membership, and no response is not proof of being offline.

[Network discovery guide, methods, parameters and limitations](docs/NETWORK-DISCOVERY.md)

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
| Report.html | Interactive offline dashboard with selectable columns, help and JSON downloads |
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

Version 2.6 is an initial public preview, not a certified vulnerability scanner. Thresholds must be independently checked against official advisories and relevant servicing branches. No comprehensive Windows integration test matrix has been completed. Do not rely on its output alone for incident closure or emergency patch decisions.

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

- `SecurityPatchRestartStatus`: compares Windows and .NET component installation evidence with the last boot. Display timestamps use target-local Windows time to the minute. Full UTC values remain in separate machine-readable fields. QFE date-only evidence has no inferred time.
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

## Interactive dashboard (v2.4.1)

Open Report.html locally in a modern browser. It works offline and requires JavaScript, but no network or external scripts.

- Initially shows 13 essential columns: target, IPv4 address, overall, build, three CVE results, patch restart, general reboot, reboot coverage, online scan status, missing security updates and high-severity findings.
- Choose columns expands a checklist of every summary field. Essential columns restores the default layout; Show all columns reveals all available evidence.
- Click a column name to sort, and a status card or the status selector to filter. Search covers all summary fields, including hidden columns.
- Click the ? button beside any column or status to see its meaning and recommended action. Switch Help: فارسی / Help: English in the dialog or toolbar to change descriptions and actions only; English titles and status codes remain unchanged. Both languages work offline. In v2.4.1, all Persian explanations and recommended actions were rewritten for clarity and practical use by Windows/network administrators.
- IPv4 addresses are collected on the target from IP-enabled network adapters and shown by default. Optional IPv6 and IP inventory status columns are available; all observed addresses are retained in CSV and JSON. Loopback and unspecified addresses are excluded. Remote failures are not assigned an inferred DNS address.
- Download full JSON exports all detailed evidence, including hidden columns and filtered-out targets. Download filtered JSON exports complete summary rows of matching targets, irrespective of column visibility. No data leaves the browser.
- Date display: target-local YYYY-MM-DD HH:mm; date-only QFE remains YYYY-MM-DD. Windows TimeZone and scan offset are selectable. Full UTC timestamps are preserved for machine processing. AD does not define a single time zone; hosts must use the intended domain time-zone policy.
- Direct WUA COM result is separate from the final probe. A successful optional local probe does not leave a misleading access-denied warning in Notes.

The HTML now embeds full detailed evidence. Treat the HTML itself as sensitive, even if columns are hidden. The standalone CSV/JSON files remain available.

## Standalone server / workgroup (no domain membership)

Copy Audit-IISSecurity.ps1 to the target Windows server, review its source, then open 64-bit Windows PowerShell 5.1 as Administrator in that directory. Git, Active Directory, RSAT, Kerberos and WinRM are not required for local execution.

```powershell
# Quick CVE baseline and configuration audit
.\Audit-IISSecurity.ps1 -Local -FastOnly -OpenReport

# Full audit including configured-source Windows Update search
.\Audit-IISSecurity.ps1 -Local -OpenReport

# Full audit plus bounded threat triage for the past 30 days
.\Audit-IISSecurity.ps1 -Local -ThreatHunt -HuntDays 30 -OpenReport
```

Local execution targets only the current computer. The WUA reboot flag is queried directly on the host; WinRM-specific COM restrictions do not apply, although other local WUA errors may still occur. Do not specify -LocalWuaCollector: no temporary remote task is needed. The full online update search requires access to the configured update source. Reports are generated locally; the HTML dashboard can be opened offline in a modern browser, including on another authorized management computer if the server has no browser (omit -OpenReport in that case). Protect transferred reports as confidential. No updates are installed and no reboot is initiated.

## Optional operating-system detection (v2.6)

```powershell
# Replace the example CIDR with an authorized organizational network.
.\Audit-IISSecurity.ps1 -AllDomainServers -FastOnly -NetworkDiscovery -DiscoveryCidr '10.20.1.0/24' -DiscoveryOSDetection -DiscoveryWindowsOnly -OpenReport
```

`-DiscoveryOSDetection` enables a separate, optional Nmap OS fingerprinting pass on responsive, scoped devices without authenticated OS evidence or recorded identity conflicts. It requires `-NetworkDiscovery`. It needs an installed Nmap, suitable Npcap/raw-packet access and usually elevated execution on Windows. The pass uses a bounded TCP port sample and OS detection, not NSE or application authentication; it may generate IDS/network logs. It processes at most 256 eligible IPs per run, with parallelism capped at 16 and its own time budget of DiscoveryTimeoutSeconds. Use smaller authorized CIDRs when necessary.

Without Nmap, classification still uses existing audit, AD and imported inventory evidence; no unsupported OS guess is made based solely on a port or TTL. AD/import data can be stale. Nmap match accuracy is a fingerprint similarity score, not a probability or confirmed OS version. Results with accuracy below 85 do not establish a family; matches within five points from different families or conflicts with existing family evidence are classified Unknown. An authenticated identity without recorded conflict is VERIFIED; strong Nmap matches are HIGH, other accepted matches MEDIUM, AD MEDIUM, imported inventory LOW.

`-DiscoveryWindowsOnly` sets the initial operating-system filter in the HTML and limits the discovery console table to Windows. It also requires `-NetworkDiscovery`, but does not require active OS fingerprinting. It never removes Linux, Unknown or other devices from NetworkDiscovery.csv or NetworkDiscovery.json and does not change security audit targets. Use All operating systems / Unknown OS / Other operating systems to recover the full view. The existing AD/audit-coverage filter remains independent.

Additional fields: OSFamily, OperatingSystem, OSConfidence, OSDetectionSource, OSIdentityConflict, OSDetectionStatus, NmapMatchAccuracy and OSCandidates. Exact OS build is not inferred from fingerprints. Review Unknown devices separately; they may include Windows systems.

Recommended optional tools: [Nmap — official download](https://nmap.org/download.html), [Npcap — official download](https://npcap.com/#download). Nmap is not bundled or installed automatically. [OS detection reference](https://nmap.org/book/man-os-detection.html).
