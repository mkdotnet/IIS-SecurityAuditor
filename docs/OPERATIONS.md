# Operations guide

## Download without Git

The script is self-contained. [Download Audit-IISSecurity.ps1](https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1), [download the ZIP archive](https://github.com/mkdotnet/IIS-SecurityAuditor/archive/refs/heads/main.zip), or use:

```powershell
Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/mkdotnet/IIS-SecurityAuditor/main/Audit-IISSecurity.ps1' `
    -OutFile '.\Audit-IISSecurity.ps1'
```

Run the download in the intended working directory. Review the file before elevated execution; use Unblock-File only after verifying trust. These links follow the main branch. Git is optional; re-download and review to update a standalone copy. For restricted servers, download on an authorized management computer and transfer securely.

## Controller setup

Run 64-bit Windows PowerShell 5.1 on a Windows management computer. For AD discovery, verify the ActiveDirectory module:

```powershell
Import-Module ActiveDirectory
Get-ADDomain
Get-ADComputer -Filter 'Enabled -eq $true -and OperatingSystem -like "*Windows Server*"' -Properties DNSHostName,OperatingSystem
```

On Windows Server, RSAT AD PowerShell can be installed on the controller with `Install-WindowsFeature RSAT-AD-PowerShell` if approved. On Windows clients use the appropriate RSAT optional capability.

Test a known authorized host (replace example.test):

```powershell
Test-WSMan IIS-01.example.test
Invoke-Command -ComputerName IIS-01.example.test -Authentication Kerberos -ScriptBlock { hostname; whoami }
```

Keep WinRM access scoped to the management network. Do not configure TrustedHosts=* or enable unencrypted/basic authentication as a workaround. Kerberos requires working name resolution and suitable credentials.

## Parameters

| Parameter | Meaning |
| --- | --- |
| Local | Current machine (default parameter set) |
| ComputerName | Explicit DNS hostnames; accepts an array |
| SearchBase | AD OU distinguished name |
| AllDomainServers | Enabled AD computers with Windows Server OS metadata |
| AllDomainComputers | All enabled AD computers; may also be combined with SearchBase |
| Credential | Alternative credential for remote execution and applicable AD discovery |
| LocalWuaCollector | Opt-in temporary SYSTEM task for remote WUA reboot flag only |
| FastOnly | Skip online WUA search; some WUA history/reboot probes still run |
| ThreatHunt | Enable bounded process-event and recent-content metadata triage |
| HuntDays | 1–90, default 30 |
| ThrottleLimit | 1–32, default 12 |
| BatchTimeoutSeconds | 30–3600, default 600 |
| OutputDirectory | Destination for local reports |
| OpenReport | Open completed HTML report locally |

```powershell
$cred = Get-Credential
.\Audit-IISSecurity.ps1 -AllDomainServers -Credential $cred -FastOnly -ThrottleLimit 8
```

For 80 servers, start with 2 hosts, then use 8–16 concurrent targets. Full WUA scans and threat triage can be significantly more expensive than baseline inventory. Adjust for network, WSUS and server capacity.

## Troubleshooting

- REMOTE_FAILED: check DNS, reachability, WinRM, firewall and permissions. Do not weaken authentication. Verify that AD objects are current and that the target is powered on.
- WUA 0x80070005: some COM interfaces cannot be created inside remote sessions. Retry locally with approved administrative access; record missing coverage instead of treating it as success.
- NOT_RUN: online update search was skipped (FastOnly).
- REBOOT_REVIEW: examine RebootEvidence, installation evidence, boot and worker start time. PendingFileRenameOperations alone can be unrelated to Windows updates. Restart only under approved change control.
- Unknown OS/servicing branch: verify vendor advisories and lifecycle; general WUA inventory can still be useful.
- No active workers: runtime module inventory cannot establish the version used by a future worker.
- No updates offered: confirm WSUS approvals, synchronization, products, classifications and servicing policy independently.

## Operator workflow

Fast baseline scan → review missing, failed and ambiguous targets → perform approved remediation outside the auditor → rescan → full configured-source update search → targeted incident investigation if warranted. Preserve before/after evidence in protected storage.

## v2.2 reboot evidence and optional local probe

No DCOM, UAC, Firewall, WinRM or GPO weakening is required. The Windows Update Agent ISystemInformation interface can reject remote callers. The default remote collector retains the independent registry probes (CBS RebootPending, WindowsUpdate RebootRequired, CBS PackagesPending, PendingFileRenameOperations), WUA history where available and installation events in both System and WindowsUpdateClient/Operational.

Use `-LocalWuaCollector` only if you explicitly authorize temporary task registration on managed targets:

```powershell
.\Audit-IISSecurity.ps1 -ComputerName IIS-01.example.test -FastOnly -LocalWuaCollector -OpenReport
```

The option is effective only on remote targets when direct WUA reboot access fails. It registers a uniquely named `IIS-SecurityAuditor-Wua-<GUID>` task running a fixed PowerShell command as Local SYSTEM, without a trigger or payload/result files. It polls the task result for up to 45 seconds; the task execution limit is one minute. Cleanup is attempted in finally. This is not a WUA Search or QueryHistory fallback. It does not download/install updates. It requires existing admin authorization and Task Scheduler cmdlets/service. A forcibly terminated run may leave an on-demand task behind. Review `LocalWuaCleanup` and Notes; inspect any remaining tasks before manually removing them.

```powershell
# Inventory only; run on the affected target if cleanup is uncertain.
Get-ScheduledTask -TaskName 'IIS-SecurityAuditor-Wua-*'
```

A blank PendingReboot value means coverage was incomplete and no positive/review evidence was observed. It does not mean False. `-FastOnly` skips the full update search, not evidence collection. Pilot the new version on a small set before increasing concurrency; allow extra time for CBS fallbacks and the optional task.

Microsoft reference: https://learn.microsoft.com/en-us/windows/win32/wua_sdk/using-wua-from-a-remote-computer

## v2.3 dashboard operation

Open Report.html in a modern browser with JavaScript enabled; internet access is not needed. Choose columns to reveal diagnostics and detailed timestamp fields, and use ? help beside headers/states. Full JSON exports every detailed target; filtered JSON exports matching complete summary records. Treat the HTML itself as confidential because it contains embedded detailed evidence. Check each server's Windows TimeZone if local clocks differ.

For WUA diagnostics, inspect WuaRebootStatus, WuaRebootSource, LocalWuaCleanup and WuaDirectStatus together. A successful local task supersedes the expected direct access-denied warning, without discarding its separate diagnostic field. An unsuccessful local task still needs review. No DCOM or UAC change is implied.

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

## v2.4 IP and help controls

IPv4 is visible in the essential view; choose IPv6 address or IP inventory for additional evidence. The target-local CIM adapter query does not use controller DNS resolution. Multiple addresses can be normal; no management address is inferred. Help: فارسی / Help: English switches the explanatory text without changing English column names or status values, including while a dialog is open. No translation service or network access is needed.

## Optional network discovery (v2.5)

See [network discovery guide](NETWORK-DISCOVERY.md) for all parameters, authorized CIDR selection, Nmap/native fallback, DHCP/import enrichment and examples. The feature is off by default. It runs on the controller and never adds discovered hosts to audit target selection. Do not enable automatic scopes when connected to unauthorized VPN or virtual networks. Provider queries may take longer than the active probe budget.

## Optional OS classification (v2.6)

See [network discovery guide](NETWORK-DISCOVERY.md#optional-operating-system-detection-v26). Both new options require NetworkDiscovery. Nmap/Npcap are optional and never installed automatically. OS fingerprinting has a separate time budget, a 256-target cap and does not authenticate to targets. Windows-only changes display, not retained inventory or audit targets.
