# Operations guide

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
