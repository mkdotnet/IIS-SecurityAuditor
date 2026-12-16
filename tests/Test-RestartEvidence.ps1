#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
# Load only pure helpers from the actual auditor AST, never execute the controller or worker.
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Audit-IISSecurity.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
foreach ($name in @('Convert-EvidenceUtc','Format-LocalEvidenceTime','Get-DotNetParentKB','Resolve-PatchChronology','Get-RebootSummary')) {
    $nodes=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true))
    if ($nodes.Count -ne 1) {throw "Expected exactly one helper: $name"}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$count=0
function Assert-Equal($Actual,$Expected,[string]$Label) {
    if ($Actual -ne $Expected) {throw "$Label expected [$Expected], got [$Actual]"}
    $script:count++
}
# Synthetic fixtures; local dates intentionally avoid timezone assumptions.
$boot=[datetime]'2026-12-20T14:00:00'
$event=[pscustomobject]@{TimeCreated=[datetime]'2026-12-17T10:00:00';Text='Installation Successful: .NET update (KB5139776)';Source='SYSTEM_EVENT19'}
$qfe=[pscustomobject]@{HotFixID='KB5137287';InstalledOn=[datetime]'2026-12-17'}
$parent=Get-DotNetParentKB 20348 'KB5137287'
Assert-Equal $parent 'KB5139776' 'Server 2022 .NET 4.8 parent'
Assert-Equal (Get-DotNetParentKB 20348 'KB5137284') 'KB5139776' 'Server 2022 .NET 4.8.1 parent'
Assert-Equal (Get-DotNetParentKB 17763 'KB5137290') 'KB5139772' 'Server 2019 parent'
Assert-Equal (Get-DotNetParentKB 19044 'KB5137288') 'KB5139806' 'Windows 10 21H2 parent'
Assert-Equal (Get-DotNetParentKB 19045 'KB5137285') 'KB5139773' 'Windows 10 22H2 parent'
Assert-Equal (Get-DotNetParentKB 99999 'KB5137287') '' 'Unknown branch has no parent alias'
$p=Resolve-PatchChronology -KB 'KB5137287' -ParentKB $parent -Events @($event) -Qfe @($qfe) -Boot $boot
Assert-Equal $p.Status 'VERIFIED' 'Parent event corroborated by component QFE'
Assert-Equal $p.MatchedKB 'KB5139776' 'Parent matched'
Assert-Equal $p.Source 'SYSTEM_EVENT19' 'System log source'
Assert-Equal $p.Precision 'EXACT' 'Parent event precision'
Assert-Equal $p.InstalledAt '2026-12-17 10:00' 'Target-local readable timestamp'
Assert-Equal $p.TimeUtc.Kind ([DateTimeKind]::Utc) 'Exact machine timestamp remains UTC'
$p=Resolve-PatchChronology -KB 'KB5137287' -ParentKB $parent -Events @($event) -Boot $boot
Assert-Equal $p.Status 'UNVERIFIED' 'Parent alone cannot prove component chronology'
$op=[pscustomobject]@{TimeCreated=[datetime]'2026-12-21T10:00:00';Text='Update KB5137287';Source='OPERATIONAL_EVENT19'}
$p=Resolve-PatchChronology -KB 'KB5137287' -ParentKB $parent -Events @($event,$op) -Qfe @($qfe) -Boot $boot
Assert-Equal $p.Status 'RESTART_REQUIRED' 'Latest successful event after boot'
Assert-Equal $p.Source 'OPERATIONAL_EVENT19' 'Operational source'
$oldParent=[pscustomobject]@{TimeCreated=[datetime]'2026-12-16T10:00:00';Text='KB5139776';Source='SYSTEM_EVENT19'}
$p=Resolve-PatchChronology -KB 'KB5137287' -ParentKB $parent -Events @($oldParent) -Qfe @($qfe) -Boot $boot
Assert-Equal $p.Status 'DATE_ONLY_BEFORE_BOOT' 'Ignore event older than component QFE date'
Assert-Equal $p.Precision 'DATE_ONLY' 'Date-only fallback'
Assert-Equal $p.InstalledAt '2026-12-17' 'Date-only evidence has no invented time'
$qSame=[pscustomobject]@{HotFixID='KB5137287';InstalledOn=$boot.Date}
$p=Resolve-PatchChronology -KB 'KB5137287' -Qfe @($qSame) -Boot $boot
Assert-Equal $p.Status 'SAME_DAY_UNVERIFIED' 'Same-day QFE cannot establish chronology'
$qLater=[pscustomobject]@{HotFixID='KB5137287';InstalledOn=$boot.Date.AddDays(1)}
$p=Resolve-PatchChronology -KB 'KB5137287' -Qfe @($qLater) -Boot $boot
Assert-Equal $p.Status 'RESTART_REQUIRED' 'Later QFE date'
$similar=[pscustomobject]@{TimeCreated=$boot.AddDays(-1);Text='KB51372870';Source='SYSTEM_EVENT19'}
$p=Resolve-PatchChronology -KB 'KB5137287' -Events @($similar) -Boot $boot
Assert-Equal $p.Status 'UNVERIFIED' 'Do not match longer KB numbers'
$utc=[datetime]::SpecifyKind($boot.AddDays(-1).ToUniversalTime(),[DateTimeKind]::Unspecified)
$pkg=[pscustomobject]@{PackageName='Package_for_KB5137287~test';PackageState='Installed';InstallTime=$utc}
$p=Resolve-PatchChronology -KB 'KB5137287' -Packages @($pkg) -Boot $boot
Assert-Equal $p.Status 'VERIFIED' 'Installed CBS package timestamp'
Assert-Equal $p.Source 'CBS_INSTALL_TIME' 'CBS timestamp source'
$pkg.PackageState='InstallPending'
$p=Resolve-PatchChronology -KB 'KB5137287' -Packages @($pkg) -Boot $boot
Assert-Equal $p.Status 'UNVERIFIED' 'Pending CBS package not installation proof'
$p=Resolve-PatchChronology -KB 'KB5143588' -Boot $boot
Assert-Equal $p.Status 'UNVERIFIED' 'Hotpatch chronology handled separately'
$flags=@(1..4 | ForEach-Object {[pscustomobject]@{Name="Flag$_";Value=$false}})
$r=Get-RebootSummary $flags 'UNAVAILABLE_REMOTE'
Assert-Equal $r.Status 'NO_INDICATORS_FOUND' 'Negative registry evidence'
Assert-Equal $r.Coverage 'PARTIAL' 'Unavailable WUA is not False'
$r=Get-RebootSummary $flags 'NOT_REQUIRED'
Assert-Equal $r.Coverage 'COMPLETE' 'All registry flags and WUA known'
$r=Get-RebootSummary $flags 'REQUIRED'
Assert-Equal $r.Status 'INDICATORS_FOUND' 'Positive WUA evidence'
$flags[0].Value=$true; $flags[1].Value=$null
$r=Get-RebootSummary $flags 'UNAVAILABLE_REMOTE'
Assert-Equal $r.Status 'INDICATORS_FOUND' 'Positive registry evidence despite incomplete coverage'
Assert-Equal $r.Coverage 'PARTIAL' 'Unreadable flag'
$unknown=@(1..4 | ForEach-Object {[pscustomobject]@{Name="Flag$_";Value=$null}})
$r=Get-RebootSummary $unknown 'ERROR'
Assert-Equal $r.Status 'UNVERIFIED' 'No evidence available'
Assert-Equal $r.Coverage 'UNAVAILABLE' 'No probe succeeded'
Write-Host "Restart evidence assertions passed: $count"
