#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidatePattern('^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$')][string]$Month='2026-Dec',
    [string[]]$ExpectedCve=@()
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Audit-IISSecurity.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
$node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-MsrcCvrf'},$true)
. ([scriptblock]::Create($node.Extent.Text))
# Public metadata only. No local server inventory is collected or transferred.
$url="https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$Month"
$raw=(Invoke-WebRequest -UseBasicParsing -Uri $url -Headers @{Accept='application/xml'} -TimeoutSec 90 -MaximumRedirection 0).Content
$rules=@(Read-MsrcCvrf ([string]$raw) $url)
if (-not $rules.Count) {throw 'No selected product/fix records returned from the live source'}
$ids=@($rules | Select-Object -ExpandProperty CVE -Unique)
$missing=@($ExpectedCve | Where-Object {$_ -notin $ids})
Write-Host "Live MSRC document $Month : $($ids.Count) selected advisories; $($rules.Count) product/fix entries."
$rules | Group-Object CVE | ForEach-Object {[pscustomobject]@{CVE=$_.Name;Title=$_.Group[0].Title;Entries=$_.Count}} | Format-Table -AutoSize
if ($missing.Count) {throw "Expected advisories missing from normalized catalog: $($missing -join ', ')"}
$idx=Invoke-RestMethod -Uri 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json' -TimeoutSec 90 -MaximumRedirection 0
if (-not @($idx.'releases-index' | Where-Object {$_.'channel-version' -eq '10.0'}).Count) {throw 'Live release-index schema or .NET 10 channel missing'}
Write-Host 'Official MSRC and .NET release-index smoke checks passed.'
