#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Audit-IISSecurity.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
foreach ($name in @('Convert-DiscoveryIPv4Number','Convert-DiscoveryIPv4Text','Get-DiscoveryRange','Get-DiscoveryAddressPlan','Get-DiscoveryPrefix','Test-DiscoveryName','Resolve-DiscoveryADMatch','Read-NmapDiscoveryXml','Invoke-DiscoveryParallel')) {
    $nodes=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true))
    if ($nodes.Count -ne 1) {throw "Expected exactly one helper: $name"}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$count=0
function Assert-Equal($Actual,$Expected,[string]$Label) {
    if ($Actual -ne $Expected) {throw "$Label expected [$Expected], got [$Actual]"}
    $script:count++
}
function Assert-Throws([scriptblock]$Code,[string]$Label) {
    $threw=$false;try {$null=& $Code} catch {$threw=$true}
    if (-not $threw) {throw "$Label did not throw"}
    $script:count++
}
# Synthetic only. No live network, Nmap, DNS, DHCP or AD calls.
$r=Get-DiscoveryRange '192.168.10.149/24'
Assert-Equal $r.CIDR '192.168.10.0/24' 'CIDR normalization'
Assert-Equal (Convert-DiscoveryIPv4Text $r.First) '192.168.10.1' 'Network address excluded'
Assert-Equal (Convert-DiscoveryIPv4Text $r.Last) '192.168.10.254' 'Broadcast excluded'
Assert-Equal $r.Count 254 'Usable address count'
Assert-Equal $r.Private $true 'RFC1918'
Assert-Equal (Get-DiscoveryRange '172.16.0.5/31').Count 2 'Point-to-point /31'
Assert-Equal (Get-DiscoveryRange '10.0.0.4/32').Count 1 'Single IP /32'
Assert-Equal (Get-DiscoveryRange '192.0.2.0/24').Private $false 'Explicit nonprivate'
Assert-Equal (Get-DiscoveryPrefix '255.255.252.0') 22 'Subnet mask conversion'
Assert-Throws {Get-DiscoveryPrefix '255.0.255.0'} 'Invalid mask'
Assert-Throws {Get-DiscoveryRange '224.0.0.0/24'} 'Multicast rejected'
Assert-Throws {Get-DiscoveryRange '127.0.0.0/24'} 'Loopback rejected'
Assert-Throws {Get-DiscoveryRange '169.254.0.0/16'} 'Link-local rejected'
Assert-Throws {Get-DiscoveryRange '10.0.0.256/24'} 'Invalid IPv4'
Assert-Throws {Get-DiscoveryRange '10.0.0.1/33'} 'Invalid prefix'
Assert-Throws {Get-DiscoveryRange 'example.test/24'} 'Only numeric CIDRs'
$plan=Get-DiscoveryAddressPlan -Requested @((Get-DiscoveryRange '10.0.0.0/29'),(Get-DiscoveryRange '10.0.0.2/31')) -Limit 8 -Explicit $true
Assert-Equal $plan.Addresses.Count 6 'Overlap deduplication'
Assert-Equal ($plan.Addresses -join ',') '10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6' 'Exact planned addresses'
Assert-Throws {Get-DiscoveryAddressPlan -Requested @((Get-DiscoveryRange '10.0.0.0/24')) -Limit 10 -Explicit $true} 'Explicit oversized scope fails'
Assert-Throws {Get-DiscoveryAddressPlan -Requested @((Get-DiscoveryRange '10.0.0.0/29'),(Get-DiscoveryRange '10.0.1.0/29')) -Limit 10 -Explicit $true} 'Combined scope cap'
$plan=Get-DiscoveryAddressPlan -Requested @((Get-DiscoveryRange '10.0.0.0/24'),(Get-DiscoveryRange '10.0.1.0/29')) -Limit 10 -Explicit $false
Assert-Equal $plan.Addresses.Count 6 'Oversized automatic scope skipped'
Assert-Equal $plan.SkippedScopes.Count 1 'Skipped scope recorded'
Assert-Equal (Test-DiscoveryName 'server.example.test') $true 'FQDN'
Assert-Equal (Test-DiscoveryName '10.0.0.1') $false 'IP is not hostname'
$a=[pscustomobject]@{Name='HOST1';DistinguishedName='CN=HOST1,DC=example,DC=test';DNSHostName='host1.example.test'}
$b=[pscustomobject]@{Name='HOST2';DistinguishedName='CN=HOST2,DC=example,DC=test';DNSHostName='host2.example.test'}
$fq=@{'host1.example.test'=@($a);'host2.example.test'=@($b)}
$sh=@{'host1'=@($a);'host2'=@($b)}
Assert-Equal (Resolve-DiscoveryADMatch @('HOST1.EXAMPLE.TEST') $fq $sh 'SUCCESS').Status 'AD_FQDN_MATCH' 'FQDN candidate'
Assert-Equal (Resolve-DiscoveryADMatch @('HOST1') $fq $sh 'SUCCESS').Status 'AD_SHORT_NAME_MATCH' 'Short-name candidate'
Assert-Equal (Resolve-DiscoveryADMatch @('host1.other.test','HOST1') $fq $sh 'SUCCESS').Status 'NO_AD_MATCH' 'Foreign FQDN cannot be replaced by short-name match'
Assert-Equal (Resolve-DiscoveryADMatch @('host1.example.test','host2.example.test') $fq $sh 'SUCCESS').Status 'AMBIGUOUS_AD_MATCH' 'Conflicting AD names'
Assert-Equal (Resolve-DiscoveryADMatch @('newhost') $fq $sh 'SUCCESS').Status 'NO_AD_MATCH' 'No match is not workgroup membership'
Assert-Equal (Resolve-DiscoveryADMatch @('newhost') $fq $sh 'PARTIAL').Status 'AD_LOOKUP_INCOMPLETE' 'Partial catalog cannot establish absence'
Assert-Equal (Resolve-DiscoveryADMatch @('newhost') $fq $sh 'UNAVAILABLE').Status 'AD_UNAVAILABLE' 'AD unavailable'
Assert-Equal (Resolve-DiscoveryADMatch @() $fq $sh 'SUCCESS').Status 'NAME_UNKNOWN' 'Unnamed device'
$xml=@'
<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun>
<host><status state="up" reason="arp-response"/><address addr="192.0.2.1" addrtype="ipv4"/><address addr="02:00:00:00:00:01" addrtype="mac"/></host>
<host><status state="down"/><address addr="192.0.2.2" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/></host>
<runstats><finished exit="success"/></runstats>
</nmaprun>
'@
$parsed=@(Read-NmapDiscoveryXml $xml)
Assert-Equal $parsed.Count 1 'Only responsive IPv4'
Assert-Equal $parsed[0].IPAddress '192.0.2.1' 'Nmap IP parsed'
Assert-Equal $parsed[0].MACAddress '02:00:00:00:00:01' 'Nmap MAC parsed'
Assert-Throws {Read-NmapDiscoveryXml '<nmaprun><runstats><finished exit="error"/></runstats></nmaprun>'} 'Nmap incomplete/error not success'
Assert-Throws {Read-NmapDiscoveryXml '<nmaprun>'} 'Truncated XML rejected'
# Exercise the real runspace scheduler with inert synthetic work only.
$jobs=Invoke-DiscoveryParallel -Addresses @('alpha','beta','gamma') -Code {param($value,$ms) [pscustomobject]@{Value=$value}} -Throttle 2 -TimeoutMs 100 -Deadline ([datetime]::UtcNow.AddSeconds(15))
Assert-Equal $jobs.Complete $true 'Parallel scheduler completes'
Assert-Equal $jobs.Completed 3 'All synthetic jobs completed'
Assert-Equal (($jobs.Results.Value | Sort-Object) -join ',') 'alpha,beta,gamma' 'Synthetic results retained'
Write-Host "Network discovery assertions passed: $count"
