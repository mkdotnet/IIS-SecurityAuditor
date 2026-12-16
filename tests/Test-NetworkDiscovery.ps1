#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Audit-IISSecurity.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
foreach ($name in @('Convert-DiscoveryIPv4Number','Convert-DiscoveryIPv4Text','Get-DiscoveryRange','Get-DiscoveryAddressPlan','Get-DiscoveryPrefix','Test-DiscoveryName','Resolve-DiscoveryADMatch','Read-NmapDiscoveryXml','Invoke-DiscoveryParallel','Invoke-NetworkInventory')) {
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
# Pipeline fixture: replace all external providers before invoking the controller inventory.
# These fixtures never call the real network, DNS, Nmap, DHCP or AD APIs.
$script:fixtureNmapFails=$false
$script:fixtureAdFails=$false
$script:fixtureNmapCalled=0
$script:fixtureProbeCalled=0
function Get-CimInstance {
    [CmdletBinding()]param([string]$ClassName,[string]$Filter,[int]$OperationTimeoutSec)
    switch ($ClassName) {
        'Win32_ComputerSystem' {[pscustomobject]@{Domain='example.test';PartOfDomain=$true}}
        'Win32_NetworkAdapterConfiguration' {[pscustomobject]@{Description='Fixture adapter';InterfaceIndex=1;MACAddress='02:00:00:00:00:01';IPAddress=@('192.0.2.1');IPSubnet=@('255.255.255.248');DefaultIPGateway=@('192.0.2.6');DNSServerSearchOrder=@('192.0.2.2');DHCPEnabled=$true;DHCPServer='192.0.2.6'}}
        default {throw "Unexpected CIM class $ClassName"}
    }
}
function Get-NetRoute {
    [CmdletBinding()]param([string]$AddressFamily)
    [pscustomobject]@{DestinationPrefix='0.0.0.0/0';NextHop='192.0.2.6';InterfaceIndex=1;RouteMetric=10}
}
function Get-NetNeighbor {
    [CmdletBinding()]param([string]$AddressFamily)
    [pscustomobject]@{IPAddress='192.0.2.4';LinkLayerAddress='02-00-00-00-00-A4';State='Stale'}
    [pscustomobject]@{IPAddress='192.0.2.5';LinkLayerAddress='02-00-00-00-00-05';State='Stale'}
}
function Get-Command {
    [CmdletBinding()]param([string]$Name,[string]$CommandType)
    if ($Name -in @('nmap.exe','Get-ADComputer','Get-DhcpServerv4Lease')) {[pscustomobject]@{Name=$Name;Source='C:\fixture\nmap.exe'}}
    else {throw "Unexpected command lookup $Name"}
}
function Get-DhcpServerv4Scope {
    [CmdletBinding()]param([string]$ComputerName)
    [pscustomobject]@{ScopeId='192.0.2.0';StartRange='192.0.2.1';EndRange='192.0.2.6'}
}
function Get-DhcpServerv4Lease {
    [CmdletBinding()]param([string]$ComputerName,[string]$ScopeId)
    [pscustomobject]@{IPAddress='192.0.2.6';HostName='leasehost';ClientId='02-00-00-00-00-06';AddressState='Active'}
    [pscustomobject]@{IPAddress='192.0.2.7';HostName='outside';ClientId='02-00-00-00-00-07';AddressState='Active'}
}
function Get-ADDomain {
    [CmdletBinding()]param([string]$Server,[pscredential]$Credential)
    if ($script:fixtureAdFails) {throw 'Fixture AD unavailable'}
    [pscustomobject]@{DNSRoot='example.test'}
}
function Get-ADComputer {
    [CmdletBinding()]param([string]$Filter,[string[]]$Properties,[int]$ResultSetSize,[string]$Server,[pscredential]$Credential)
    [pscustomobject]@{Name='KNOWN';DNSHostName='known.example.test';DistinguishedName='CN=KNOWN,DC=example,DC=test';OperatingSystem='Windows Server';OperatingSystemVersion='10.0';Enabled=$true}
    [pscustomobject]@{Name='REGISTERED';DNSHostName='registered.example.test';DistinguishedName='CN=REGISTERED,DC=example,DC=test';OperatingSystem='Windows';OperatingSystemVersion='10.0';Enabled=$false}
}
function Invoke-NmapDiscovery {
    param([string]$Executable,[string[]]$Addresses,[int]$Throttle,[int]$TimeoutSeconds)
    $script:fixtureNmapCalled++
    if ($script:fixtureNmapFails) {return [pscustomobject]@{Status='FAILED';Error='Fixture Nmap failure';Results=@()}}
    [pscustomobject]@{Status='SUCCESS';Error='';Results=@(
        [pscustomobject]@{IPAddress='192.0.2.3';MACAddress='02:00:00:00:00:03';Reason='arp-response'},
        [pscustomobject]@{IPAddress='192.0.2.4';MACAddress='02:00:00:00:00:04';Reason='arp-response'},
        [pscustomobject]@{IPAddress='192.0.2.8';MACAddress='02:00:00:00:00:08';Reason='arp-response'}
    )}
}
function Invoke-DiscoveryParallel {
    param([string[]]$Addresses,[scriptblock]$Code,[int]$Throttle,[int]$TimeoutMs,[datetime]$Deadline)
    $results=@()
    if ($Code.ToString().Contains('SendPingAsync')) {
        $script:fixtureProbeCalled++
        foreach ($ip in $Addresses) {$results+=@([pscustomobject]@{IPAddress=$ip;Sources=if ($ip -eq '192.0.2.3') {@('TCP_REFUSED')} else {@()}})}
    } elseif ($Code.ToString().Contains('GetHostAddressesAsync')) {
        foreach ($n in $Addresses) {$results+=@([pscustomobject]@{Name=$n;Addresses=if ($n -eq 'registered.example.test') {@('192.0.2.4')} else {@()}})}
    } elseif ($Code.ToString().Contains('GetHostEntryAsync')) {
        foreach ($ip in $Addresses) {$results+=@([pscustomobject]@{IPAddress=$ip;Name=if ($ip -eq '192.0.2.3') {'foreign.other.test'} else {''};Aliases=@();ForwardMatch=$true;NetBIOSName=''})}
    } else {throw 'Unexpected discovery worker in fixture'}
    [pscustomobject]@{Results=$results;Completed=$Addresses.Count;Errors=0;Complete=$true}
}
$fixtureAudit=@(
    [pscustomobject]@{Target='known.example.test';Data=[pscustomobject]@{Overall='BASELINE_PASS_ONLY';IPAddress='192.0.2.2';ComputerName='KNOWN';OS='Windows Server';Build='20348.1';ComputerDomain='example.test';PartOfDomain=$true}},
    [pscustomobject]@{Target='foreign.other.test';Data=[pscustomobject]@{Overall='REMOTE_FAILED';ComputerName='foreign.other.test'}}
)
$fixture=Invoke-NetworkInventory -Cidr @('192.0.2.0/29') -Throttle 2 -ProbeTimeout 100 -TimeBudget 30 -MaxAddresses 10 -AdDnsMaxNames 10 -DhcpServers @('dhcp.example.test') -AuditDetails $fixtureAudit
Assert-Equal $fixture.Metadata.Status 'COMPLETED' 'Complete simulated discovery'
Assert-Equal $fixture.Metadata.ProbeMethod 'NMAP_HOST_DISCOVERY' 'Nmap priority'
Assert-Equal $script:fixtureProbeCalled 0 'Native active fallback not used when Nmap succeeds'
Assert-Equal @($fixture.Hosts).Count 6 'Scoped deduplicated observations'
Assert-Equal @($fixture.Hosts | Where-Object IPAddress -eq '192.0.2.8').Count 0 'Out-of-scope Nmap record ignored'
Assert-Equal @($fixture.Hosts | Where-Object IPAddress -eq '192.0.2.7').Count 0 'Out-of-scope DHCP record ignored'
$known=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.2'
Assert-Equal $known.AuditStatus 'AUDIT_RESULT_AVAILABLE' 'Authenticated audit IP matched'
Assert-Equal $known.DomainMembership 'DOMAIN_JOINED' 'Domain membership comes from actual OS'
$foreign=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.3'
Assert-Equal $foreign.ADMatchStatus 'NO_AD_MATCH' 'Foreign name is unmatched'
Assert-Equal $foreign.DomainMembership 'UNKNOWN' 'Unmatched AD name does not imply workgroup'
Assert-Equal $foreign.AuditStatus 'AUDIT_ATTEMPT_FAILED_NAME_MATCH' 'Failed audit by name only'
$registered=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.4'
Assert-Equal $registered.HostNameSource 'AD_DNS_FORWARD' 'Forward DNS enrichment for unnamed host'
Assert-Equal $registered.ADMatchStatus 'AD_FQDN_MATCH' 'AD FQDN candidate'
Assert-Equal $registered.DomainMembership 'UNKNOWN' 'AD candidate does not prove membership'
Assert-Equal $registered.IdentityConflict $true 'MAC conflict retained'
Assert-Equal $registered.HostNameConfidence 'LOW' 'Conflicting identity lowers confidence'
$cache=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.5'
Assert-Equal $cache.OnlineStatus 'OBSERVED_ONLY' 'Cache is not an active response'
Assert-Equal $cache.ADMatchStatus 'NAME_UNKNOWN' 'Unnamed cache entry'
$lease=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.6'
Assert-Equal $lease.HostNameSource 'DHCP_LEASE' 'Lease name evidence'
Assert-Equal $lease.OnlineStatus 'OBSERVED_ONLY' 'Lease is not current liveness'
$script:fixtureNmapFails=$true
$script:fixtureAdFails=$true
$fixture=Invoke-NetworkInventory -Cidr @('192.0.2.0/29') -Throttle 2 -ProbeTimeout 100 -TimeBudget 30 -MaxAddresses 10 -AdDnsMaxNames 10 -AuditDetails $fixtureAudit
Assert-Equal $fixture.Metadata.ProbeMethod 'BUILTIN_ICMP_TCP' 'Nmap failure falls back'
Assert-Equal $script:fixtureProbeCalled 1 'Fallback called once'
Assert-Equal $fixture.Metadata.ADCatalogStatus 'UNAVAILABLE' 'AD failure independent of discovery'
$foreign=$fixture.Hosts | Where-Object IPAddress -eq '192.0.2.3'
Assert-Equal $foreign.OnlineStatus 'RESPONDED' 'TCP refusal is response evidence'
Assert-Equal $foreign.ADMatchStatus 'AD_UNAVAILABLE' 'No false AD absence when catalog unavailable'
Write-Host "Network discovery assertions passed: $count"
