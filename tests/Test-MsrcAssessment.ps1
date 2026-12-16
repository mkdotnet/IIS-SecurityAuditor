#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Audit-IISSecurity.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
foreach ($name in @('Read-MsrcCvrf','Get-MsrcServerProduct','Get-MsrcFrameworkMatch','Get-MsrcRuntimeMatch','Get-MsrcRuntimeCveAssessment','Get-MsrcAssessment','Get-ModernRuntimeAssessment','Invoke-ExtendedAssessment')) {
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
# All advisory IDs, KBs and thresholds below are synthetic fixtures, not security guidance.
$xml=@'
<cvrfdoc xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1" xmlns:prod="http://www.icasi.org/CVRF/schema/prod/1.1" xmlns:v="http://www.icasi.org/CVRF/schema/vuln/1.1">
<DocumentTracking><CurrentReleaseDate>2026-12-16T00:00:00Z</CurrentReleaseDate></DocumentTracking>
<prod:ProductTree><prod:Branch Name="Windows"><prod:Branch Name="Server">
<prod:FullProductName ProductID="a">Windows Server 2022</prod:FullProductName>
<prod:FullProductName ProductID="b">Windows Server 2022 (Server Core installation)</prod:FullProductName>
<prod:FullProductName ProductID="c">Windows Server 2025</prod:FullProductName>
<prod:FullProductName ProductID="f">.NET Framework 3.5 AND 4.8 on Windows Server 2022</prod:FullProductName>
<prod:FullProductName ProductID="r">.NET Runtime 10.0 on Windows</prod:FullProductName>
<prod:FullProductName ProductID="s">.NET 10.0</prod:FullProductName>
</prod:Branch></prod:Branch></prod:ProductTree>
<v:Vulnerability><v:CVE>CVE-2099-10001</v:CVE><v:Title>Internet Information Services test vulnerability</v:Title>
<v:ProductStatuses><v:Status Type="Known Affected"><v:ProductID>a</v:ProductID><v:ProductID>b</v:ProductID><v:ProductID>c</v:ProductID></v:Status></v:ProductStatuses>
<v:Threats><v:Threat Type="Severity"><v:Description>Important</v:Description><v:ProductID>a</v:ProductID></v:Threat></v:Threats>
<v:Remediations>
<v:Remediation Type="Vendor Fix"><v:Description>9999001</v:Description><v:FixedBuild>10.0.20348.100</v:FixedBuild><v:ProductID>a</v:ProductID></v:Remediation>
<v:Remediation Type="Vendor Fix"><v:Description>9999002</v:Description><v:FixedBuild>10.0.20348.200</v:FixedBuild><v:ProductID>b</v:ProductID></v:Remediation>
<v:Remediation Type="Vendor Fix"><v:Description>9999003</v:Description><v:FixedBuild>10.0.26100.500</v:FixedBuild><v:ProductID>c</v:ProductID></v:Remediation>
<v:Remediation Type="Mitigation"><v:Description>9999999</v:Description><v:ProductID>a</v:ProductID></v:Remediation>
</v:Remediations></v:Vulnerability>
<v:Vulnerability><v:CVE>CVE-2099-10002</v:CVE><v:Title>.NET Framework test vulnerability</v:Title><v:ProductStatuses><v:Status Type="Known Affected"><v:ProductID>f</v:ProductID></v:Status></v:ProductStatuses><v:Remediations><v:Remediation Type="Vendor Fix"><v:Description>9999004</v:Description><v:FixedBuild>2.0.50727.9999 AND 4.8.9999.0</v:FixedBuild><v:ProductID>f</v:ProductID></v:Remediation></v:Remediations></v:Vulnerability>
<v:Vulnerability><v:CVE>CVE-2099-10003</v:CVE><v:Title>.NET test vulnerability</v:Title><v:ProductStatuses><v:Status Type="Known Affected"><v:ProductID>r</v:ProductID><v:ProductID>s</v:ProductID></v:Status></v:ProductStatuses><v:Remediations><v:Remediation Type="Vendor Fix"><v:Description>Update runtime</v:Description><v:FixedBuild>10.0.16</v:FixedBuild><v:ProductID>r</v:ProductID></v:Remediation><v:Remediation Type="Vendor Fix"><v:Description>Update SDK</v:Description><v:FixedBuild>10.0.405</v:FixedBuild><v:ProductID>s</v:ProductID></v:Remediation></v:Remediations></v:Vulnerability>
<v:Vulnerability><v:CVE>CVE-2099-10004</v:CVE><v:Title>IIS test no vendor fix</v:Title><v:ProductStatuses><v:Status Type="Known Affected"><v:ProductID>a</v:ProductID></v:Status></v:ProductStatuses></v:Vulnerability>
<v:Vulnerability><v:CVE>CVE-2099-10005</v:CVE><v:Title>Unrelated Word test</v:Title><v:ProductStatuses><v:Status Type="Known Affected"><v:ProductID>a</v:ProductID></v:Status></v:ProductStatuses></v:Vulnerability>
</cvrfdoc>
'@
$rules=@(Read-MsrcCvrf $xml 'synthetic')
Assert-Equal $rules.Count 7 'Dynamic catalog excludes unrelated titles and non-vendor fixes'
$r=$rules | Where-Object {$_.CVE -eq 'CVE-2099-10001' -and $_.ProductID -eq 'a'}
Assert-Equal $r.KB 'KB9999001' 'Product-linked KB'
Assert-Equal $r.Severity 'Important' 'Product-linked severity'
Assert-Equal $r.FixedBuild '10.0.20348.100' 'Vendor fixed build'
Assert-Equal ($rules | Where-Object CVE -eq 'CVE-2099-10004').SourceStatus 'NO_VENDOR_FIX' 'Missing fix not ignored'
Assert-Throws {Read-MsrcCvrf '<html>error</html>' 'invalid'} 'Reject wrong document'
Assert-Throws {Read-MsrcCvrf '<!DOCTYPE cvrfdoc [<!ENTITY x SYSTEM "file:///C:/test">]><cvrfdoc>&x;</cvrfdoc>' 'invalid'} 'Reject DTD'
$d=[pscustomobject]@{OS='Microsoft Windows Server 2022 Standard';Edition='ServerStandard';InstallationType='Server';OSBuildVerified=$true;Build='20348.150';Framework='4.8';Net35='INSTALLED';InstalledKBs=@();MissingUpdates=@();Overall='BASELINE_PASS_ONLY'}
Assert-Equal (Get-MsrcServerProduct $d) 'Windows Server 2022' 'Exact server mapping'
Assert-Equal (Get-MsrcAssessment $d $r).Status 'FIX_BUILD_MET' 'Same branch cumulative build'
$d.Build='20348.90'
Assert-Equal (Get-MsrcAssessment $d $r).Status 'BELOW_FIXED_BUILD' 'Below fixed build'
$d.InstalledKBs=@('KB9999001')
Assert-Equal (Get-MsrcAssessment $d $r).Status 'KB_PRESENT' 'Exact installed KB evidence'
$d.MissingUpdates=@([pscustomobject]@{KB='KB9999001'})
Assert-Equal (Get-MsrcAssessment $d $r).Status 'CONFLICTING_KB_EVIDENCE' 'Conflicting WUA evidence'
$d.MissingUpdates=@();$d.InstalledKBs=@()
$d.InstallationType='Server Core'
Assert-Equal (Get-MsrcAssessment $d $r).Status 'PRODUCT_MAPPING_REVIEW' 'Core does not inherit GUI product'
$d.InstallationType='Server'
$d.OSBuildVerified=$false
Assert-Equal (Get-MsrcServerProduct $d) '' 'Missing UBR'
$d.OSBuildVerified=$true
$d.OS='Microsoft Windows Server 2025 Standard';$d.Build='26100.600'
$r25=$rules | Where-Object {$_.ProductID -eq 'c'}
Assert-Equal (Get-MsrcAssessment $d $r25).Status 'KB_OR_BRANCH_REVIEW' '2025 branch comparison withheld'
$d.OS='Microsoft Windows Server 2022 Standard';$d.Build='20348.150'
$fr=$rules | Where-Object ProductID -eq 'f'
Assert-Equal (Get-MsrcFrameworkMatch $d $fr.ProductName) $true 'Composite Framework match'
Assert-Equal (Get-MsrcAssessment $d $fr).Status 'KB_OR_BRANCH_REVIEW' 'Composite FixedBuild not OS build'
$d.Net35='NOT_INSTALLED'
Assert-Equal (Get-MsrcFrameworkMatch $d $fr.ProductName) $false 'Composite feature requirement'
$d.Net35='INSTALLED';$d.InstalledKBs=@('KB9999004')
Assert-Equal (Get-MsrcAssessment $d $fr).Status 'KB_PRESENT' 'Framework exact KB'
$d.Overall='REMOTE_FAILED'
Assert-Equal (Get-MsrcAssessment $d $r).Status 'AUDIT_UNAVAILABLE' 'Failed remote audit'
$d.Overall='BASELINE_PASS_ONLY';$d.InstalledKBs=@()
$idx=@{'releases-index'=@([pscustomobject]@{'channel-version'='10.0';'latest-runtime'='10.0.16';'support-phase'='active';'eol-date'='2028-11-14'},[pscustomobject]@{'channel-version'='9.0';'latest-runtime'='9.0.23';'support-phase'='eol';'eol-date'='2026-11-10'})}
$rt=[pscustomobject]@{Product='Microsoft.NETCore.App';Version='10.0.15';Architecture='x64';Path='C:\synthetic'}
Assert-Equal (Get-ModernRuntimeAssessment $rt $idx ([datetime]'2026-12-16')).Status 'UPDATE_AVAILABLE' 'Older patch'
$rr=$rules | Where-Object ProductID -eq 'r';$sdk=$rules | Where-Object ProductID -eq 's'
Assert-Equal (Get-MsrcRuntimeCveAssessment $rt $rr $idx).Status 'BELOW_RUNTIME_FIX' 'Explicit runtime fixed version corroborated'
Assert-Equal (Get-MsrcRuntimeCveAssessment $rt $sdk $idx).Status 'RUNTIME_APPLICABILITY_REVIEW' 'SDK not compared to runtime'
$rt.Version='10.0.16'
Assert-Equal (Get-MsrcRuntimeCveAssessment $rt $rr $idx).Status 'RUNTIME_FIX_VERSION_MET' 'Fixed runtime recorded'
$rt.Version='9.0.23'
Assert-Equal (Get-ModernRuntimeAssessment $rt $idx ([datetime]'2026-12-16')).Status 'OUT_OF_SUPPORT' 'EOL despite latest patch'
$rt.Version='10.0.15-preview.1'
Assert-Equal (Get-ModernRuntimeAssessment $rt $idx ([datetime]'2026-12-16')).Status 'PRERELEASE_OR_VERSION_REVIEW' 'Prerelease not parsed as stable'
$rt.Version='10.0.15'
$d | Add-Member -NotePropertyName ModernRuntimes -NotePropertyValue @($rt)
$d | Add-Member -NotePropertyName ModernRuntimeStatus -NotePropertyValue 'SUCCESS'
$d | Add-Member -NotePropertyName HostingBundles -NotePropertyValue @([pscustomobject]@{Name='Hosting Bundle';Version='10.0.15'})
$d | Add-Member -NotePropertyName AncmModules -NotePropertyValue @([pscustomobject]@{Path='C:\synthetic\aspnetcorev2.dll';FileVersion='1.2.3.4'})
# Offline pipeline fixture. Never contact Microsoft or any real host in CI.
function Invoke-WebRequest {throw 'Network call forbidden in fixture'}
function Invoke-RestMethod {throw 'Network call forbidden in fixture'}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('IIS-MSRC-test-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $dir
try {
    $x=Join-Path $dir 'fixture.xml';$j=Join-Path $dir 'release-index.json'
    Set-Content -LiteralPath $x -Value $xml -Encoding UTF8
    ConvertTo-Json -InputObject $idx -Depth 6 | Set-Content -LiteralPath $j -Encoding UTF8
    $items=@([pscustomobject]@{Target='fixture';Data=$d})
    $result=Invoke-ExtendedAssessment -AuditDetails $items -Enabled -CvrfPaths @($x) -ReleasePath $j
    Assert-Equal $result.Metadata.Status 'CATALOG_LOADED' 'Offline catalog loaded'
    Assert-Equal $result.Metadata.AdvisoryCount 4 'Future CVEs automatically recognized'
    Assert-Equal @($result.Hosting).Count 2 'Hosting and ANCM recorded'
    Assert-Equal @($result.Runtimes).Count 1 'Runtime recorded'
    Assert-Equal @($result.Assessments | Where-Object Status -eq 'BELOW_RUNTIME_FIX').Count 1 'Runtime CVE evidence'
    Assert-Equal @($result.Assessments | Where-Object Status -eq 'NO_VENDOR_FIX_REVIEW').Count 1 'No fix retained'
    $result=Invoke-ExtendedAssessment -AuditDetails $items -Enabled -CvrfPaths @((Join-Path $dir 'missing.xml'))
    Assert-Equal $result.Metadata.Status 'NO_CATALOG' 'Unavailable catalog not pass'
    $result=Invoke-ExtendedAssessment -AuditDetails $items
    Assert-Equal $result.Metadata.Status 'NOT_REQUESTED' 'Offline default'
    Assert-Equal @($result.Assessments).Count 0 'No advisory claims without catalog'
} finally {Remove-Item -LiteralPath $dir -Recurse -Force}
Write-Host "MSRC and modern runtime assertions passed: $count"
