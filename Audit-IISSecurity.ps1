#requires -Version 5.1
<#
.SYNOPSIS
  Version 2.7-preview | Windows patch and IIS security audit, baseline 2026-12-16.
  No OS allowlist for inventory/WUA. Unknown CVE baselines remain REVIEW.
  Requires Windows PowerShell 5.1 or compatible Windows host.
  References: https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
  https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519/
  File version thresholds cross-checked against https://github.com/peterschmidtdk/NemesIIS-Scan (third-party matrix).
  Run locally or centrally via Kerberos/WinRM. No updates installed or rebooted.
  Default: local full audit; use -FastOnly to skip online WUA search.
  Optional -LocalWuaCollector uses a temporary local SYSTEM task for the reboot flag only.
  WUA results reflect the configured update source, not the entire MS catalog.
  -NetworkDiscovery is opt-in. It sends bounded host-discovery probes only to authorized IPv4 scopes; no login attempts to discovered devices.
#>
[CmdletBinding(DefaultParameterSetName='Local')]
param(
    [Parameter(ParameterSetName='Local')][switch]$Local,
    [Parameter(Mandatory,ParameterSetName='Names')][string[]]$ComputerName,
    [Parameter(Mandatory,ParameterSetName='OU')][string]$SearchBase,
    [Parameter(Mandatory,ParameterSetName='Domain')][switch]$AllDomainServers,
    [Parameter(ParameterSetName='Names')]
    [Parameter(ParameterSetName='OU')]
    [Parameter(ParameterSetName='Domain')]
    [Parameter(ParameterSetName='AllComputers')][pscredential]$Credential,
    [switch]$FastOnly,
    [switch]$LocalWuaCollector, # Opt-in: temporary SYSTEM task for the WUA reboot flag on remote targets
    [Parameter(Mandatory,ParameterSetName='AllComputers')]
    [Parameter(ParameterSetName='OU')][switch]$AllDomainComputers, # Include workstations and missing AD OS metadata
    [switch]$NetworkDiscovery,
    [switch]$DiscoveryOSDetection,
    [switch]$DiscoveryWindowsOnly,
    [string[]]$DiscoveryCidr,
    [ValidateRange(1,64)][int]$DiscoveryThrottleLimit=24,
    [ValidateRange(100,10000)][int]$DiscoveryProbeTimeoutMs=750,
    [ValidateRange(30,3600)][int]$DiscoveryTimeoutSeconds=300,
    [ValidateRange(1,16384)][int]$DiscoveryMaxAddresses=4096,
    [ValidateRange(0,4096)][int]$DiscoveryAdDnsMaxNames=1024, # 0 disables optional AD forward-name correlation
    [string[]]$DiscoveryDhcpServer,
    [string[]]$DiscoveryInventoryCsv,
    [switch]$MsrcAssessment,
    [string[]]$MsrcMonth,
    [string[]]$MsrcCvrfPath,
    [string]$DotNetReleaseIndexPath,
    [ValidateRange(5,120)][int]$AdvisoryTimeoutSeconds=45,
    [switch]$ThreatHunt,
    [ValidateRange(1,90)][int]$HuntDays = 30,
    [switch]$OpenReport,
    [ValidateRange(1,32)][int]$ThrottleLimit = 12,
    [ValidateRange(30,3600)][int]$BatchTimeoutSeconds = 600,
    [string]$OutputDirectory = (Join-Path $PWD ('IIS-Audit-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
if (($MsrcMonth -or $MsrcCvrfPath -or $DotNetReleaseIndexPath) -and -not $MsrcAssessment) {throw 'MSRC source parameters require -MsrcAssessment.'}
if (@($MsrcMonth).Count + @($MsrcCvrfPath).Count -gt 12) {throw 'Select at most 12 MSRC source documents per run.'}
if (($DiscoveryOSDetection -or $DiscoveryWindowsOnly) -and -not $NetworkDiscovery) {throw 'DiscoveryOSDetection and DiscoveryWindowsOnly require -NetworkDiscovery.'}
$worker = {
    param([bool]$SkipScan,[bool]$Hunt,[int]$Days,[bool]$IsRemote=$false,[bool]$UseLocalWuaCollector=$false)
    $ErrorActionPreference = 'Stop'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $missing = New-Object 'System.Collections.Generic.List[object]'
    $files = New-Object 'System.Collections.Generic.List[object]'
    $apps = New-Object 'System.Collections.Generic.List[object]'
    $workers = New-Object 'System.Collections.Generic.List[object]'
    $findings = New-Object 'System.Collections.Generic.List[object]'
    function Add-Finding($kind,$severity,$location,$detail) {
        $findings.Add([pscustomobject]@{Kind=$kind;Severity=$severity;Location=$location;Detail=$detail})
    }
    function Get-NumericVersion($f) {
        $v = $f.VersionInfo
        return [version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
    }
    # Pure helpers are exercised by tests/Test-RestartEvidence.ps1.
    function Convert-EvidenceUtc([datetime]$Time,[bool]$UnspecifiedIsUtc) {
        if ($Time.Kind -eq [DateTimeKind]::Unspecified -and $UnspecifiedIsUtc) {
            return [datetime]::SpecifyKind($Time,[DateTimeKind]::Utc)
        }
        return $Time.ToUniversalTime()
    }
    # Presentation only: keep full UTC evidence for comparisons and machine consumers.
    function Format-LocalEvidenceTime([datetime]$Time,[bool]$UnspecifiedIsUtc=$false) {
        $utc=Convert-EvidenceUtc $Time $UnspecifiedIsUtc
        return $utc.ToLocalTime().ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
    }
    function Get-DotNetParentKB([int]$Build,[string]$ComponentKB) {
        switch ($Build) {
            20348 { if ($ComponentKB -in @('KB5137287','KB5137284')) {return 'KB5139776'} }
            17763 { if ($ComponentKB -in @('KB5137289','KB5137290')) {return 'KB5139772'} }
            19044 { if ($ComponentKB -in @('KB5137288','KB5137285')) {return 'KB5139806'} }
            19045 { if ($ComponentKB -in @('KB5137288','KB5137285')) {return 'KB5139773'} }
        }
        return ''
    }
    function Resolve-PatchChronology {
        param([string]$KB,[string]$ParentKB,[object[]]$History,[object[]]$Events,[object[]]$Packages,[object[]]$Qfe,[datetime]$Boot)
        $out=[ordered]@{KB=$KB;MatchedKB='';InstalledAt='';Source='';Precision='UNKNOWN';Status='UNVERIFIED';TimeUtc=$null}
        if (-not $KB -or $KB -eq 'KB5143588') {return [pscustomobject]$out}
        $rx='(?<![A-Za-z0-9])'+[regex]::Escape($KB)+'(?!\d)'
        $q=@($Qfe | Where-Object {$_.HotFixID -eq $KB})
        $installedPackages=@($Packages | Where-Object {$_.PackageName -match $rx -and $_.PackageState -eq 'Installed'})
        $ids=@($KB)
        # An offering KB is chronology evidence, never standalone proof of component installation.
        if ($ParentKB -and ($q.Count -or $installedPackages.Count)) {$ids+=$ParentKB}
        $candidate=New-Object 'System.Collections.Generic.List[object]'
        $qDates=@($q | Where-Object {$_.InstalledOn} | ForEach-Object {[datetime]$_.InstalledOn} | Sort-Object -Descending)
        $qDate=if ($qDates.Count) {$qDates[0].Date} else {$null}
        foreach ($id in $ids) {
            $pattern='(?<![A-Za-z0-9])'+[regex]::Escape($id)+'(?!\d)'
            foreach ($h in @($History | Where-Object {$_.Title -match $pattern -and $_.Date})) {
                $d=Convert-EvidenceUtc ([datetime]$h.Date) $true
                if ($qDate -and $d.ToLocalTime().Date -lt $qDate) {continue}
                $candidate.Add([pscustomobject]@{TimeUtc=$d;Source='WUA_HISTORY';MatchedKB=$id})
            }
            foreach ($e in @($Events | Where-Object {$_.Text -match $pattern -and $_.TimeCreated})) {
                $d=Convert-EvidenceUtc ([datetime]$e.TimeCreated) $false
                if ($qDate -and $d.ToLocalTime().Date -lt $qDate) {continue}
                $candidate.Add([pscustomobject]@{TimeUtc=$d;Source=$e.Source;MatchedKB=$id})
            }
        }
        foreach ($p in $installedPackages) {
            if ($p.InstallTime) {
                try {
                    $d=Convert-EvidenceUtc ([datetime]$p.InstallTime) $true
                    if ($d.Year -lt 2000 -or ($qDate -and $d.ToLocalTime().Date -lt $qDate)) {continue}
                    $candidate.Add([pscustomobject]@{TimeUtc=$d;Source='CBS_INSTALL_TIME';MatchedKB=$KB})
                } catch { }
            }
        }
        $latest=$candidate | Sort-Object TimeUtc -Descending | Select-Object -First 1
        if ($latest) {
            $out.TimeUtc=$latest.TimeUtc; $out.InstalledAt=Format-LocalEvidenceTime $latest.TimeUtc $true
            $out.Source=$latest.Source; $out.MatchedKB=$latest.MatchedKB; $out.Precision='EXACT'
            $out.Status=if ($latest.TimeUtc -gt (Convert-EvidenceUtc $Boot $false)) {'RESTART_REQUIRED'} else {'VERIFIED'}
        } elseif ($qDate) {
            $out.InstalledAt=$qDate.ToString('yyyy-MM-dd'); $out.Source='QFE_DATE'; $out.MatchedKB=$KB; $out.Precision='DATE_ONLY'
            $out.Status=if ($qDate -gt $Boot.Date) {'RESTART_REQUIRED'} elseif ($qDate -eq $Boot.Date) {'SAME_DAY_UNVERIFIED'} else {'DATE_ONLY_BEFORE_BOOT'}
        }
        return [pscustomobject]$out
    }
    function Test-AccessDenied([System.Exception]$Exception) {
        while ($Exception) {
            if ($Exception -is [UnauthorizedAccessException] -or $Exception.HResult -eq -2147024891) {return $true}
            $Exception=$Exception.InnerException
        }
        return $false
    }
    function Get-InstallEvents([string]$LogName,[string]$Source,[datetime]$Since) {
        $out=[ordered]@{Status='UNKNOWN';Events=@()}
        try {
            $log=Get-WinEvent -ListLog $LogName -ErrorAction Stop
            if (-not $log.IsEnabled) {$out.Status='DISABLED';return [pscustomobject]$out}
            $ev=@(Get-WinEvent -FilterHashtable @{LogName=$LogName;ProviderName='Microsoft-Windows-WindowsUpdateClient';Id=19;StartTime=$Since} -MaxEvents 500 -ErrorAction Stop)
            $out.Status=if ($ev.Count -ge 500) {'CAPPED'} else {'SUCCESS'}
            $out.Events=@(foreach ($e in $ev) {
                $message=''
                try {$message=[string]$e.Message} catch {}
                try {$message+=' '+$e.ToXml()} catch {}
                if ($message.Trim()) {[pscustomobject]@{TimeCreated=$e.TimeCreated;Text=$message;Source=$Source}}
            })
            if ($out.Events.Count -lt $ev.Count) {$out.Status='PARTIAL'}
        } catch {
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') {$out.Status='NO_EVENTS'}
            elseif (Test-AccessDenied $_.Exception) {$out.Status='ACCESS_DENIED'}
            else {$out.Status='UNAVAILABLE'}
        }
        return [pscustomobject]$out
    }
    function Get-RebootSummary([object[]]$Flags,[string]$WuaStatus) {
        $known=@($Flags | Where-Object {$null -ne $_.Value})
        $positive=@($known | Where-Object {$_.Value -eq $true})
        $complete=($known.Count -eq $Flags.Count -and $WuaStatus -in @('REQUIRED','NOT_REQUIRED'))
        $status=if ($positive.Count -or $WuaStatus -eq 'REQUIRED') {'INDICATORS_FOUND'} elseif ($known.Count -or $WuaStatus -eq 'NOT_REQUIRED') {'NO_INDICATORS_FOUND'} else {'UNVERIFIED'}
        return [pscustomobject]@{Status=$status;Coverage=if ($complete) {'COMPLETE'} elseif ($known.Count -or $WuaStatus -in @('REQUIRED','NOT_REQUIRED')) {'PARTIAL'} else {'UNAVAILABLE'}}
    }
    function Invoke-LocalWuaRebootProbe {
        # No script/output file or trigger: fixed command, unique task, no persistent schedule.
        # Only called with explicit opt-in and an existing authorized admin session.
        $name='IIS-SecurityAuditor-Wua-'+[guid]::NewGuid().ToString('N')
        $out=[ordered]@{Status='ERROR';Cleanup='NOT_CREATED';Detail=''}
        $created=$false
        try {
            $code="try { if ((New-Object -ComObject Microsoft.Update.SystemInfo -ErrorAction Stop).RebootRequired) { exit 10 } else { exit 11 } } catch { exit 12 }"
            $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
            $exe=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $action=New-ScheduledTaskAction -Execute $exe -Argument "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
            $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            $null=Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -ErrorAction Stop
            $created=$true; $out.Cleanup='PENDING'
            $before=(Get-ScheduledTaskInfo -TaskName $name -ErrorAction Stop).LastRunTime
            Start-ScheduledTask -TaskName $name -ErrorAction Stop
            $deadline=[datetime]::UtcNow.AddSeconds(45)
            $out.Status='TIMEOUT'
            do {
                Start-Sleep -Seconds 1
                $task=Get-ScheduledTask -TaskName $name -ErrorAction Stop
                $info=Get-ScheduledTaskInfo -TaskName $name -ErrorAction Stop
                if ($info.LastRunTime -gt $before -and $task.State -notin @('Running','Queued') -and $info.LastTaskResult -ne 267009) {
                    $out.Status=switch ([int64]$info.LastTaskResult) {10 {'REQUIRED'} 11 {'NOT_REQUIRED'} 12 {'ERROR'} default {'ERROR'}}
                    if ($out.Status -eq 'ERROR') {$out.Detail="Task result $($info.LastTaskResult)"}
                    break
                }
            } while ([datetime]::UtcNow -lt $deadline)
        } catch {$out.Status='ERROR';$out.Detail=$_.Exception.Message}
        finally {
            if ($created) {
                try {
                    $task=Get-ScheduledTask -TaskName $name -ErrorAction Stop
                    if ($task.State -in @('Running','Queued')) {Stop-ScheduledTask -TaskName $name -ErrorAction Stop}
                    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop
                    $out.Cleanup='REMOVED'
                } catch {$out.Cleanup='FAILED';$out.Detail+=" Cleanup failed for $name; review manually."}
            }
        }
        return [pscustomobject]$out
    }
    $r = [ordered]@{
        ComputerName=$env:COMPUTERNAME; ScanTimeUtc=[datetime]::UtcNow.ToString('o'); ScanTimeLocal=(Format-LocalEvidenceTime ([datetime]::Now)); TimeZone=[TimeZoneInfo]::Local.Id; TimeZoneOffset=[datetimeoffset]::Now.ToString('zzz'); BaselineDate='2026-12-16';
        IPAddress=''; IPv6Address=''; IPInventoryStatus='NOT_CHECKED'; ComputerDomain=''; PartOfDomain=$null;
        OS=''; Edition=''; Build=''; RequiredBuild=''; IIS='UNKNOWN'; Framework='UNKNOWN'; Release=$null; DotNetVersion='';
        SystemWeb64=''; SystemWeb32=''; WindowsKB=''; WindowsKBEvidence=''; WindowsStatus='UNKNOWN';
        DotNetKB=''; DotNetKBEvidence=''; DotNetStatus='UNKNOWN'; LastBoot=''; LastBootUtc=''; PendingReboot=$null;
        CVE142748='UNKNOWN'; CVE105519='UNKNOWN'; CVE145705='UNKNOWN'; Net35='UNKNOWN'; Net35Status='UNKNOWN'; FileStatus='UNKNOWN'; WorkerStatus='NOT_CHECKED'; ConfigStatus='NOT_CHECKED'; HuntStatus='NOT_RUN'; FindingsCount=0; HighFindingsCount=0;
        WuaRebootStatus='NOT_CHECKED'; WuaRebootSource=''; WuaDirectStatus='NOT_CHECKED'; WuaDirectError=''; LocalWuaCleanup='NOT_REQUESTED'; RebootEvidenceCoverage='UNAVAILABLE';
        CBSRebootPending=$null; WindowsUpdateRebootRequired=$null; PendingFileRenameOperations=$null; CBSPackagesPending=$null;
        SecurityPatchRestartStatus='UNVERIFIED'; GeneralRebootStatus='UNVERIFIED'; WorkerRestartStatus='NOT_CHECKED';
        WindowsPatchInstalledAt=''; DotNetPatchInstalledAt=''; WindowsPatchInstalledAtUtc=''; DotNetPatchInstalledAtUtc=''; DotNetParentKB=''; DotNetComponentKB=''; InstallEvidenceSource='';
        WindowsPatchTimePrecision='UNKNOWN'; DotNetPatchTimePrecision='UNKNOWN'; WuaHistoryStatus='NOT_CHECKED'; SystemEventStatus='NOT_CHECKED'; OperationalEventStatus='NOT_CHECKED'; CBSInventoryStatus='NOT_CHECKED';
        RestartStatus='UNVERIFIED'; InstallEvidence=''; UpdateAssessment='NOT_RUN'; RebootEvidence=''; UpdateSource=''; WSUS=''; ScanStatus='NOT_RUN'; MissingSecurity=$null;
        MissingSoftware=$null; HiddenSecurity=$null; Overall='REVIEW'; Notes=''; MissingUpdates=@(); Files=@(); Apps=@(); Workers=@(); Findings=@()
    }
    try {
        # Query the target itself, never infer its interfaces from controller DNS.
        try {
            $adapters=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)
            $v4=@(); $v6=@()
            foreach ($adapter in $adapters) {
                foreach ($address in @($adapter.IPAddress)) {
                    $parsed=$null
                    if (-not [Net.IPAddress]::TryParse([string]$address,[ref]$parsed)) {continue}
                    if ([Net.IPAddress]::IsLoopback($parsed)) {continue}
                    if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
                        if ($parsed.Equals([Net.IPAddress]::Any)) {continue}
                        $v4+=$parsed.ToString()
                    } elseif ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
                        if ($parsed.Equals([Net.IPAddress]::IPv6Any)) {continue}
                        $v6+=$parsed.ToString()
                    }
                }
            }
            $r.IPAddress=(@($v4 | Sort-Object -Unique) -join ', ')
            $r.IPv6Address=(@($v6 | Sort-Object -Unique) -join ', ')
            $r.IPInventoryStatus=if ($v4.Count -or $v6.Count) {'SUCCESS'} else {'NO_ADDRESSES'}
        } catch {$r.IPInventoryStatus='UNAVAILABLE';$notes.Add("IP inventory: $($_.Exception.Message)")}
        $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $cim = Get-CimInstance Win32_OperatingSystem
        try {$cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop; $r.ComputerDomain=[string]$cs.Domain; $r.PartOfDomain=[bool]$cs.PartOfDomain} catch { }
        $r.OS = $cim.Caption; $r.Edition = $os.EditionID
        $r['OSArchitecture']=[string]$cim.OSArchitecture
        $r['InstallationType']=[string]$os.InstallationType
        $r['OSBuildVerified']=($null -ne $os.UBR)
        $r['ModernRuntimeStatus']='SUCCESS'
        $r['ModernRuntimes']=@();$r['HostingBundles']=@();$r['AncmModules']=@()
        # Read inventory only: never launch discovered executables.
        $roots=@{}
        try {
            foreach ($entry in @(@{Path=$env:ProgramFiles;Arch='native'},@{Path=[Environment]::GetEnvironmentVariable('ProgramFiles(x86)');Arch='x86'},@{Path=$env:ProgramW6432;Arch='native'})) {
                if ($entry.Path) {
                    $p=Join-Path $entry.Path 'dotnet'
                    if (Test-Path -LiteralPath $p -PathType Container) {$roots[$p]=$entry.Arch}
                }
            }
            foreach ($reg in @('HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions','HKLM:\SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions')) {
                if (Test-Path -LiteralPath $reg) {
                    foreach ($arch in @(Get-ChildItem -LiteralPath $reg -ErrorAction Stop)) {
                        $loc=(Get-ItemProperty -LiteralPath $arch.PSPath -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
                        if ($loc -and $loc -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $loc -PathType Container)) {$roots[$loc.TrimEnd('\')]=$arch.PSChildName}
                    }
                }
            }
            foreach ($root in $roots.Keys) {
                foreach ($product in @('Microsoft.NETCore.App','Microsoft.AspNetCore.App','Microsoft.WindowsDesktop.App')) {
                    $shared=Join-Path $root "shared\$product"
                    if (-not (Test-Path -LiteralPath $shared -PathType Container)) {continue}
                    foreach ($dir in @(Get-ChildItem -LiteralPath $shared -Directory -ErrorAction Stop | Where-Object Name -match '^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$')) {
                        $r.ModernRuntimes+=@([pscustomobject]@{Product=$product;Version=$dir.Name;Architecture=$roots[$root];Path=$dir.FullName;Evidence='SHARED_DIRECTORY'})
                    }
                }
            }
        } catch {$r.ModernRuntimeStatus='PARTIAL';$notes.Add("Modern runtime inventory: $($_.Exception.Message)")}
        try {
            foreach ($reg in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
                if (Test-Path -LiteralPath $reg) {
                    foreach ($p in @(Get-ItemProperty -Path "$reg\*" -ErrorAction Stop | Where-Object {$_.DisplayName -match '(?i)(Windows Server Hosting|Hosting Bundle|ASP\.NET Core Module)'})) {
                        $r.HostingBundles+=@([pscustomobject]@{Name=[string]$p.DisplayName;Version=[string]$p.DisplayVersion;Evidence='UNINSTALL_REGISTRY'})
                    }
                }
            }
        } catch {$r.ModernRuntimeStatus='PARTIAL';$notes.Add('Hosting bundle registry inventory incomplete.')}
        try {
            foreach ($pf in @($env:ProgramFiles,$env:ProgramW6432,([Environment]::GetEnvironmentVariable('ProgramFiles(x86)'))) | Where-Object {$_} | Sort-Object -Unique) {
                foreach ($rel in @('IIS\Asp.Net Core Module\V2\aspnetcorev2.dll','IIS\Asp.Net Core Module\V2\aspnetcorev2_inprocess.dll','IIS\Asp.Net Core Module\V2\aspnetcorev2_outofprocess.dll','IIS\Asp.Net Core Module\aspnetcore.dll')) {
                    $p=Join-Path $pf $rel
                    if (Test-Path -LiteralPath $p -PathType Leaf) {
                        $v=(Get-Item -LiteralPath $p -ErrorAction Stop).VersionInfo
                        $r.AncmModules+=@([pscustomobject]@{Path=$p;FileVersion=[string]$v.FileVersion;ProductVersion=[string]$v.ProductVersion;Evidence='MODULE_FILE'})
                    }
                }
            }
        } catch {$r.ModernRuntimeStatus='PARTIAL';$notes.Add('ANCM inventory incomplete.')}
        $b = [int]$os.CurrentBuild; $u = [int]$os.UBR; $isServer = ($cim.ProductType -ne 1); $hasUBR = ($null -ne $os.UBR)
        $r.Build = "$b.$u"; $r.LastBoot = Format-LocalEvidenceTime $cim.LastBootUpTime; $r.LastBootUtc=(Convert-EvidenceUtc $cim.LastBootUpTime $false).ToString('o')
        try {
            $feature = Get-WindowsFeature Web-Server -ErrorAction Stop
            if (-not $feature) {throw 'IIS feature inventory unavailable'}
            $r.IIS = if ($feature.Installed) { 'INSTALLED' } else { 'NOT_INSTALLED' }
        } catch {
            try {
                $svc = Get-Service W3SVC -ErrorAction SilentlyContinue
                $r.IIS = if ($svc -or (Test-Path "$env:windir\System32\inetsrv\config\applicationHost.config")) {'INSTALLED'} else {'NOT_INSTALLED'}
            } catch { $notes.Add("IIS role check: $($_.Exception.Message)") }
        }
        $net = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
        if ($net -and $net.Release) {
            $r.Release = [int]$net.Release; $r.DotNetVersion=[string]$net.Version
            if ($r.Release -ge 533320) { $r.Framework='4.8.1' }
            elseif ($r.Release -ge 528040) { $r.Framework='4.8' }
            elseif ($net.Release -ge 461808) { $r.Framework='4.7.2' }
            elseif ($net.Release -ge 461308) { $r.Framework='4.7.1' }
            elseif ($net.Release -ge 460798) { $r.Framework='4.7' }
            elseif ($net.Release -ge 394802) { $r.Framework='4.6.2' }
            else { $r.Framework='OLDER' }
        }
        foreach ($arch in @('Framework64','Framework')) {
            $p = Join-Path $env:windir "Microsoft.NET\$arch\v4.0.30319\System.Web.dll"
            if (Test-Path -LiteralPath $p) {
                $v = (Get-Item -LiteralPath $p).VersionInfo.FileVersion
                if ($arch -eq 'Framework64') { $r.SystemWeb64=$v } else { $r.SystemWeb32=$v }
            }
        }
        $qfe = @(); $qfeOK = $false
        try { $qfe = @(Get-HotFix); $qfeOK = $true }
        catch { $notes.Add("Get-HotFix: $($_.Exception.Message)") }
        $qfeIds = @($qfe | ForEach-Object { $_.HotFixID })
        $r['InstalledKBs']=@($qfeIds);$r['InstalledKBCoverage']=if ($qfeOK) {'SUCCESS'} else {'UNAVAILABLE'}
        # OS-specific baseline; inventory and WUA remain available on every Windows build.
        $win = @{
            14393=@(9784,'KB5143581'); 17763=@(9625,'KB5143582');
            19044=@(7943,'KB5143583'); 19045=@(7943,'KB5143583');
            20348=@(6019,'KB5143584'); 28000=@(3782,'KB5143578')
        }
        if ($isServer) { $win[26100]=@(34034,'KB5143580') }
        else { foreach ($x in @(26100,26200,26300)) { $win[$x]=@(10251,'KB5143579') } }
        $http = @{17763=9623;20348=6016}
        if ($isServer) { $http[26100]=34029 }
        if ($win.ContainsKey($b) -and $hasUBR) {
            $r.RequiredBuild="$b.$($win[$b][0])"; $r.WindowsKB=$win[$b][1]
            $r.WindowsStatus=if ($u -ge $win[$b][0]) {'PASS'} else {'MISSING'}
            if ($isServer -and $b -eq 26100 -and $u -ge 33922 -and $u -lt 34034) {
                if ($qfeIds -contains 'KB5143588') {
                    $r.WindowsKB='KB5143588'; $r.RequiredBuild='26100.33922'; $r.WindowsStatus='PASS_HOTPATCH'
                } else { $r.WindowsStatus='REVIEW_HOTPATCH' }
            }
            if (-not $isServer -and $b -in @(26100,26200,26300) -and $r.WindowsStatus -eq 'MISSING') {
                # Hotpatch client thresholds not asserted here.
                if ($qfeIds -contains 'KB5143587') {$r.WindowsStatus='REVIEW_HOTPATCH'}
            }
        } else { $notes.Add('No verified Windows CVE baseline for this build; general audit continues.') }
        if ($r.WindowsKB -and $qfeIds -contains $r.WindowsKB) { $r.WindowsKBEvidence='QFE' }
        elseif ($r.WindowsStatus -eq 'PASS') { $r.WindowsKBEvidence='BUILD' }
        $r.CVE105519=$r.WindowsStatus
        if ($b -eq 14393) { $r.CVE145705='NOT_LISTED_REVIEW' }
        elseif ($r.WindowsStatus -in @('PASS','PASS_HOTPATCH')) { $r.CVE145705='PASS_CUMULATIVE' }
        elseif ($http.ContainsKey($b) -and $hasUBR -and $u -ge $http[$b]) { $r.CVE145705='PASS' }
        elseif ($http.ContainsKey($b) -and $hasUBR -and $r.WindowsStatus -eq 'MISSING') { $r.CVE145705='MISSING' }
        # .NET package mapping (Microsoft Dec 8 release table).
        $netmap=@{
            14393=@{'4.8'='KB5137295';Legacy='KB5134786'};
            17763=@{'4.8'='KB5137289';Legacy='KB5137290'};
            20348=@{'4.8'='KB5137287';'4.8.1'='KB5137284'};
            19044=@{'4.8'='KB5137288';'4.8.1'='KB5137285'};
            19045=@{'4.8'='KB5137288';'4.8.1'='KB5137285'};
            26100=@{'4.8.1'='KB5137282'};26200=@{'4.8.1'='KB5137282'};
            26300=@{'4.8.1'='KB5137299'};28000=@{'4.8.1'='KB5137297'}
        }
        $family=if ($r.Framework -in @('4.6.2','4.7','4.7.1','4.7.2')) {'Legacy'} else {$r.Framework}
        if ($netmap.ContainsKey($b)) { $r.DotNetKB=[string]$netmap[$b][$family] }
        $cbsPackages=@()
        $r.DotNetComponentKB=$r.DotNetKB
        $r.DotNetParentKB=Get-DotNetParentKB $b $r.DotNetKB
        if ($r.DotNetKB -and $qfeIds -contains $r.DotNetKB) { $r.DotNetKBEvidence='QFE' }
        elseif ($r.DotNetKB) {
            try {
                $cbsPackages=@(Get-WindowsPackage -Online -ErrorAction Stop)
                $r.CBSInventoryStatus='SUCCESS'
                if (@($cbsPackages | Where-Object { $_.PackageName -match ([regex]::Escape($r.DotNetKB)+'(?!\d)') -and $_.PackageState -eq 'Installed' }).Count) { $r.DotNetKBEvidence='CBS_INSTALLED' }
            } catch { $r.CBSInventoryStatus='UNAVAILABLE'; $notes.Add("CBS inventory: $($_.Exception.Message)") }
        }
        # File versions are a second independent signal; do not infer safety for unlisted OS/families.
        $min4=$null; $min2=$null
        if ($r.DotNetKB) {
            if ($family -eq '4.8') {$min4=[version]'4.8.4813.0'}
            elseif ($family -eq '4.8.1') { $min4=if ($b -eq 26300) {[version]'4.8.10011.0'} else {[version]'4.8.9366.0'} }
            elseif ($family -eq 'Legacy') {$min4=[version]'4.7.4152.0'}
            if ($b -eq 14393) {$min2=[version]'2.0.50727.8990'}
            elseif ($b -eq 17763) {$min2=[version]'2.0.50727.9077'}
            else {$min2=[version]'2.0.50727.9192'}
        }
        try {
            if ($isServer) { $f35=Get-WindowsFeature NET-Framework-Core -ErrorAction Stop; if (-not $f35) {throw 'NetFx3 feature inventory unavailable'}; $r.Net35=if ($f35.Installed) {'INSTALLED'} else {'NOT_INSTALLED'} }
            else { $f35=Get-WindowsOptionalFeature -Online -FeatureName NetFx3 -ErrorAction Stop; $r.Net35=if ($f35.State -eq 'Enabled') {'INSTALLED'} elseif ($f35.State -in @('Disabled','DisabledWithPayloadRemoved')) {'NOT_INSTALLED'} else {'UNKNOWN'} }
        } catch { $notes.Add("NetFx3 feature: $($_.Exception.Message)") }
        $paths=@(); $fileError=$false
        foreach ($arch in @('Framework','Framework64')) {
            foreach ($ver in @('v4.0.30319','v2.0.50727')) {
                $path=Join-Path $env:windir "Microsoft.NET\$arch\$ver\System.Web.dll"
                if (Test-Path -LiteralPath $path) {$paths += $path}
            }
        }
        foreach ($root in @('Microsoft.NET\assembly\GAC_MSIL\System.Web','Microsoft.NET\assembly\GAC_32\System.Web','Microsoft.NET\assembly\GAC_64\System.Web','assembly\GAC_MSIL\System.Web','assembly\GAC_32\System.Web','assembly\GAC_64\System.Web','assembly\GAC\System.Web')) {
            $path=Join-Path $env:windir $root
            if (Test-Path -LiteralPath $path) {
                try {$paths += @(Get-ChildItem -LiteralPath $path -Filter System.Web.dll -Recurse -File -ErrorAction Stop | Select-Object -ExpandProperty FullName)} catch {$fileError=$true; $notes.Add("GAC inventory: $($_.Exception.Message)")}
            }
        }
        foreach ($path in @($paths | Sort-Object -Unique)) {
            try {
                $f=Get-Item -LiteralPath $path -ErrorAction Stop; $v=Get-NumericVersion $f
                $gen=if ($v.Major -eq 2) {'2'} elseif ($v.Major -eq 4) {'4'} else {'Other'}
                $min=if ($gen -eq '2') {$min2} elseif ($gen -eq '4') {$min4} else {$null}
                $state=if (-not $min) {'UNKNOWN'} elseif ($v -ge $min) {'PASS'} else {'BELOW_BASELINE'}
                $files.Add([pscustomobject]@{Path=$path;Version=[string]$v;Family=$gen;Minimum=[string]$min;Status=$state})
            } catch {$fileError=$true; $notes.Add("File inventory: $($_.Exception.Message)")}
        }
        $v4=@($files | Where-Object Family -eq '4'); $v2=@($files | Where-Object Family -eq '2')
        $requiredArch=@('Framework'); if ([Environment]::Is64BitOperatingSystem) {$requiredArch+='Framework64'}
        $missingArch4=$false; $missingArch2=$false
        foreach ($arch in $requiredArch) {
            if (-not ($paths -contains (Join-Path $env:windir "Microsoft.NET\$arch\v4.0.30319\System.Web.dll"))) {$missingArch4=$true}
            if (-not ($paths -contains (Join-Path $env:windir "Microsoft.NET\$arch\v2.0.50727\System.Web.dll"))) {$missingArch2=$true}
        }
        $r.FileStatus=if (@($v4 | Where-Object Status -eq 'BELOW_BASELINE').Count) {'BELOW_BASELINE'} elseif ($min4 -and $v4.Count -and -not $missingArch4 -and -not $fileError -and -not @($v4 | Where-Object Status -ne 'PASS').Count) {'PASS'} else {'UNKNOWN'}
        $r.DotNetStatus=if ($r.FileStatus -eq 'BELOW_BASELINE') {'MISSING'} elseif ($r.FileStatus -eq 'PASS') {'PASS'} else {'NOT_VERIFIED'}
        if ($r.DotNetStatus -eq 'PASS' -and -not $r.DotNetKBEvidence) {$r.DotNetKBEvidence='FILE_BASELINE (verify servicing branch)'}
        $r.Net35Status=if ($r.Net35 -eq 'NOT_INSTALLED') {'NOT_APPLICABLE'} elseif (@($v2 | Where-Object Status -eq 'BELOW_BASELINE').Count) {'MISSING'} elseif ($r.Net35 -eq 'INSTALLED' -and $min2 -and $v2.Count -and -not $missingArch2 -and -not $fileError -and -not @($v2 | Where-Object Status -ne 'PASS').Count) {'PASS'} else {'UNKNOWN'}
        $r.CVE142748=if ($r.DotNetStatus -eq 'MISSING' -or $r.Net35Status -eq 'MISSING') {'MISSING'} elseif ($r.DotNetStatus -eq 'PASS' -and $r.Net35Status -in @('PASS','NOT_APPLICABLE')) {'PASS'} else {'NOT_VERIFIED'}
        $reboot=New-Object 'System.Collections.Generic.List[string]'
        $general=New-Object 'System.Collections.Generic.List[string]'
        $workerRestart=New-Object 'System.Collections.Generic.List[string]'
        $regChecks=@(
            @{Field='CBSRebootPending';Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending';Label='CBS'},
            @{Field='WindowsUpdateRebootRequired';Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired';Label='WindowsUpdate'},
            @{Field='CBSPackagesPending';Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending';Label='CBS PackagesPending'}
        )
        foreach ($check in $regChecks) {
            try {
                $r[$check.Field]=[bool](Test-Path -LiteralPath $check.Path -ErrorAction Stop)
                if ($r[$check.Field]) {$general.Add($check.Label)}
            } catch {$notes.Add("Registry reboot probe unavailable: $($check.Field)")}
        }
        try {
            $sm=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
            $r.PendingFileRenameOperations=[bool]$sm.PendingFileRenameOperations
            if ($r.PendingFileRenameOperations) {$general.Add('PendingFileRenameOperations (review)')}
        } catch {$notes.Add('PendingFileRenameOperations probe unavailable.')}
        $r.WuaRebootSource=if ($IsRemote) {'WINRM_COM'} else {'LOCAL_COM'}
        try {
            $si=New-Object -ComObject Microsoft.Update.SystemInfo -ErrorAction Stop
            $r.WuaRebootStatus=if ($si.RebootRequired) {'REQUIRED'} else {'NOT_REQUIRED'}
        } catch {
            if (Test-AccessDenied $_.Exception) {
                $r.WuaRebootStatus=if ($IsRemote) {'UNAVAILABLE_REMOTE'} else {'ACCESS_DENIED'}
                $r.WuaDirectError="0x80070005 (access denied)"
            } else {$r.WuaRebootStatus='ERROR';$r.WuaDirectError=$_.Exception.Message}
        }
        $r.WuaDirectStatus=$r.WuaRebootStatus
        if ($UseLocalWuaCollector) {$r.LocalWuaCleanup='NOT_NEEDED'}
        if ($UseLocalWuaCollector -and $IsRemote -and $r.WuaRebootStatus -notin @('REQUIRED','NOT_REQUIRED')) {
            $probe=Invoke-LocalWuaRebootProbe
            $r.WuaRebootStatus=$probe.Status; $r.WuaRebootSource='LOCAL_SYSTEM_TASK'; $r.LocalWuaCleanup=$probe.Cleanup
            if ($probe.Detail) {$notes.Add("Local WUA collector: $($probe.Detail)")}
            if ($probe.Cleanup -eq 'FAILED') {Add-Finding 'Coverage' 'High' 'Local WUA collector' 'Temporary task cleanup failed; review Notes and remove the named task.'}
        }
        if ($r.WuaRebootStatus -notin @('REQUIRED','NOT_REQUIRED')) {
            if ($r.WuaRebootSource -eq 'LOCAL_SYSTEM_TASK') {
                $notes.Add("WUA reboot flag: local probe $($r.WuaRebootStatus). Direct probe: $($r.WuaDirectStatus); independent evidence retained.")
            } elseif ($r.WuaRebootStatus -eq 'UNAVAILABLE_REMOTE') {
                $notes.Add('WUA reboot flag unavailable over WinRM. Registry and installation evidence retained; use -LocalWuaCollector or local execution if needed.')
            } else {
                $notes.Add("WUA reboot flag: $($r.WuaRebootStatus). See WuaDirectError.")
            }
        }
        if ($r.WuaRebootStatus -eq 'REQUIRED') {$general.Add('WUA')}
        $flags=@(foreach ($key in @('CBSRebootPending','WindowsUpdateRebootRequired','PendingFileRenameOperations','CBSPackagesPending')) {
            [pscustomobject]@{Name=$key;Value=$r[$key]}
        })
        $summary=Get-RebootSummary $flags $r.WuaRebootStatus
        $r.GeneralRebootStatus=$summary.Status; $r.RebootEvidenceCoverage=$summary.Coverage
        foreach ($item in $general) {$reboot.Add($item)}
        # History and both Event 19 channels are independent. Missing records are not access errors.
        $history=@(); $patchTime=$null
        try {
            $hs=(New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop).CreateUpdateSearcher()
            $total=$hs.GetTotalHistoryCount()
            $r.WuaHistoryStatus=if ($total -gt 500) {'CAPPED'} elseif ($total -gt 0) {'SUCCESS'} else {'NO_EVENTS'}
            if ($total -gt 0) {
                $hc=$hs.QueryHistory(0,[Math]::Min(500,$total))
                for ($hi=0;$hi -lt $hc.Count;$hi++) {
                    $he=$hc.Item($hi)
                    if ($he.Operation -eq 1 -and $he.ResultCode -in @(2,3)) {
                        # Only unequivocal success is eligible for chronology.
                        if ($he.ResultCode -eq 2) {$history+=[pscustomobject]@{Title=$he.Title;Date=$he.Date}}
                    }
                }
            }
        } catch {$r.WuaHistoryStatus=if (Test-AccessDenied $_.Exception) {'ACCESS_DENIED'} else {'UNAVAILABLE'};$notes.Add("WUA history: $($_.Exception.Message)")}
        $since=[datetime]'2026-12-08'
        $sys=Get-InstallEvents 'System' 'SYSTEM_EVENT19' $since
        $op=Get-InstallEvents 'Microsoft-Windows-WindowsUpdateClient/Operational' 'OPERATIONAL_EVENT19' $since
        $r.SystemEventStatus=$sys.Status; $r.OperationalEventStatus=$op.Status
        $installEvents=@($sys.Events)+@($op.Events)
        $winChron=Resolve-PatchChronology -KB $r.WindowsKB -History $history -Events $installEvents -Packages $cbsPackages -Qfe $qfe -Boot $cim.LastBootUpTime
        $netChron=Resolve-PatchChronology -KB $r.DotNetKB -ParentKB $r.DotNetParentKB -History $history -Events $installEvents -Packages $cbsPackages -Qfe $qfe -Boot $cim.LastBootUpTime
        # Avoid DISM overhead when exact history already exists; query once as a fallback.
        if ($r.CBSInventoryStatus -eq 'NOT_CHECKED' -and ($winChron.Precision -ne 'EXACT' -or $netChron.Precision -ne 'EXACT')) {
            try {
                $cbsPackages=@(Get-WindowsPackage -Online -ErrorAction Stop); $r.CBSInventoryStatus='SUCCESS'
                $winChron=Resolve-PatchChronology -KB $r.WindowsKB -History $history -Events $installEvents -Packages $cbsPackages -Qfe $qfe -Boot $cim.LastBootUpTime
                $netChron=Resolve-PatchChronology -KB $r.DotNetKB -ParentKB $r.DotNetParentKB -History $history -Events $installEvents -Packages $cbsPackages -Qfe $qfe -Boot $cim.LastBootUpTime
            } catch {$r.CBSInventoryStatus='UNAVAILABLE';$notes.Add("CBS installation chronology: $($_.Exception.Message)")}
        }
        $r.WindowsPatchInstalledAt=$winChron.InstalledAt; $r.DotNetPatchInstalledAt=$netChron.InstalledAt
        if ($winChron.TimeUtc) {$r.WindowsPatchInstalledAtUtc=$winChron.TimeUtc.ToString('o')}
        if ($netChron.TimeUtc) {$r.DotNetPatchInstalledAtUtc=$netChron.TimeUtc.ToString('o')}
        $r.WindowsPatchTimePrecision=$winChron.Precision; $r.DotNetPatchTimePrecision=$netChron.Precision
        $installEvidence=@(); $sources=@(); $dates=@()
        foreach ($ch in @($winChron,$netChron)) {
            if ($ch.Source) {
                $installEvidence+="$($ch.KB) via $($ch.MatchedKB) $($ch.Source) $($ch.InstalledAt) ($($ch.Precision))"
                $sources+="$($ch.KB):$($ch.Source)"
            }
            if ($ch.TimeUtc) {$dates+=$ch.TimeUtc.ToLocalTime()}
            if ($ch.Status -eq 'RESTART_REQUIRED') {$reboot.Add("Boot predates $($ch.KB) ($($ch.Source))")}
            elseif ($ch.Status -eq 'SAME_DAY_UNVERIFIED') {$reboot.Add("Same-day boot/install for $($ch.KB) (time unverified)")}
        }
        $r.InstallEvidence=$installEvidence -join '; '; $r.InstallEvidenceSource=$sources -join '; '
        $states=@($winChron.Status,$netChron.Status)
        $r.SecurityPatchRestartStatus=if ($states -contains 'RESTART_REQUIRED') {'RESTART_REQUIRED'} elseif ($states -contains 'SAME_DAY_UNVERIFIED') {'SAME_DAY_UNVERIFIED'} elseif ($r.WindowsStatus -eq 'PASS_HOTPATCH') {'HOTPATCH_REVIEW'} elseif ($states -contains 'UNVERIFIED') {'UNVERIFIED'} elseif ($states -contains 'DATE_ONLY_BEFORE_BOOT') {'DATE_ONLY_BEFORE_BOOT'} else {'VERIFIED'}
        if ($dates.Count) {$patchTime=$dates | Sort-Object -Descending | Select-Object -First 1}
        if ($r.IIS -eq 'INSTALLED') {
            $r.WorkerStatus='SUCCESS'; $r.ConfigStatus='SUCCESS'
            $pools=@{}; $manager=$null
            try {
                $mwa=Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
                Add-Type -Path $mwa -ErrorAction Stop
                $manager=New-Object Microsoft.Web.Administration.ServerManager
                foreach ($wp in $manager.WorkerProcesses) {$pools[[int]$wp.ProcessId]=$wp.AppPoolName}
                foreach ($site in $manager.Sites) {
                    foreach ($app in $site.Applications) {
                        $name=$site.Name+$app.Path; $pool=$manager.ApplicationPools[$app.ApplicationPoolName]
                        try {
                            $cfg=$manager.GetWebConfiguration($site.Name,$app.Path)
                            $httpRuntime=$cfg.GetSection('system.web/httpRuntime'); $comp=$cfg.GetSection('system.web/compilation')
                            $auth=$cfg.GetSection('system.web/authentication'); $key=$cfg.GetSection('system.web/machineKey')
                            $legacyEffective='UNVERIFIED'
                            try {
                                $appSettings=$cfg.GetSection('appSettings').GetCollection()
                                foreach ($as in $appSettings) {if ([string]$as.GetAttributeValue('key') -eq 'aspnet:UseLegacySuspiciousPhysicalPathCheck') {$legacyEffective=[string]$as.GetAttributeValue('value')}}
                                if ($legacyEffective -eq 'true') {Add-Finding 'Compatibility' 'High' $name 'Effective legacy suspicious physical path check enabled.'}
                            } catch {Add-Finding 'Coverage' 'Review' $name 'Effective appSettings could not be checked.';$r.ConfigStatus='PARTIAL'}
                            $target=[string]$httpRuntime.GetAttributeValue('targetFramework'); $debug=[bool]$comp.GetAttributeValue('debug')
                            $pragmas=[bool]$comp.GetAttributeValue('urlLinePragmas'); $mode=[string]$auth.GetAttributeValue('mode')
                            # Never export the actual machine keys or other secrets.
                            $staticKey=$false
                            foreach ($attr in @('validationKey','decryptionKey')) { $kv=[string]$key.GetAttributeValue($attr); if ($kv -and $kv -notmatch '^AutoGenerate') {$staticKey=$true}; $kv=$null }
                            $legacyPath='UNSPECIFIED'; $rootPath=''; $localConfig=''
                            $vd=$app.VirtualDirectories['/']
                            if ($vd) {$rootPath=[Environment]::ExpandEnvironmentVariables($vd.PhysicalPath)}
                            if ($rootPath -and $rootPath -notmatch '^\\\\') {
                                $localConfig=Join-Path $rootPath 'web.config'
                                if (Test-Path -LiteralPath $localConfig) {
                                    try {
                                        [xml]$xml=Get-Content -LiteralPath $localConfig -Raw -ErrorAction Stop
                                        $sw=[string]$xml.configuration.runtime.AppContextSwitchOverrides.value
                                        if ($sw -match '(?i)(?:^|;)\s*Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*(true|false)') {$legacyPath=$Matches[1]}
                                        if ($sw -match '(?i)DoNotSanitizeCodeDomPragmaFileName\s*=\s*true') {Add-Finding 'Compatibility' 'High' $name 'Local configuration requests legacy CodeDOM filename behavior.'}
                                        foreach ($setting in @($xml.configuration.appSettings.add)) {if ($setting.key -eq 'aspnet:UseLegacySuspiciousPhysicalPathCheck' -and $setting.value -eq 'true') {Add-Finding 'Compatibility' 'High' $name 'Legacy suspicious physical path check enabled in local config.'}}
                                    } catch {Add-Finding 'Coverage' 'Review' $name 'Local web.config could not be parsed.'; $r.ConfigStatus='PARTIAL'}
                                }
                            } elseif ($rootPath) {Add-Finding 'Coverage' 'Review' $name 'UNC content root not scanned.'; $r.ConfigStatus='PARTIAL'}
                            $clr=if ($pool) {[string]$pool.ManagedRuntimeVersion} else {''}
                            $bit32=if ($pool) {[bool]$pool.Enable32BitAppOnWin64} else {$null}
                            $apps.Add([pscustomobject]@{Site=$site.Name;Application=$app.Path;Pool=$app.ApplicationPoolName;CLR=$clr;Enable32Bit=$bit32;TargetFramework=$target;CompilationTarget=[string]$comp.GetAttributeValue('targetFramework');Debug=$debug;UrlLinePragmas=$pragmas;Authentication=$mode;StaticMachineKey=$staticKey;LocalLegacyPath=$legacyPath;PhysicalPath=$rootPath;MaxRequestKB=$httpRuntime.GetAttributeValue('maxRequestLength');ExecutionTimeout=[string]$httpRuntime.GetAttributeValue('executionTimeout')})
                            if ($debug) {Add-Finding 'Configuration' 'Review' $name 'ASP.NET debug enabled.'}
                            if ($pragmas) {Add-Finding 'Compatibility' 'High' $name 'urlLinePragmas enabled.'}
                            if ($legacyPath -eq 'true') {Add-Finding 'Compatibility' 'High' $name 'Local UseLegacyPathHandling=true.'}
                            if ($staticKey) {Add-Finding 'Configuration' 'Review' $name 'Explicit machine key; assess exposure and rotation if compromise suspected.'}
                            if ($mode -eq 'Forms') {Add-Finding 'Exposure' 'Info' $name 'Forms Authentication configured.'}
                            if ($clr -eq 'v4.0' -and (-not $target -or ($target -match '^4\.[0-9.]+$' -and [version]$target -lt [version]'4.6.2'))) {Add-Finding 'Compatibility' 'Review' $name 'ASP.NET httpRuntime target below 4.6.2 or unspecified.'}
                        } catch { $r.ConfigStatus='PARTIAL'; Add-Finding 'Coverage' 'Review' $name 'Effective IIS application configuration could not be read.' }
                    }
                }
            } catch { $r.ConfigStatus='FAILED'; $notes.Add("IIS configuration: $($_.Exception.Message)") }
            finally {if ($manager) {$manager.Dispose()}}
            $active=@(Get-Process w3wp -ErrorAction SilentlyContinue)
            if (-not $active.Count) {$r.WorkerStatus='NO_ACTIVE_WORKERS'}
            foreach ($proc in $active) {
                try {
                    $started=$proc.StartTime
                    if ($patchTime -and $started -lt $patchTime) {$workerRestart.Add("w3wp PID $($proc.Id) predates patch history");$reboot.Add("w3wp PID $($proc.Id) predates patch history")}
                    $mods=@($proc.Modules | Where-Object {$_.ModuleName -match '^(clr|mscorwks|System\.Web)(\.ni)?\.dll$'})
                    if (-not $mods.Count) { $workers.Add([pscustomobject]@{PID=$proc.Id;Pool=$pools[[int]$proc.Id];Started=(Format-LocalEvidenceTime $started);StartedUtc=(Convert-EvidenceUtc $started $false).ToString('o');Module='NONE_OBSERVED';Path='';FileVersion='';Status='NOT_OBSERVED'}) }
                    foreach ($mod in $mods) {
                        $v=[string]$mod.FileVersionInfo.FileVersion; $state='OBSERVED'
                        # FileVersionInfo describes module backing file, not byte-for-byte in-memory image.
                        if ($mod.ModuleName -match '^System\.Web(\.ni)?\.dll$') {
                            try {$mv=Get-NumericVersion (Get-Item -LiteralPath $mod.FileName -ErrorAction Stop); $floor=if ($mv.Major -eq 2) {$min2} else {$min4}; if ($floor -and $mv -lt $floor) {$state='BELOW_BASELINE'; Add-Finding 'Runtime' 'High' "$($proc.Id)" 'Loaded System.Web module backing file below baseline.'} } catch {$state='UNVERIFIED';$r.WorkerStatus='PARTIAL'}
                        }
                        $workers.Add([pscustomobject]@{PID=$proc.Id;Pool=$pools[[int]$proc.Id];Started=(Format-LocalEvidenceTime $started);StartedUtc=(Convert-EvidenceUtc $started $false).ToString('o');Module=$mod.ModuleName;Path=$mod.FileName;FileVersion=$v;Status=$state})
                    }
                } catch { $r.WorkerStatus='PARTIAL'; Add-Finding 'Coverage' 'Review' "$($proc.Id)" 'Worker module enumeration failed (access, process exit or bitness).'}
            }
        } else { $r.ConfigStatus='NOT_APPLICABLE'; $r.WorkerStatus='NOT_APPLICABLE' }
        foreach ($keyPath in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext','HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext')) {
            try {
                if (Test-Path $keyPath) {
                    $rk=Get-ItemProperty $keyPath -ErrorAction Stop
                    foreach ($switch in @('Switch.System.IO.UseLegacyPathHandling','Switch.System.CodeDom.Compiler.DoNotSanitizeCodeDomPragmaFileName')) {
                        $prop=$rk.PSObject.Properties[$switch]
                        if ($prop -and [string]$prop.Value -in @('true','1')) {Add-Finding 'Compatibility' 'High' $keyPath "$switch enabled."}
                    }
                }
            } catch {Add-Finding 'Coverage' 'Review' $keyPath 'Registry switch check failed.'}
        }
        foreach ($arch in @('Framework','Framework64')) {
            foreach ($ver in @('v4.0.30319','v2.0.50727')) {
                foreach ($cfgName in @('machine.config','web.config')) {
                    $cp=Join-Path $env:windir "Microsoft.NET\$arch\$ver\Config\$cfgName"
                    if (Test-Path -LiteralPath $cp) {
                        try {
                            [xml]$cx=Get-Content -LiteralPath $cp -Raw -ErrorAction Stop
                            $cs=[string]$cx.configuration.runtime.AppContextSwitchOverrides.value
                            if ($cs -match '(?i)(UseLegacyPathHandling|DoNotSanitizeCodeDomPragmaFileName)\s*=\s*true') {Add-Finding 'Compatibility' 'High' $cp 'Framework-level unsafe compatibility switch enabled.'}
                            foreach ($entry in @($cx.configuration.appSettings.add)) {if ($entry.key -eq 'aspnet:UseLegacySuspiciousPhysicalPathCheck' -and $entry.value -eq 'true') {Add-Finding 'Compatibility' 'High' $cp 'Framework-level legacy suspicious physical path check enabled.'}}
                        } catch {Add-Finding 'Coverage' 'Review' $cp 'Framework configuration could not be parsed.'; if ($r.IIS -eq 'INSTALLED') {$r.ConfigStatus='PARTIAL'}}
                    }
                }
            }
        }
        # Bounded optional hunting: process names and event metadata only, no command lines or secrets.
        if ($Hunt -and $r.IIS -eq 'INSTALLED') {
            $r.HuntStatus='SUCCESS'; $since=(Get-Date).AddDays(-$Days)
            try {
                $procs=@(Get-CimInstance Win32_Process -ErrorAction Stop)
                $ids=@($procs | Where-Object Name -eq 'w3wp.exe' | Select-Object -ExpandProperty ProcessId)
                foreach ($proc in $procs | Where-Object { $_.ParentProcessId -in $ids -and $_.Name -match '^(cmd|powershell|pwsh|wscript|cscript|rundll32|mshta|certutil|whoami|net|net1)\.exe$' }) {
                    Add-Finding 'ThreatHunt' 'High' "PID $($proc.ProcessId)" "Current IIS child process: $($proc.Name); investigate legitimacy."
                }
            } catch {$r.HuntStatus='PARTIAL';$notes.Add('Live process hunt failed.')}
            foreach ($log in @(@{Name='Microsoft-Windows-Sysmon/Operational';ID=1},@{Name='Security';ID=4688})) {
                try {
                    $li=Get-WinEvent -ListLog $log.Name -ErrorAction Stop
                    if (-not $li.IsEnabled) {throw 'Event log disabled'}
                    $ev=@(Get-WinEvent -FilterHashtable @{LogName=$log.Name;Id=$log.ID;StartTime=$since} -MaxEvents 5000 -ErrorAction Stop)
                    if ($ev.Count -ge 5000) {$r.HuntStatus='PARTIAL';$notes.Add("$($log.Name): 5000-event cap reached.")}
                    foreach ($e in $ev) {
                        [xml]$ex=$e.ToXml(); $ed=@{}; foreach ($node in $ex.Event.EventData.Data) {$ed[[string]$node.Name]=[string]$node.'#text'}
                        $parent=if ($log.ID -eq 1) {$ed.ParentImage} else {$ed.ParentProcessName}
                        $image=if ($log.ID -eq 1) {$ed.Image} else {$ed.NewProcessName}
                        if ($parent -match '(?i)\\w3wp\.exe$' -and $image -match '(?i)\\(cmd|powershell|pwsh|wscript|cscript|rundll32|mshta|certutil|whoami|net|net1)\.exe$') {Add-Finding 'ThreatHunt' 'High' "$($log.Name) record $($e.RecordId)" "$(Format-LocalEvidenceTime $e.TimeCreated) IIS child process: $([IO.Path]::GetFileName($image)); investigate legitimacy."}
                    }
                } catch {if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {$r.HuntStatus='PARTIAL';$notes.Add("Hunt log $($log.Name) unavailable or unreadable.")} else {$notes.Add("No matching process events in $($log.Name); audit coverage not guaranteed.");$r.HuntStatus='PARTIAL'}}
            }
            # Recent file metadata only. Local roots, bounded traversal, no junction following.
            $roots=@($apps | ForEach-Object {$_.PhysicalPath} | Where-Object {$_ -match '^[A-Za-z]:\\'} | Sort-Object -Unique)
            if (-not $roots.Count) {$r.HuntStatus='PARTIAL';$notes.Add('No local IIS content roots available for file triage.')}
            $queue=New-Object 'System.Collections.Generic.Queue[string]'
            foreach ($rootPath in $roots) {$queue.Enqueue($rootPath)}
            $visited=@{}; $seen=0; $fileFindings=0; $cap=20000
            while ($queue.Count -gt 0 -and $seen -lt $cap -and $fileFindings -lt 200) {
                $dir=$queue.Dequeue(); if ($visited.ContainsKey($dir)) {continue}; $visited[$dir]=$true
                try {
                    $di=Get-Item -LiteralPath $dir -Force -ErrorAction Stop
                    if (-not $di.PSIsContainer -or ($di.Attributes -band [IO.FileAttributes]::ReparsePoint)) {continue}
                    foreach ($fi in Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) {
                        $seen++; if ($seen -gt $cap -or $fileFindings -ge 200) {break}
                        if ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) {continue}
                        if ($fi.PSIsContainer) {$queue.Enqueue($fi.FullName);continue}
                        if ($fi.LastWriteTime -ge $since -and $fi.Extension -match '^(\.aspx|\.ashx|\.asmx|\.ascx|\.asp|\.cshtml|\.dll|\.exe|\.ps1|\.bat|\.cmd|\.vbs)$') {
                            Add-Finding 'RecentWebFile' 'Review' $fi.FullName "Modified $(Format-LocalEvidenceTime $fi.LastWriteTime); compare with approved deployment. Not an IOC by itself."
                            $fileFindings++
                        }
                    }
                } catch {$r.HuntStatus='PARTIAL';Add-Finding 'Coverage' 'Review' $dir 'Content directory could not be enumerated.'}
            }
            if ($queue.Count -gt 0 -or $seen -ge $cap -or $fileFindings -ge 200) {$r.HuntStatus='PARTIAL';$notes.Add('Recent file hunt cap reached; not a complete file inventory.')}
        } elseif ($Hunt) {$r.HuntStatus='NOT_APPLICABLE'}
        $r.WorkerRestartStatus=if ($workerRestart.Count) {'REVIEW'} elseif ($r.WorkerStatus -eq 'NOT_APPLICABLE') {'NOT_APPLICABLE'} elseif ($r.WorkerStatus -ne 'SUCCESS' -or -not $patchTime -or -not $workers.Count) {'UNVERIFIED'} else {'NO_OLDER_WORKER_OBSERVED'}
        $r.PendingReboot=if ($reboot.Count) {$true} elseif ($r.RebootEvidenceCoverage -eq 'COMPLETE') {$false} else {$null}
        $r.RebootEvidence=$reboot -join '; '
        $r.RestartStatus=if ($reboot.Count) {'PENDING_OR_REVIEW'} elseif ($r.SecurityPatchRestartStatus -eq 'HOTPATCH_REVIEW') {'HOTPATCH_REVIEW'} elseif ($r.SecurityPatchRestartStatus -notin @('VERIFIED','DATE_ONLY_BEFORE_BOOT')) {'UNVERIFIED'} else {'BASELINE_KB_CHRONOLOGY_OK'}
        $wu = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
        $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
        $r.WSUS = [string]$wu.WUServer
        $r.UpdateSource = if ($au.UseWUServer -eq 1) {'WSUS policy'} else {'Configured WUA default'}
        if (-not $SkipScan) {
            try {
                $session = New-Object -ComObject Microsoft.Update.Session
                $session.ClientApplicationID = 'IIS Security Audit'
                $searcher = $session.CreateUpdateSearcher()
                $searcher.Online = $true; $searcher.ServerSelection = 0
                $searcher.CanAutomaticallyUpgradeService = $false
                # Explicit OR includes hidden updates as well as visible updates.
                $result = $searcher.Search("(IsInstalled=0 and IsHidden=0 and Type='Software') or (IsInstalled=0 and IsHidden=1 and Type='Software')")
                $r.ScanStatus = if ([int]$result.ResultCode -eq 2) {'SUCCESS'} else {"PARTIAL_OR_FAILED_$([int]$result.ResultCode)"}
                for ($i=0; $i -lt $result.Updates.Count; $i++) {
                    $up = $result.Updates.Item($i)
                    $cats = @(); $ids = @(); $kbs = @()
                    for ($j=0; $j -lt $up.Categories.Count; $j++) { $cat=$up.Categories.Item($j); $cats += $cat.Name; $ids += [string]$cat.CategoryID }
                    for ($j=0; $j -lt $up.KBArticleIDs.Count; $j++) { $kbs += 'KB' + $up.KBArticleIDs.Item($j) }
                    $severity = [string]$up.MsrcSeverity
                    $security = ($ids -contains '0fa1201d-4330-4fa8-8ae9-b877473b6441') -or ($ids -contains 'e6cf1350-c01b-414d-a61f-263d14d133b4') -or ($severity -in @('Critical','Important','Moderate','Low'))
                    $missing.Add([pscustomobject]@{ ComputerName=$env:COMPUTERNAME; KB=($kbs -join ';'); Title=$up.Title; Severity=$severity; SecurityOrCritical=[bool]$security; Hidden=[bool]$up.IsHidden; Categories=($cats -join ';'); UpdateId=$up.Identity.UpdateID })
                }
                $r.MissingSoftware=$missing.Count
                $r.MissingSecurity=@($missing | Where-Object SecurityOrCritical).Count
                $r.HiddenSecurity=@($missing | Where-Object { $_.SecurityOrCritical -and $_.Hidden }).Count
                if ($r.DotNetKB -and @($missing | Where-Object { ($_.KB -split ';') -contains $r.DotNetKB }).Count -gt 0) { $r.DotNetStatus='MISSING'; $r.CVE142748='MISSING' }
            } catch { $r.ScanStatus='FAILED'; $notes.Add("WUA search: $($_.Exception.Message)") }
        }
        # December 15 guidance: bounded passive campaign triage; no remediation.
        if ($Hunt -and $r.IIS -eq 'INSTALLED') {
            $knownHashes=@('3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647','9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83','02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41','31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3')
            $suspectNames=@('iis.exe','iisadmin.exe.exe','iisadmin.exe','dllhost.exe','dll.exe','sihosts.exe')
            try {
                $paths=@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {$_.Name -in $suspectNames -and $_.ExecutablePath -match '^[A-Za-z]:\\'} | Select-Object -ExpandProperty ExecutablePath -Unique)
                if ($paths.Count -gt 100) {$r.HuntStatus='PARTIAL';$notes.Add('Campaign process hash cap reached.')}
                foreach ($p in @($paths | Select-Object -First 100)) {
                    try {
                        $item=Get-Item -LiteralPath $p -ErrorAction Stop
                        if ($item.Length -gt 100MB -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {$r.HuntStatus='PARTIAL';continue}
                        $hash=(Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash
                        if ($hash -in $knownHashes) {Add-Finding 'ThreatHunt' 'High' $p "Microsoft Dec 15 campaign SHA256 match: $hash"}
                        elseif ($item.Name -in @('iis.exe','iisadmin.exe.exe','iisadmin.exe','dll.exe','sihosts.exe')) {Add-Finding 'ThreatHunt' 'Review' $p 'Campaign-associated filename; name alone does not establish compromise.'}
                    } catch {$r.HuntStatus='PARTIAL'}
                }
            } catch {$r.HuntStatus='PARTIAL';$notes.Add('Campaign process inventory unavailable.')}
            try {
                $tasks=@(Get-ScheduledTask -ErrorAction Stop)
                foreach ($task in @($tasks | Select-Object -First 3000)) {
                    foreach ($action in @($task.Actions)) {
                        $exe=[IO.Path]::GetFileName(([string]$action.Execute).Trim('"'))
                        if ($exe -in @('iis.exe','iisadmin.exe.exe','iisadmin.exe','dll.exe','sihosts.exe')) {Add-Finding 'ThreatHunt' 'Review' "$($task.TaskPath)$($task.TaskName)" "Scheduled task executes campaign-associated filename: $exe; validate legitimacy."}
                    }
                }
                if ($tasks.Count -gt 3000) {$r.HuntStatus='PARTIAL';$notes.Add('Campaign scheduled-task cap reached.')}
            } catch {$r.HuntStatus='PARTIAL';$notes.Add('Campaign scheduled-task inspection unavailable.')}
            try {
                if (Get-Command Get-MpThreat -ErrorAction SilentlyContinue) {
                    $hits=@(Get-MpThreat -ErrorAction Stop | Where-Object {$_.ThreatName -match '(?i)IISNemes|IISMemLeak|IISAuthBypass|Convagent\.(DA|DB)'})
                    foreach ($threat in @($hits | Select-Object -First 200)) {
                        Add-Finding 'ThreatHunt' 'High' 'Microsoft Defender' ("Recorded related detection: "+$threat.ThreatName+"; correlate timestamp and remediation.")
                    }
                    if ($hits.Count -gt 200) {$r.HuntStatus='PARTIAL';$notes.Add('Campaign Defender detection cap reached.')}
                } else {$r.HuntStatus='PARTIAL';$notes.Add('Defender threat history not available.')}
            } catch {$r.HuntStatus='PARTIAL';$notes.Add('Defender threat history read failed.')}
        }
        $r.UpdateAssessment=if ($SkipScan) {'NOT_RUN'} elseif ($r.ScanStatus -ne 'SUCCESS') {'SCAN_INCOMPLETE'} elseif ($r.MissingSecurity -gt 0) {'SECURITY_UPDATES_OFFERED'} elseif ($r.MissingSoftware -gt 0) {'OTHER_UPDATES_OFFERED'} else {'NO_UPDATES_OFFERED_BY_CONFIGURED_SOURCE'}
        if ($r.WindowsStatus -eq 'MISSING' -or $r.CVE142748 -eq 'MISSING' -or $r.CVE145705 -eq 'MISSING' -or $r.MissingSecurity -gt 0) { $r.Overall='UPDATE_REQUIRED' }
        elseif ($r.PendingReboot) { $r.Overall='REBOOT_REVIEW' }
        elseif (@($findings | Where-Object { $_.Kind -eq 'ThreatHunt' -and $_.Severity -eq 'High' }).Count) {$r.Overall='INVESTIGATE'}
        elseif ($r.WindowsStatus -notin @('PASS','PASS_HOTPATCH') -or $r.CVE142748 -ne 'PASS' -or $r.CVE145705 -notin @('PASS','PASS_CUMULATIVE') -or $r.IIS -eq 'UNKNOWN' -or $r.ConfigStatus -in @('FAILED','PARTIAL') -or $r.WorkerStatus -eq 'PARTIAL' -or $r.RestartStatus -ne 'BASELINE_KB_CHRONOLOGY_OK' -or ($Hunt -and $r.HuntStatus -eq 'PARTIAL') -or @($findings | Where-Object Severity -eq 'High').Count -gt 0) { $r.Overall='REVIEW' }
        elseif ($SkipScan) { $r.Overall='BASELINE_PASS_ONLY' }
        elseif ($r.ScanStatus -ne 'SUCCESS') { $r.Overall='SCAN_INCOMPLETE' }
        elseif ($r.RebootEvidenceCoverage -ne 'COMPLETE') { $r.Overall='REVIEW' }
        else { $r.Overall='PASS_CONFIGURED_SOURCE' }
        if ($r.IIS -eq 'NOT_INSTALLED') { $notes.Add('IIS role not installed; retained for inventory coverage.') }
    } catch { $r.Overall='AUDIT_ERROR'; $notes.Add($_.Exception.Message) }
    $r.Notes = $notes -join ' | '; $r.MissingUpdates = @($missing.ToArray()); $r.Files=@($files.ToArray()); $r.Apps=@($apps.ToArray()); $r.Workers=@($workers.ToArray()); $r.Findings=@($findings.ToArray()); $r.FindingsCount=$findings.Count; $r.HighFindingsCount=@($findings | Where-Object Severity -eq 'High').Count
    [pscustomobject]$r
}


# MSRC CVRF preview engine. Advisory data is never executed or used as a URL.
function Read-MsrcCvrf([string]$Content,[string]$Document) {
    $settings=New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=60000000
    $reader=[Xml.XmlReader]::Create((New-Object IO.StringReader($Content)),$settings)
    try {$xml=New-Object Xml.XmlDocument;$xml.XmlResolver=$null;$xml.Load($reader)} finally {$reader.Dispose()}
    if ($xml.DocumentElement.LocalName -ne 'cvrfdoc') {throw 'Expected CVRF XML document'}
    $products=@{}
    foreach ($p in $xml.SelectNodes("/*[local-name()='cvrfdoc']/*[local-name()='ProductTree']//*[local-name()='FullProductName']")) {
        $id=$p.GetAttribute('ProductID')
        if (-not $id -or -not $p.InnerText.Trim()) {continue}
        if ($products.ContainsKey($id) -and $products[$id] -ne $p.InnerText.Trim()) {throw "Conflicting CVRF ProductID: $id"}
        $products[$id]=$p.InnerText.Trim()
    }
    $vulns=@($xml.SelectNodes("/*[local-name()='cvrfdoc']/*[local-name()='Vulnerability']"))
    if (-not $products.Count -or -not $vulns.Count) {throw 'Missing CVRF product tree or vulnerabilities'}
    $revision=$xml.SelectSingleNode("/*/*[local-name()='DocumentTracking']/*[local-name()='CurrentReleaseDate']")
    foreach ($v in $vulns) {
        $cve=[string]$v.SelectSingleNode("./*[local-name()='CVE']").InnerText
        $title=[string]$v.SelectSingleNode("./*[local-name()='Title']").InnerText
        if ($cve -notmatch '^CVE-\d{4}-\d{4,}$') {continue}
        # Product/feature scope, not fixed CVE IDs. Include future advisories with matching terminology.
        if ($title -notmatch '(?i)\b(IIS|Internet Information Services|HTTP\.sys|HTTP Protocol Stack|ASP\.NET|\.NET Framework|\.NET|QUIC)\b' -and $title -notmatch '(?i)(^|\s)\.NET\b') {continue}
        $affected=@($v.SelectNodes("./*[local-name()='ProductStatuses']/*[local-name()='Status' and @Type='Known Affected']/*[local-name()='ProductID']") | ForEach-Object {$_.InnerText} | Sort-Object -Unique)
        if (-not $affected.Count) {
            [pscustomobject]@{CVE=$cve;Title=$title;ProductID='';ProductName='';Severity='Unknown';KB='';FixedBuild='';Document=$Document;Revision=[string]$revision.InnerText;SourceStatus='NO_AFFECTED_PRODUCTS'}
            continue
        }
        foreach ($id in $affected) {
            $name=[string]$products[$id]
            $severity=@($v.SelectNodes("./*[local-name()='Threats']/*[local-name()='Threat' and @Type='Severity']") | Where-Object {@($_.SelectNodes("./*[local-name()='ProductID']") | ForEach-Object {$_.InnerText}) -contains $id} | ForEach-Object {$_.SelectSingleNode("./*[local-name()='Description']").InnerText} | Sort-Object -Unique) -join '; '
            if (-not $severity) {$severity='Unknown'}
            $fixes=@($v.SelectNodes("./*[local-name()='Remediations']/*[local-name()='Remediation' and @Type='Vendor Fix']") | Where-Object {@($_.SelectNodes("./*[local-name()='ProductID']") | ForEach-Object {$_.InnerText}) -contains $id})
            if (-not $fixes.Count) {
                [pscustomobject]@{CVE=$cve;Title=$title;ProductID=$id;ProductName=$name;Severity=$severity;KB='';FixedBuild='';Document=$Document;Revision=[string]$revision.InnerText;SourceStatus=if ($name) {'NO_VENDOR_FIX'} else {'UNKNOWN_PRODUCT_ID'}}
                continue
            }
            foreach ($fix in $fixes) {
                $description=[string]$fix.SelectSingleNode("./*[local-name()='Description']").InnerText
                $kb=if ($description.Trim() -match '^(?:KB)?(\d{6,8})$') {"KB$($Matches[1])"} else {''}
                $fixed=[string]$fix.SelectSingleNode("./*[local-name()='FixedBuild']").InnerText
                [pscustomobject]@{CVE=$cve;Title=$title;ProductID=$id;ProductName=$name;Severity=$severity;KB=$kb;FixedBuild=$fixed;Document=$Document;Revision=[string]$revision.InnerText;SourceStatus=if ($name) {'VENDOR_FIX'} else {'UNKNOWN_PRODUCT_ID'}}
            }
        }
    }
}
function Get-MsrcServerProduct($Data) {
    # Conservative server mapping only. Never infer a client, ESU, Azure or Hotpatch branch.
    if (-not $Data.OSBuildVerified -or $Data.Build -notmatch '^(\d+)\.\d+$') {return ''}
    $build=[int]$Matches[1]
    $year=switch ($build) {14393 {'2016'} 17763 {'2019'} 20348 {'2022'} 26100 {'2025'} default {''}}
    if (-not $year -or [string]$Data.OS -notmatch "Windows Server $year\b" -or [string]$Data.Edition -notmatch '^(ServerStandard|ServerDatacenter)(Core)?$') {return ''}
    $suffix=switch ([string]$Data.InstallationType) {'Server Core' {' (Server Core installation)'} 'Server' {''} default {'?'}}
    if ($suffix -eq '?') {return ''}
    "Windows Server $year$suffix"
}
function Get-MsrcFrameworkMatch($Data,[string]$ProductName) {
    $osProduct=Get-MsrcServerProduct $Data
    if (-not $osProduct) {return $false}
    # Only explicit framework/OS names. Combined 3.5 + 4.x product rows require both.
    if ($ProductName -notmatch '^(?:Microsoft )?\.NET Framework (3\.5|4\.\d+(?:\.\d+)?)(?: AND (4\.\d+(?:\.\d+)?))? on (.+)$') {return $false}
    $first=$Matches[1];$second=$Matches[2];$os=$Matches[3]
    if ($os -ne $osProduct) {return $false}
    if ($first -eq '3.5') {
        return ($Data.Net35 -eq 'INSTALLED' -and (-not $second -or $Data.Framework -eq $second))
    }
    return (-not $second -and $Data.Framework -eq $first)
}
function Get-MsrcRuntimeMatch($Runtime,[string]$ProductName) {
    if ($Runtime.Version -notmatch '^(\d+\.\d+)\.\d+$') {return ''}
    $channel=$Matches[1]
    # Explicit product names only; generic .NET rows are channel-level evidence, not runtime proof.
    if ($ProductName -notmatch '^(?:Microsoft )?(\.NET|\.NET Core|ASP\.NET Core)(?: Runtime)? (\d+\.\d+)(?: (?:on|for) Windows)?$') {return ''}
    $family=$Matches[1];$version=$Matches[2]
    if ($version -ne $channel) {return ''}
    if ($family -eq 'ASP.NET Core' -and $Runtime.Product -ne 'Microsoft.AspNetCore.App') {return ''}
    if ($family -ne 'ASP.NET Core' -and $Runtime.Product -ne 'Microsoft.NETCore.App') {return ''}
    if ($ProductName -match '(?i)\bRuntime\b') {return 'EXPLICIT_RUNTIME'}
    return 'CHANNEL_CANDIDATE'
}
function Get-MsrcRuntimeCveAssessment($Runtime,$Rule,$ReleaseIndex) {
    $match=Get-MsrcRuntimeMatch $Runtime $Rule.ProductName
    $status='RUNTIME_APPLICABILITY_REVIEW';$evidence='Product channel matches; verify exact component, affected range and platform in advisory.'
    if ($match -eq 'EXPLICIT_RUNTIME' -and $Rule.SourceStatus -eq 'VENDOR_FIX' -and $Rule.FixedBuild -match '^\d+\.\d+\.\d+$' -and $Runtime.Version -match '^(\d+\.\d+)\.\d+$') {
        $channel=$Matches[1]
        $metadata=@($ReleaseIndex.'releases-index' | Where-Object {$_.'channel-version' -eq $channel})
        # CVRF may publish SDK build numbers. Never compare a generic SDK threshold to runtime.
        if ($metadata.Count -eq 1 -and $Rule.FixedBuild -eq [string]$metadata[0].'latest-runtime') {
            $status=if ([version]$Runtime.Version -lt [version]$Rule.FixedBuild) {'BELOW_RUNTIME_FIX'} else {'RUNTIME_FIX_VERSION_MET'}
            $evidence='Explicit runtime product and single vendor fixed version corroborated by official release index. Installed directory evidence only; app-specific applicability and loaded version remain unverified.'
        }
    }
    [pscustomobject]@{Status=$status;Evidence=$evidence}
}
function Get-MsrcAssessment($Data,$Rule) {
    $name=[string]$Rule.ProductName;$product=Get-MsrcServerProduct $Data
    $status='PRODUCT_MAPPING_REVIEW';$evidence='No verified exact product/servicing mapping.'
    if ($Data.Overall -in @('REMOTE_FAILED','AUDIT_ERROR')) {return [pscustomobject]@{Status='AUDIT_UNAVAILABLE';Evidence='Target audit did not complete.'}}
    $frameworkMatch=Get-MsrcFrameworkMatch $Data $name
    if (($product -and $name -eq $product) -or $frameworkMatch) {
        if ($Rule.SourceStatus -ne 'VENDOR_FIX') {$status='NO_VENDOR_FIX_REVIEW';$evidence='No applicable vendor-fix entry in this document.'}
        elseif ($Rule.KB -and @($Data.MissingUpdates | Where-Object {($_.KB -split ';') -contains $Rule.KB}).Count) {
            $status=if ($Data.InstalledKBs -contains $Rule.KB) {'CONFLICTING_KB_EVIDENCE'} else {'UPDATE_OFFERED'};$evidence='Matching KB offered by configured update source; reconcile with installed evidence if conflicting.'
        } elseif ($Rule.KB -and $Data.InstalledKBs -contains $Rule.KB) {
            $status='KB_PRESENT';$evidence='Exact product-linked KB appears in installed QFE inventory; reboot remains separate.'
        } elseif (-not $frameworkMatch -and $product -notmatch '2025' -and $Rule.FixedBuild -match '^10\.0\.(\d+)\.(\d+)$') {
            $fixedBase=$Matches[1];$fixedUbr=$Matches[2]
            if ($Data.Build -match '^(\d+)\.(\d+)$' -and $Matches[1] -eq $fixedBase) {
                $status=if ([long]$Matches[2] -ge [long]$fixedUbr) {'FIX_BUILD_MET'} else {'BELOW_FIXED_BUILD'}
                $evidence='Compared same Windows Server build family against explicit single vendor FixedBuild; patch activation not established.'
            } else {$status='SERVICING_BRANCH_REVIEW';$evidence='FixedBuild and installed build family differ.'}
        } else {$status='KB_OR_BRANCH_REVIEW';$evidence='No exact KB evidence; composite/missing build or Windows Server 2025 servicing branch requires review.'}
    }
    [pscustomobject]@{Status=$status;Evidence=$evidence}
}
function Get-ModernRuntimeAssessment($Runtime,$ReleaseIndex,[datetime]$AsOf) {
    $status='RELEASE_DATA_UNAVAILABLE';$latest='';$end='';$channel=''
    if ($Runtime.Version -match '^(\d+)\.(\d+)\.(\d+)$') {
        $channel="$($Matches[1]).$($Matches[2])"
        $match=@($ReleaseIndex.'releases-index' | Where-Object {$_.'channel-version' -eq $channel})
        if ($ReleaseIndex -and $match.Count -eq 1) {
            $latest=[string]$match[0].'latest-runtime';$end=[string]$match[0].'eol-date'
            $date=[datetime]::MinValue
            if ($match[0].'support-phase' -eq 'eol' -or ($end -match '^\d{4}-\d{2}-\d{2}$' -and [datetime]::TryParseExact($end,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date) -and $AsOf.Date -gt $date.Date)) {$status='OUT_OF_SUPPORT'}
            elseif ($latest -match '^\d+\.\d+\.\d+$' -and $latest.StartsWith("$channel.")) {
                $status=if ([version]$Runtime.Version -lt [version]$latest) {'UPDATE_AVAILABLE'} else {'LATEST_RECORDED_OR_NEWER'}
            } else {$status='RELEASE_VERSION_REVIEW'}
        } elseif ($ReleaseIndex) {$status='CHANNEL_NOT_LISTED'}
    } else {$status='PRERELEASE_OR_VERSION_REVIEW'}
    [pscustomobject]@{Channel=$channel;LatestRuntime=$latest;EndOfSupport=$end;Status=$status}
}
function Invoke-ExtendedAssessment {
    param([object[]]$AuditDetails,[switch]$Enabled,[string[]]$Months,[string[]]$CvrfPaths,[string]$ReleasePath,[int]$Timeout=45)
    $sources=New-Object 'System.Collections.Generic.List[object]';$rules=New-Object 'System.Collections.Generic.List[object]'
    $cves=New-Object 'System.Collections.Generic.List[object]';$runtime=New-Object 'System.Collections.Generic.List[object]';$hosting=New-Object 'System.Collections.Generic.List[object]'
    $index=$null
    if ($Enabled) {
        if (-not $Months.Count -and -not $CvrfPaths.Count) {$Months=@([datetime]::UtcNow.ToString('yyyy-MMM',[Globalization.CultureInfo]::InvariantCulture))}
        $requested=@()
        foreach ($month in @($Months | Sort-Object -Unique)) {
            if ($month -notmatch '^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$') {$sources.Add([pscustomobject]@{Source=$month;Status='INVALID_MONTH';Detail='Expected yyyy-MMM.'});continue}
            $requested+=@([pscustomobject]@{Location="https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$month";Online=$true})
        }
        foreach ($path in @($CvrfPaths | Sort-Object -Unique)) {$requested+=@([pscustomobject]@{Location=$path;Online=$false})}
        foreach ($request in $requested) {
            try {
                if ($request.Online) {
                    $raw=(Invoke-WebRequest -UseBasicParsing -Uri $request.Location -Headers @{Accept='application/xml'} -TimeoutSec $Timeout -MaximumRedirection 0 -ErrorAction Stop).Content
                } else {$raw=Get-Content -LiteralPath $request.Location -Raw -Encoding UTF8 -ErrorAction Stop}
                $parsed=@(Read-MsrcCvrf -Content ([string]$raw) -Document $request.Location)
                foreach ($r in $parsed) {$rules.Add($r)}
                $sha=[Security.Cryptography.SHA256]::Create();try {$digest=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$raw))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
                $sources.Add([pscustomobject]@{Source=$request.Location;Status=if ($parsed.Count) {'SUCCESS'} else {'NO_MATCHING_ADVISORIES'};Detail="$($parsed.Count) product/fix records";SHA256=$digest;RetrievedUtc=[datetime]::UtcNow.ToString('o');Provenance=if ($request.Online) {'MICROSOFT_HTTPS'} else {'OPERATOR_SUPPLIED_FILE'}})
            } catch {$sources.Add([pscustomobject]@{Source=$request.Location;Status='FAILED';Detail=$_.Exception.Message})}
        }
        # Offline CVRF mode is network-free unless the operator also supplies months.
        $releaseUrl='https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json'
        try {
            if ($ReleasePath) {$index=Get-Content -LiteralPath $ReleasePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json}
            elseif ($Months.Count) {$index=Invoke-RestMethod -Uri $releaseUrl -TimeoutSec $Timeout -MaximumRedirection 0 -ErrorAction Stop}
            if ($index -and -not $index.'releases-index') {throw 'Invalid release index'}
            $sources.Add([pscustomobject]@{Source=if ($ReleasePath) {$ReleasePath} else {$releaseUrl};Status=if ($index) {'SUCCESS'} else {'NOT_REQUESTED_OFFLINE'};Detail='.NET channel support and latest recorded runtime metadata'})
        } catch {$index=$null;$sources.Add([pscustomobject]@{Source=if ($ReleasePath) {$ReleasePath} else {$releaseUrl};Status='FAILED';Detail=$_.Exception.Message})}
    }
    $catalog=@($rules.ToArray() | Sort-Object CVE,ProductID,KB,FixedBuild,Document -Unique)
    foreach ($item in $AuditDetails) {
        $d=$item.Data;$product=Get-MsrcServerProduct $d
        foreach ($rt in @($d.ModernRuntimes | Where-Object {$_})) {
            $a=Get-ModernRuntimeAssessment $rt $index ([datetime]::UtcNow)
            $runtime.Add([pscustomobject]@{Target=$item.Target;Product=$rt.Product;Version=$rt.Version;Architecture=$rt.Architecture;Path=$rt.Path;Channel=$a.Channel;LatestRuntime=$a.LatestRuntime;EndOfSupport=$a.EndOfSupport;Status=$a.Status})
        }
        foreach ($b in @($d.HostingBundles | Where-Object {$_})) {$hosting.Add([pscustomobject]@{Target=$item.Target;Kind='HOSTING_BUNDLE';Name=$b.Name;Version=$b.Version;Path='';Status='INVENTORY_ONLY'})}
        foreach ($m in @($d.AncmModules | Where-Object {$_})) {$hosting.Add([pscustomobject]@{Target=$item.Target;Kind='ANCM_MODULE';Name='ASP.NET Core Module';Version=$m.FileVersion;Path=$m.Path;Status='INVENTORY_ONLY'})}
        # Assess per vendor product/fix, including independent Framework and runtime rows.
        foreach ($group in @($catalog | Group-Object CVE)) {
            $emitted=$false
            foreach ($r in $group.Group) {
                if (($product -and $r.ProductName -eq $product) -or (Get-MsrcFrameworkMatch $d $r.ProductName)) {
                    $a=Get-MsrcAssessment $d $r
                    $cves.Add([pscustomobject]@{Target=$item.Target;CVE=$r.CVE;Title=$r.Title;Severity=$r.Severity;Product=$r.ProductName;InstalledVersion=if ($r.ProductName -match 'Framework') {$d.Framework} else {$d.Build};KB=$r.KB;FixedBuild=$r.FixedBuild;Status=$a.Status;Evidence=$a.Evidence;Document=$r.Document})
                    $emitted=$true
                }
                if ($d.Overall -notin @('REMOTE_FAILED','AUDIT_ERROR')) {
                    foreach ($rt in @($d.ModernRuntimes | Where-Object {$_})) {
                        if (-not (Get-MsrcRuntimeMatch $rt $r.ProductName)) {continue}
                        $a=Get-MsrcRuntimeCveAssessment $rt $r $index
                        $cves.Add([pscustomobject]@{Target=$item.Target;CVE=$r.CVE;Title=$r.Title;Severity=$r.Severity;Product="$($r.ProductName) [$($rt.Product) / $($rt.Architecture)]";InstalledVersion=$rt.Version;KB=$r.KB;FixedBuild=$r.FixedBuild;Status=$a.Status;Evidence=$a.Evidence;Document=$r.Document})
                        $emitted=$true
                    }
                }
            }
            if (-not $emitted) {
                $r=$group.Group[0]
                $cves.Add([pscustomobject]@{Target=$item.Target;CVE=$r.CVE;Title=$r.Title;Severity='Unknown';Product=$product;InstalledVersion='';KB='';FixedBuild='';Status=if ($d.Overall -in @('REMOTE_FAILED','AUDIT_ERROR')) {'AUDIT_UNAVAILABLE'} else {'PRODUCT_MAPPING_REVIEW'};Evidence='No exact mapped product; consult catalog and verify applicability. Not proof of absence.';Document=$r.Document})
            }
        }
    }
    $coverage=if (-not $Enabled) {'NOT_REQUESTED'} elseif (-not $catalog.Count) {'NO_CATALOG'} elseif (@($sources | Where-Object Status -in @('FAILED','INVALID_MONTH')).Count) {'PARTIAL'} else {'CATALOG_LOADED'}
    [pscustomobject]@{Metadata=[pscustomobject]@{Status=$coverage;Sources=$sources.ToArray();AdvisoryCount=@($catalog | Select-Object -ExpandProperty CVE -Unique).Count;ProductRuleCount=$catalog.Count;Scope='Web stack advisory title selection; conservative Windows Server, Framework and runtime product mapping; runtime channel assessment independent.';RuntimeCoverage=@($AuditDetails | ForEach-Object {[pscustomobject]@{Target=$_.Target;Status=if ($_.Data.ModernRuntimeStatus) {$_.Data.ModernRuntimeStatus} else {'UNAVAILABLE'}}})};Catalog=$catalog;Assessments=$cves.ToArray();Runtimes=$runtime.ToArray();Hosting=$hosting.ToArray()}
}

# Optional controller-side network inventory. No credential attempts on discovered hosts.
function Convert-DiscoveryIPv4Number([string]$Address) {
    if ($Address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {throw "Invalid IPv4 address: $Address"}
    $p=@($Address.Split('.') | ForEach-Object {[int]$_})
    if (@($p | Where-Object {$_ -gt 255}).Count) {throw "Invalid IPv4 address: $Address"}
    return [uint64]($p[0]*16777216L+$p[1]*65536L+$p[2]*256L+$p[3])
}
function Convert-DiscoveryIPv4Text([uint64]$Number) {
    return ('{0}.{1}.{2}.{3}' -f (($Number -shr 24) -band 255),(($Number -shr 16) -band 255),(($Number -shr 8) -band 255),($Number -band 255))
}
function Get-DiscoveryRange([string]$Cidr) {
    if ($Cidr -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {throw "Invalid IPv4 CIDR: $Cidr"}
    $prefix=[int]$Matches[2];$ip=Convert-DiscoveryIPv4Number $Matches[1]
    if ($prefix -gt 32) {throw "Invalid prefix: $Cidr"}
    $size=[uint64][math]::Pow(2,32-$prefix)
    $start=[uint64]([math]::Floor($ip/$size)*$size);$end=$start+$size-1
    # Reject non-unicast / loopback / link-local / multicast scopes.
    foreach ($r in @(@(0L,16777215L),@(2130706432L,2147483647L),@(2851995648L,2852061183L),@(3758096384L,4294967295L))) {
        if ($start -le $r[1] -and $end -ge $r[0]) {throw "Special-purpose scope is not supported: $Cidr"}
    }
    $first=$start;$last=$end
    if ($prefix -le 30) {$first++;$last--}
    $private=($start -ge 167772160L -and $end -le 184549375L) -or ($start -ge 2886729728L -and $end -le 2887778303L) -or ($start -ge 3232235520L -and $end -le 3232301055L)
    [pscustomobject]@{CIDR="$(Convert-DiscoveryIPv4Text $start)/$prefix";First=$first;Last=$last;Count=($last-$first+1);Private=$private}
}
function Get-DiscoveryAddressPlan {
    param([object[]]$Requested,[int]$Limit,[bool]$Explicit)
    $set=@{};$scopes=@();$skipped=@()
    foreach ($range in @($Requested | Sort-Object CIDR -Unique)) {
        if ($range.Count -gt $Limit) {
            if ($Explicit) {throw "Scope $($range.CIDR) exceeds DiscoveryMaxAddresses ($Limit)."}
            $skipped+=@("$($range.CIDR): exceeds address limit; use a smaller explicit CIDR");continue
        }
        $new=New-Object 'System.Collections.Generic.List[string]'
        for ($n=[uint64]$range.First;$n -le $range.Last;$n++) {
            $ip=Convert-DiscoveryIPv4Text $n
            if (-not $set.ContainsKey($ip)) {$new.Add($ip)}
        }
        if ($set.Count+$new.Count -gt $Limit) {
            if ($Explicit) {throw "Combined explicit scopes exceed DiscoveryMaxAddresses ($Limit)."}
            $skipped+=@("$($range.CIDR): combined address limit");continue
        }
        foreach ($ip in $new) {$set[$ip]=$true}
        $scopes+=@($range.CIDR)
    }
    [pscustomobject]@{Addresses=@($set.Keys | Sort-Object {Convert-DiscoveryIPv4Number $_});Scopes=$scopes;SkippedScopes=$skipped}
}
function Get-DiscoveryPrefix([string]$Mask) {
    $binary=[Convert]::ToString([long](Convert-DiscoveryIPv4Number $Mask),2).PadLeft(32,'0')
    if ($binary -notmatch '^1*0*$') {throw "Invalid subnet mask: $Mask"}
    return $binary.TrimEnd('0').Length
}
function Test-DiscoveryName([string]$Name) {
    if (-not $Name) {return $false}
    $n=$Name.Trim().TrimEnd('.')
    if ($n.Length -gt 253 -or $n -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]*$') {return $false}
    $parsed=$null
    return (-not [Net.IPAddress]::TryParse($n,[ref]$parsed))
}
function Resolve-DiscoveryADMatch {
    param([string[]]$Names,[hashtable]$FqdnIndex,[hashtable]$ShortIndex,[string]$CatalogStatus)
    if ($CatalogStatus -notin @('SUCCESS','PARTIAL')) {return [pscustomobject]@{Status='AD_UNAVAILABLE';Record=$null}}
    $valid=@($Names | Where-Object {Test-DiscoveryName $_} | Sort-Object -Unique)
    if (-not $valid.Count) {return [pscustomobject]@{Status='NAME_UNKNOWN';Record=$null}}
    $hits=@()
    foreach ($n in $valid) {if ($n.Contains('.') -and $FqdnIndex.ContainsKey($n.TrimEnd('.'))) {$hits+=@($FqdnIndex[$n.TrimEnd('.')])}}
    $hits=@($hits | Sort-Object DistinguishedName -Unique)
    if ($hits.Count -gt 1) {return [pscustomobject]@{Status='AMBIGUOUS_AD_MATCH';Record=$null}}
    if ($hits.Count -eq 1) {return [pscustomobject]@{Status='AD_FQDN_MATCH';Record=$hits[0]}}
    # Never use a short-name match to override an unmatched, qualified DNS name.
    if (@($valid | Where-Object {$_.Contains('.')}).Count) {return [pscustomobject]@{Status=if ($CatalogStatus -eq 'SUCCESS') {'NO_AD_MATCH'} else {'AD_LOOKUP_INCOMPLETE'};Record=$null}}
    foreach ($n in $valid) {if (-not $n.Contains('.') -and $ShortIndex.ContainsKey($n)) {$hits+=@($ShortIndex[$n])}}
    $hits=@($hits | Sort-Object DistinguishedName -Unique)
    if ($hits.Count -gt 1) {return [pscustomobject]@{Status='AMBIGUOUS_AD_MATCH';Record=$null}}
    if ($hits.Count -eq 1) {return [pscustomobject]@{Status='AD_SHORT_NAME_MATCH';Record=$hits[0]}}
    [pscustomobject]@{Status=if ($CatalogStatus -eq 'SUCCESS') {'NO_AD_MATCH'} else {'AD_LOOKUP_INCOMPLETE'};Record=$null}
}
function Invoke-DiscoveryParallel {
    param([string[]]$Addresses,[scriptblock]$Code,[int]$Throttle,[int]$TimeoutMs,[datetime]$Deadline)
    $pool=[runspacefactory]::CreateRunspacePool(1,$Throttle)
    $result=New-Object 'System.Collections.Generic.List[object]';$running=@();$done=0;$errors=0
    try {
        $pool.Open()
        for ($i=0;$i -lt $Addresses.Count -and [datetime]::UtcNow -lt $Deadline;$i+=$Throttle) {
            $running=@()
            foreach ($ip in $Addresses[$i..([math]::Min($i+$Throttle-1,$Addresses.Count-1))]) {
                $ps=[powershell]::Create();$ps.RunspacePool=$pool
                try {
                    $null=$ps.AddScript($Code.ToString()).AddArgument($ip).AddArgument($TimeoutMs)
                    $running+=@([pscustomobject]@{PS=$ps;Handle=$ps.BeginInvoke()})
                } catch {$ps.Dispose();$errors++}
            }
            while (@($running | Where-Object {$null -ne $_.PS}).Count -and [datetime]::UtcNow -lt $Deadline) {
                foreach ($job in $running) {
                    if ($null -ne $job.PS -and $job.Handle.IsCompleted) {
                        try {foreach ($item in $job.PS.EndInvoke($job.Handle)) {$result.Add($item)};if ($job.PS.HadErrors) {$errors++};$done++} catch {$errors++}
                        finally {$job.PS.Dispose();$job.PS=$null}
                    }
                }
                if (@($running | Where-Object {$null -ne $_.PS}).Count) {Start-Sleep -Milliseconds 25}
            }
            foreach ($job in $running) {if ($null -ne $job.PS) {try {$job.PS.Stop()} catch {}; $job.PS.Dispose();$job.PS=$null}}
            $running=@()
        }
    } finally {
        foreach ($job in $running) {if ($null -ne $job.PS) {try {$job.PS.Stop()} catch {}; $job.PS.Dispose()}}
        $pool.Dispose()
    }
    [pscustomobject]@{Results=$result.ToArray();Completed=$done;Errors=$errors;Complete=($done -eq $Addresses.Count -and $errors -eq 0)}
}
function Read-NmapDiscoveryXml([string]$Content) {
    $settings=New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing=[Xml.DtdProcessing]::Ignore;$settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create((New-Object IO.StringReader($Content)),$settings)
    try {$xml=New-Object Xml.XmlDocument;$xml.XmlResolver=$null;$xml.Load($reader)} finally {$reader.Dispose()}
    if ($xml.DocumentElement.Name -ne 'nmaprun' -or $xml.nmaprun.runstats.finished.exit -ne 'success') {throw 'Nmap did not return a complete success result'}
    foreach ($h in $xml.SelectNodes('/nmaprun/host[status/@state="up"]')) {
        $ip=$h.SelectSingleNode('address[@addrtype="ipv4"]');$mac=$h.SelectSingleNode('address[@addrtype="mac"]')
        if ($ip) {[pscustomobject]@{IPAddress=[string]$ip.addr;MACAddress=if ($mac) {[string]$mac.addr} else {''};Reason=[string]$h.status.reason}}
    }
}
function Get-DiscoveryOSFamily([string]$Name) {
    if ($Name -match '(?i)\b(Windows|Windows Server|Microsoft Windows)\b' -and $Name -notmatch '(?i)\b(Windows CE|Windows Phone)\b') {return 'Windows'}
    if ($Name -match '(?i)\b(RouterOS|Cisco IOS|Junos|FortiOS|OpenWrt|PAN-OS)\b') {return 'NetworkDevice'}
    if ($Name -match '(?i)\b(Linux|Ubuntu|Debian|Red Hat|CentOS|Rocky|AlmaLinux|Fedora|SUSE|Android)\b') {return 'Linux'}
    if ($Name -match '(?i)\b(FreeBSD|OpenBSD|NetBSD|Unix|Solaris|AIX|HP-UX|Darwin|macOS|Mac OS X)\b') {return 'Unix'}
    if ($Name -match '(?i)\b(ESXi|VMkernel)\b') {return 'Hypervisor'}
    return 'Unknown'
}
function Resolve-DiscoveryOS {
    param([string]$Name,[string]$Source,[bool]$IdentityConflict,[object[]]$Candidates)
    $family=Get-DiscoveryOSFamily $Name
    $confidence=if ($family -eq 'Unknown') {'UNKNOWN'} elseif ($Source -eq 'AUTHENTICATED_AUDIT' -or $Source -eq 'LOCAL_OS') {'VERIFIED'} elseif ($Source -eq 'AD_RECORD_UNVERIFIED') {'MEDIUM'} else {'LOW'}
    $out=[ordered]@{OSFamily=$family;OperatingSystem=$Name;OSDetectionSource=$Source;OSConfidence=$confidence;OSIdentityConflict=$false;NmapMatchAccuracy=$null}
    $eligible=@($Candidates | Where-Object {$_.Accuracy -ge 85 -and $_.Family -ne 'Unknown'} | Sort-Object Accuracy -Descending)
    if ($eligible.Count) {
        $best=$eligible[0];$out.NmapMatchAccuracy=$best.Accuracy
        $near=@($Candidates | Where-Object {$_.Accuracy -ge ($best.Accuracy-5)} | Select-Object -ExpandProperty Family -Unique)
        if ($near.Count -gt 1 -or ($family -ne 'Unknown' -and $family -ne $best.Family)) {
            $out.OSIdentityConflict=$true
        } elseif ($confidence -ne 'VERIFIED') {
            $out.OSFamily=$best.Family;$out.OperatingSystem=$best.Name;$out.OSDetectionSource='NMAP_OS_FINGERPRINT'
            $out.OSConfidence=if ($best.Accuracy -ge 95) {'HIGH'} else {'MEDIUM'}
        }
    }
    if ($IdentityConflict -or $out.OSIdentityConflict) {
        $out.OSConfidence='LOW'
        $out.OSFamily='Unknown'
        $out.OSIdentityConflict=$true
    }
    [pscustomobject]$out
}
function Read-NmapOSXml([string]$Content) {
    $settings=New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing=[Xml.DtdProcessing]::Ignore;$settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create((New-Object IO.StringReader($Content)),$settings)
    try {$xml=New-Object Xml.XmlDocument;$xml.XmlResolver=$null;$xml.Load($reader)} finally {$reader.Dispose()}
    if ($xml.DocumentElement.Name -ne 'nmaprun' -or $xml.nmaprun.runstats.finished.exit -ne 'success') {throw 'Nmap OS detection did not return a complete success result'}
    foreach ($h in $xml.SelectNodes('/nmaprun/host[status/@state="up"]')) {
        $ip=$h.SelectSingleNode('address[@addrtype="ipv4"]')
        if (-not $ip) {continue}
        $matches=@(foreach ($m in $h.SelectNodes('os/osmatch')) {
            $accuracy=0
            if (-not [int]::TryParse([string]$m.accuracy,[ref]$accuracy) -or $accuracy -lt 0 -or $accuracy -gt 100) {continue}
            $families=@($m.SelectNodes('osclass') | ForEach-Object {Get-DiscoveryOSFamily ([string]$_.osfamily)} | Where-Object {$_ -ne 'Unknown'} | Sort-Object -Unique)
            $family=if ($families.Count -gt 1) {'Unknown'} elseif ($families.Count -eq 1) {$families[0]} else {Get-DiscoveryOSFamily ([string]$m.name)}
            [pscustomobject]@{Name=[string]$m.name;Family=$family;Accuracy=$accuracy}
        })
        [pscustomobject]@{IPAddress=[string]$ip.addr;Candidates=$matches}
    }
}
function Invoke-NmapDiscovery {
    param([string]$Executable,[string[]]$Addresses,[int]$Throttle,[int]$TimeoutSeconds,[switch]$DetectOS)
    $file=Join-Path ([IO.Path]::GetTempPath()) ('IIS-Discovery-'+[guid]::NewGuid().ToString('N')+'.txt')
    $p=$null
    try {
        [IO.File]::WriteAllLines($file,$Addresses,[Text.Encoding]::ASCII)
        $si=New-Object Diagnostics.ProcessStartInfo
        $si.FileName=$Executable
        # Input contains only scoped numeric IPs. OS detection is separately opt-in.
        $mode=if ($DetectOS) {'-sS -O --osscan-limit --max-os-tries 1 --top-ports 100 -Pn'} else {'-sn'}
        $si.Arguments=$mode+' -n --max-retries 1 --max-parallelism '+$Throttle+' -iL "'+$file+'" -oX -'
        $si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
        $p=[Diagnostics.Process]::Start($si)
        $stdout=$p.StandardOutput.ReadToEndAsync();$stderr=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSeconds*1000)) {try {$p.Kill()} catch {};throw 'Nmap timed out; using built-in fallback if time remains.'}
        if ($p.ExitCode -ne 0) {throw "Nmap exited with code $($p.ExitCode): $($stderr.Result)"}
        $items=if ($DetectOS) {@(Read-NmapOSXml $stdout.Result)} else {@(Read-NmapDiscoveryXml $stdout.Result)}
        return [pscustomobject]@{Results=$items;Status='SUCCESS';Error=''}
    } catch {return [pscustomobject]@{Results=@();Status='FAILED';Error=$_.Exception.Message}}
    finally {if ($p) {if (-not $p.HasExited) {try {$p.Kill()} catch {}};$p.Dispose()};Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue}
}
function Invoke-NetworkInventory {
    param([string[]]$Cidr,[int]$Throttle,[int]$ProbeTimeout,[int]$TimeBudget,[int]$MaxAddresses,[int]$AdDnsMaxNames,[string[]]$DhcpServers,[string[]]$InventoryCsv,[object[]]$AuditDetails,[pscredential]$AdCredential,[string]$AuditSelectionError='',[switch]$DetectOS,[switch]$WindowsOnly)
    $notes=New-Object 'System.Collections.Generic.List[string]'
    $meta=[ordered]@{Status='RUNNING';StartedAt=(Get-Date -Format 'yyyy-MM-dd HH:mm');Controller=$env:COMPUTERNAME;Domain='';PartOfDomain=$null;Interfaces=@();Routes=@();Scopes=@();SkippedScopes=@();AddressCount=0;NmapStatus='NOT_CHECKED';NmapPath='';ProbeMethod='NOT_RUN';ProbeCoverage='NOT_RUN';NameCoverage='NOT_RUN';ADCatalogStatus='NOT_RUN';ADCatalogDomain='';ADCatalogCount=0;ADForwardStatus='NOT_RUN';ADForwardCount=0;AuditSelectionError=$AuditSelectionError;WindowsOnly=[bool]$WindowsOnly;OSDetectionRequested=[bool]$DetectOS;OSDetectionStatus='NOT_REQUESTED';OSDetectionTargetCount=0;OSDetectionMatchCount=0;DHCPStatus=@();InventoryStatus=@();Notes=@()}
    $devices=@{};$allowed=@{};$scopes=@();$skipped=@()
    function Add-NetworkEvidence([string]$IP,[string]$Source,[string]$Name='', [string]$Mac='', [string]$Live='OBSERVED_ONLY',[string]$NameSource='', [int]$Rank=0) {
        try {$IP=Convert-DiscoveryIPv4Text (Convert-DiscoveryIPv4Number $IP)} catch {return}
        if (-not $allowed.ContainsKey($IP)) {return}
        if (-not $devices.ContainsKey($IP)) {
            $devices[$IP]=[ordered]@{IPAddress=$IP;HostName='';FQDN='';FQDNSource='';NetBIOSName='';DNSAliases='';MACAddress='';OperatingSystem='';OSBuild='';OSSource='';OSFamily='Unknown';OSConfidence='UNKNOWN';OSDetectionSource='';OSIdentityConflict=$false;OSDetectionStatus='NOT_REQUESTED';NmapMatchAccuracy=$null;OSCandidates=@();DomainName='';DomainNameSource='';DomainMembership='UNKNOWN';OnlineStatus='OBSERVED_ONLY';HostNameSource='';HostNameConfidence='UNKNOWN';DiscoverySources='';ADMatchStatus='AD_UNAVAILABLE';ADComputerName='';ADComputerFQDN='';ADEnabled=$null;AuditStatus='NOT_AUDITED';NameCandidates='';IdentityConflict=$false;_Sources=@();_Names=@();_Aliases=@();_MACs=@();_Rank=0}
        }
        $h=$devices[$IP];$h._Sources=@($h._Sources+$Source | Sort-Object -Unique)
        if ($Live -eq 'RESPONDED') {$h.OnlineStatus='RESPONDED'}
        if ($Mac -and $Mac -match '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$' -and ($Mac -replace '[:-]','') -notmatch '^(0{12}|F{12})$') {
            $h._MACs=@($h._MACs+($Mac.Replace('-',':').ToUpperInvariant()) | Sort-Object -Unique);$h.MACAddress=$h._MACs -join ', '
        }
        if (Test-DiscoveryName $Name) {
            $Name=$Name.Trim().TrimEnd('.');$h._Names=@($h._Names+$Name | Sort-Object -Unique)
            if ($NameSource -in @('NETBIOS','IMPORTED_NETBIOS')) {$h.NetBIOSName=$Name}
            if ($Rank -gt $h._Rank) {
                $h._Rank=$Rank;$h.HostName=$Name.Split('.')[0];$h.HostNameSource=$NameSource
                $h.HostNameConfidence=if ($Rank -ge 90) {'HIGH'} elseif ($Rank -ge 50) {'MEDIUM'} else {'LOW'}
                if ($Name.Contains('.')) {$h.FQDN=$Name;$h.FQDNSource=$NameSource} else {$h.FQDN='';$h.FQDNSource=''}
            } elseif (-not $h.FQDN -and $Name.Contains('.') -and $Name.Split('.')[0] -eq $h.HostName) {$h.FQDN=$Name;$h.FQDNSource=$NameSource}
        }
    }
    function Add-NeighborEvidence {
        try {
            foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
                if ([string]$n.State -in @('Reachable','Stale','Delay','Probe','Permanent') -and $n.LinkLayerAddress -match '^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$') {
                    Add-NetworkEvidence ([string]$n.IPAddress) 'NEIGHBOR_CACHE' '' ([string]$n.LinkLayerAddress)
                }
            }
        } catch {
            try {
                foreach ($line in (& arp.exe -a 2>$null)) {
                    if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+') {Add-NetworkEvidence $Matches[1] 'ARP_CACHE' '' $Matches[2]}
                }
            } catch {$notes.Add('Neighbor/ARP cache unavailable.')}
        }
    }
    try {
        # Discover infrastructure locally; never expand default routes or routed subnets automatically.
        try {$cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15 -ErrorAction Stop;$meta.Domain=[string]$cs.Domain;$meta.PartOfDomain=[bool]$cs.PartOfDomain} catch {$notes.Add('Local domain information unavailable.')}
        $adapters=@()
        try {
            $adapters=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -OperationTimeoutSec 15 -ErrorAction Stop)
            $meta.Interfaces=@($adapters | Select-Object Description,InterfaceIndex,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled,DHCPServer)
        } catch {$notes.Add("Adapter inventory unavailable: $($_.Exception.Message)")}
        try {$meta.Routes=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Select-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric)} catch {
            try {$meta.Routes=@(Get-CimInstance Win32_IP4RouteTable -OperationTimeoutSec 15 -ErrorAction Stop | Select-Object Destination,Mask,NextHop,InterfaceIndex,Metric1)} catch {$notes.Add('Routing table unavailable.')}
        }
        $requested=@()
        if ($Cidr.Count) {
            foreach ($c in $Cidr) {$requested+=@(Get-DiscoveryRange $c)}
        } else {
            foreach ($a in $adapters) {
                for ($i=0;$i -lt @($a.IPAddress).Count;$i++) {
                    $ip=[string]$a.IPAddress[$i]
                    if ($ip -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$') {continue}
                    try {
                        $prefix=Get-DiscoveryPrefix ([string]$a.IPSubnet[$i])
                        $range=Get-DiscoveryRange "$ip/$prefix"
                        if ($range.Private -and $prefix -lt 32) {$requested+=@($range)}
                        else {$skipped+=@("$($range.CIDR): not an automatic private subnet")}
                    } catch {$skipped+=@("$ip : unsupported automatic subnet")}
                }
            }
        }
        $plan=Get-DiscoveryAddressPlan -Requested $requested -Limit $MaxAddresses -Explicit ([bool]$Cidr.Count)
        $scopes=@($plan.Scopes);$skipped+=@($plan.SkippedScopes)
        $ips=@($plan.Addresses);foreach ($ip in $ips) {$allowed[$ip]=$true}
        $meta.Scopes=$scopes;$meta.SkippedScopes=$skipped;$meta.AddressCount=$allowed.Count
        if (-not $allowed.Count) {throw 'No eligible IPv4 discovery scope. Specify an authorized DiscoveryCidr.'}
        Write-Host "Network discovery scopes: $($scopes -join ', ') | $($allowed.Count) addresses" -ForegroundColor Cyan
        if (-not $Cidr.Count) {Write-Host 'Automatic scopes are private subnets configured on IP-enabled adapters (including virtual/VPN adapters). Use explicit DiscoveryCidr to restrict them.' -ForegroundColor Yellow}
        # Seed identities from existing audit sessions, without new logins.
        foreach ($item in $AuditDetails) {
            $d=$item.Data
            if ($d.Overall -eq 'REMOTE_FAILED') {continue}
            foreach ($ip in ([string]$d.IPAddress -split ',\s*')) {
                Add-NetworkEvidence $ip 'AUDIT_RESULT' ([string]$d.ComputerName) '' 'OBSERVED_ONLY' 'AUTHENTICATED_AUDIT' 100
                if ($devices.ContainsKey($ip)) {
                    $h=$devices[$ip];$h.AuditStatus=if ($d.Overall -eq 'AUDIT_ERROR') {'AUDIT_INCOMPLETE'} else {'AUDIT_RESULT_AVAILABLE'}
                    $h.OperatingSystem=[string]$d.OS;$h.OSBuild=[string]$d.Build;$h.OSSource='AUTHENTICATED_AUDIT';$h.DomainName=[string]$d.ComputerDomain;if ($h.DomainName) {$h.DomainNameSource='AUTHENTICATED_AUDIT'}
                    if ($null -ne $d.PartOfDomain) {$h.DomainMembership=if ($d.PartOfDomain) {'DOMAIN_JOINED'} else {'NOT_DOMAIN_JOINED'}}
                }
            }
        }
        foreach ($a in $adapters) {foreach ($ip in @($a.IPAddress)) {
            Add-NetworkEvidence $ip 'LOCAL_INTERFACE' $env:COMPUTERNAME ([string]$a.MACAddress) 'OBSERVED_ONLY' 'LOCAL_OS' 100
            if ($devices.ContainsKey([string]$ip) -and $null -ne $meta.PartOfDomain) {$devices[[string]$ip].DomainName=$meta.Domain;$devices[[string]$ip].DomainNameSource='LOCAL_OS';$devices[[string]$ip].DomainMembership=if ($meta.PartOfDomain) {'DOMAIN_JOINED'} else {'NOT_DOMAIN_JOINED'}}
        }}
        Add-NeighborEvidence
        # Optional authorized DHCP and exported management inventory; neither proves liveness.
        foreach ($server in @($DhcpServers | Where-Object {$_} | Sort-Object -Unique)) {
            $ds=[ordered]@{Server=$server;Status='SUCCESS';Count=0;Error=''}
            try {
                if (-not (Get-Command Get-DhcpServerv4Lease -ErrorAction SilentlyContinue)) {throw 'DhcpServer module unavailable'}
                foreach ($scope in @(Get-DhcpServerv4Scope -ComputerName $server -ErrorAction Stop)) {
                    $lo=Convert-DiscoveryIPv4Number ([string]$scope.StartRange);$hi=Convert-DiscoveryIPv4Number ([string]$scope.EndRange)
                    $overlap=$false;foreach ($ip in $ips) {$num=Convert-DiscoveryIPv4Number $ip;if ($num -ge $lo -and $num -le $hi) {$overlap=$true;break}}
                    if (-not $overlap) {continue}
                    foreach ($lease in @(Get-DhcpServerv4Lease -ComputerName $server -ScopeId $scope.ScopeId -ErrorAction Stop)) {
                        $ip=[string]$lease.IPAddress;if (-not $allowed.ContainsKey($ip)) {continue}
                        if ([string]$lease.AddressState -notin @('Active','ActiveReservation')) {continue}
                        Add-NetworkEvidence $ip 'DHCP_LEASE' ([string]$lease.HostName) ([string]$lease.ClientId) 'OBSERVED_ONLY' 'DHCP_LEASE' 40;$ds.Count++
                    }
                }
            } catch {$ds.Status='PARTIAL_OR_FAILED';$ds.Error=$_.Exception.Message}
            $meta.DHCPStatus+=@([pscustomobject]$ds)
        }
        foreach ($path in @($InventoryCsv | Where-Object {$_})) {
            $is=[ordered]@{Path=$path;Status='SUCCESS';Count=0;Error=''}
            try {
                foreach ($entry in @(Import-Csv -LiteralPath $path -ErrorAction Stop)) {
                    $ip=[string]$entry.IPAddress;if (-not $allowed.ContainsKey($ip)) {continue}
                    $name=if ($entry.FQDN) {[string]$entry.FQDN} else {[string]$entry.HostName}
                    Add-NetworkEvidence $ip 'IMPORTED_INVENTORY' $name ([string]$entry.MACAddress) 'OBSERVED_ONLY' 'IMPORTED_INVENTORY' 30
                    if ($entry.NetBIOSName) {Add-NetworkEvidence $ip 'IMPORTED_INVENTORY' ([string]$entry.NetBIOSName) '' 'OBSERVED_ONLY' 'IMPORTED_NETBIOS' 25}
                    $h=$devices[$ip];if (-not $h.OperatingSystem -and $entry.OperatingSystem) {$h.OperatingSystem=[string]$entry.OperatingSystem;$h.OSBuild=[string]$entry.OSBuild;$h.OSSource='IMPORTED_INVENTORY'}
                    if (-not $h.DomainName -and $entry.DomainName) {$h.DomainName=[string]$entry.DomainName;$h.DomainNameSource='IMPORTED_INVENTORY'}
                    $is.Count++
                }
            } catch {$is.Status='PARTIAL_OR_FAILED';$is.Error=$_.Exception.Message}
            $meta.InventoryStatus+=@([pscustomobject]$is)
        }
        $deadline=[datetime]::UtcNow.AddSeconds($TimeBudget)
        $nmap=Get-Command nmap.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $nmapPath=if ($nmap) {$nmap.Source} else {''}
        if (-not $nmapPath) {
            foreach ($dir in @($env:ProgramFiles,([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) | Where-Object {$_} | Sort-Object -Unique)) {
                $candidate=Join-Path $dir 'Nmap\nmap.exe';if (Test-Path -LiteralPath $candidate -PathType Leaf) {$nmapPath=$candidate;break}
            }
        }
        $meta.NmapStatus='NOT_INSTALLED'
        if ($nmapPath) {
            $meta.NmapPath=$nmapPath
            $nr=Invoke-NmapDiscovery $nmapPath $ips $Throttle ([int][math]::Max(10,[math]::Floor($TimeBudget*0.55)))
            $meta.NmapStatus=$nr.Status
            if ($nr.Status -eq 'SUCCESS') {
                $meta.ProbeMethod='NMAP_HOST_DISCOVERY';$meta.ProbeCoverage='SUCCESS'
                foreach ($h in $nr.Results) {Add-NetworkEvidence $h.IPAddress 'NMAP_HOST_DISCOVERY' '' $h.MACAddress 'RESPONDED'}
            } else {$notes.Add("Nmap unavailable or failed: $($nr.Error)")}
        }
        if ($meta.NmapStatus -ne 'SUCCESS') {
            $meta.ProbeMethod='BUILTIN_ICMP_TCP'
            $probe={
                param($ip,$ms)
                $p=$null;$pt=$null;$connections=@();$sources=@()
                try {
                    try {$p=New-Object Net.NetworkInformation.Ping;$pt=$p.SendPingAsync([string]$ip,[int]$ms)} catch {}
                    # Small fixed set of common ports, no banner collection or authentication.
                    foreach ($port in @(22,80,443,445,3389,5985)) {
                        $c=New-Object Net.Sockets.TcpClient
                        try {$t=$c.ConnectAsync([string]$ip,[int]$port);$connections+=@([pscustomobject]@{Client=$c;Task=$t})} catch {$c.Dispose()}
                    }
                    $end=[datetime]::UtcNow.AddMilliseconds($ms)
                    while ([datetime]::UtcNow -lt $end) {
                        if (($null -eq $pt -or $pt.IsCompleted) -and -not @($connections | Where-Object {-not $_.Task.IsCompleted}).Count) {break}
                        Start-Sleep -Milliseconds 20
                    }
                    if ($pt -and $pt.Status -eq 'RanToCompletion' -and $pt.Result.Status -eq 'Success') {$sources+=@('ICMP_REPLY')}
                    foreach ($conn in $connections) {
                        if ($conn.Task.Status -eq 'RanToCompletion') {$sources+=@('TCP_CONNECTED')}
                        elseif ($conn.Task.IsFaulted) {$ex=$conn.Task.Exception.GetBaseException();if ($ex -is [Net.Sockets.SocketException] -and $ex.SocketErrorCode -eq 'ConnectionRefused') {$sources+=@('TCP_REFUSED')}}
                    }
                    [pscustomobject]@{IPAddress=$ip;Sources=@($sources | Sort-Object -Unique)}
                } finally {foreach ($conn in $connections) {$conn.Client.Dispose()};if ($p) {$p.Dispose()}}
            }
            $probeDeadline=[datetime]::UtcNow.AddSeconds([math]::Max(1,($deadline-[datetime]::UtcNow).TotalSeconds*0.65))
            $pr=Invoke-DiscoveryParallel $ips $probe $Throttle $ProbeTimeout $probeDeadline
            $meta.ProbeCoverage=if ($pr.Complete) {'SUCCESS'} else {'PARTIAL'}
            if (-not $pr.Complete) {$notes.Add("Built-in probe completed $($pr.Completed) of $($ips.Count) addresses; errors: $($pr.Errors).")}
            foreach ($p in $pr.Results) {foreach ($source in $p.Sources) {Add-NetworkEvidence $p.IPAddress $source '' '' 'RESPONDED'}}
        }
        Add-NeighborEvidence
        # Resolve names only for devices with evidence, not all addresses.
        $nameProbe={
            param($ip,$ms)
            $name='';$aliases=@();$confirmed=$false;$netbios='';$nameTimeout=[math]::Max(500,$ms)
            try {
                $task=[Net.Dns]::GetHostEntryAsync([string]$ip)
                if ($task.Wait([int]$nameTimeout) -and $task.Status -eq 'RanToCompletion') {
                    $entry=$task.Result;$name=[string]$entry.HostName;$aliases=@($entry.Aliases)
                    $confirmed=(@($entry.AddressList | ForEach-Object {$_.ToString()}) -contains $ip)
                }
            } catch {}
            if (-not $name -or $name -eq $ip) {
                $p=$null
                try {
                    $exe=Join-Path $env:windir 'System32\nbtstat.exe'
                    if (Test-Path -LiteralPath $exe -PathType Leaf) {
                        $si=New-Object Diagnostics.ProcessStartInfo;$si.FileName=$exe;$si.Arguments="-A $ip";$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true
                        $p=[Diagnostics.Process]::Start($si);$stdout=$p.StandardOutput.ReadToEndAsync()
                        if ($p.WaitForExit([int][math]::Max(1000,$nameTimeout))) {
                            foreach ($line in ($stdout.Result -split "\r?\n")) {if ($line -match '^\s*(\S+)\s+<(00|20)>\s+UNIQUE\b') {$netbios=$Matches[1];break}}
                        } else {try {$p.Kill()} catch {}}
                    }
                } catch {} finally {if ($p) {if (-not $p.HasExited) {try {$p.Kill()} catch {}};$p.Dispose()}}
            }
            [pscustomobject]@{IPAddress=$ip;Name=$name;Aliases=$aliases;ForwardMatch=$confirmed;NetBIOSName=$netbios}
        }
        $nameIPs=@($devices.Keys | Sort-Object {Convert-DiscoveryIPv4Number $_})
        if ($nameIPs.Count -and [datetime]::UtcNow -lt $deadline) {
            $names=Invoke-DiscoveryParallel $nameIPs $nameProbe $Throttle $ProbeTimeout $deadline
            $meta.NameCoverage=if ($names.Complete) {'SUCCESS'} else {'PARTIAL'}
            foreach ($item in $names.Results) {
                if (Test-DiscoveryName $item.Name) {
                    $rank=if ($item.ForwardMatch) {70} else {50}
                    $src=if ($item.ForwardMatch) {'REVERSE_FORWARD_MATCH'} else {'SYSTEM_REVERSE_RESOLVER'}
                    Add-NetworkEvidence $item.IPAddress $src $item.Name '' 'OBSERVED_ONLY' $src $rank
                    $h=$devices[$item.IPAddress];$h._Aliases=@($item.Aliases | Where-Object {Test-DiscoveryName $_} | Sort-Object -Unique)
                }
                if (Test-DiscoveryName $item.NetBIOSName) {Add-NetworkEvidence $item.IPAddress 'NETBIOS' $item.NetBIOSName '' 'RESPONDED' 'NETBIOS' 55}
            }
            if (-not $names.Complete) {$notes.Add("Name lookup completed $($names.Completed) of $($nameIPs.Count) devices.")}
        } elseif ($nameIPs.Count) {$meta.NameCoverage='PARTIAL';$notes.Add('Time budget exhausted before name lookup.')}
        else {$meta.NameCoverage='NO_HOSTS'}
        # Compare with all current-domain computer objects, including disabled/workstations.
        $fqdnIndex=@{};$shortIndex=@{}
        try {
            if (-not (Get-Command Get-ADComputer -ErrorAction SilentlyContinue)) {Import-Module ActiveDirectory -ErrorAction Stop}
            $domainArgs=@{ErrorAction='Stop'}
            if ($AdCredential) {$domainArgs.Credential=$AdCredential}
            if ($meta.PartOfDomain -eq $true -and $meta.Domain) {$domainArgs.Server=$meta.Domain}
            $adDomain=Get-ADDomain @domainArgs
            $meta.ADCatalogDomain=[string]$adDomain.DNSRoot
            $adArgs=@{Filter='*';Properties=@('DNSHostName','OperatingSystem','OperatingSystemVersion','Enabled');ResultSetSize=50001;ErrorAction='Stop';Server=$meta.ADCatalogDomain}
            if ($AdCredential) {$adArgs.Credential=$AdCredential}
            $catalog=@(Get-ADComputer @adArgs)
            $meta.ADCatalogCount=$catalog.Count;$meta.ADCatalogStatus=if ($catalog.Count -ge 50001) {'PARTIAL'} else {'SUCCESS'}
            foreach ($ad in $catalog) {
                if ($ad.DNSHostName) {$k=([string]$ad.DNSHostName).TrimEnd('.');$fqdnIndex[$k]=@($fqdnIndex[$k] | Where-Object {$_})+@($ad)}
                if ($ad.Name) {$k=[string]$ad.Name;$shortIndex[$k]=@($shortIndex[$k] | Where-Object {$_})+@($ad)}
            }
        } catch {$meta.ADCatalogStatus='UNAVAILABLE';$notes.Add("AD catalog unavailable: $($_.Exception.Message)")}
        # Resolve some AD DNS names forward only to enrich already observed, unnamed IPs.
        # A DNS mapping is a candidate, not an authenticated computer identity.
        $unnamed=@($devices.Values | Where-Object {-not $_.HostName} | ForEach-Object {$_.IPAddress})
        if ($AdDnsMaxNames -eq 0) {$meta.ADForwardStatus='DISABLED'}
        elseif ($meta.ADCatalogStatus -notin @('SUCCESS','PARTIAL')) {$meta.ADForwardStatus='AD_UNAVAILABLE'}
        elseif (-not $unnamed.Count) {$meta.ADForwardStatus='NOT_NEEDED'}
        elseif ([datetime]::UtcNow -ge $deadline) {$meta.ADForwardStatus='TIME_BUDGET_EXHAUSTED'}
        else {
            $candidates=@($fqdnIndex.Keys | Where-Object {Test-DiscoveryName $_} | Sort-Object)
            $selected=@($candidates | Select-Object -First $AdDnsMaxNames)
            if ($selected.Count) {
                $forwardProbe={
                    param($name,$ms)
                    $addresses=@()
                    try {
                        $t=[Net.Dns]::GetHostAddressesAsync([string]$name)
                        if ($t.Wait([int][math]::Max(500,$ms)) -and $t.Status -eq 'RanToCompletion') {$addresses=@($t.Result | ForEach-Object {$_.ToString()})}
                    } catch {}
                    [pscustomobject]@{Name=$name;Addresses=$addresses}
                }
                $forward=Invoke-DiscoveryParallel $selected $forwardProbe $Throttle $ProbeTimeout $deadline
                $meta.ADForwardCount=$forward.Completed
                $meta.ADForwardStatus=if ($forward.Complete -and $candidates.Count -le $AdDnsMaxNames) {'SUCCESS'} else {'PARTIAL'}
                $unnamedIndex=@{};foreach ($ip in $unnamed) {$unnamedIndex[$ip]=$true}
                foreach ($entry in $forward.Results) {foreach ($ip in $entry.Addresses) {
                    if ($unnamedIndex.ContainsKey($ip)) {Add-NetworkEvidence $ip 'AD_DNS_FORWARD' $entry.Name '' 'OBSERVED_ONLY' 'AD_DNS_FORWARD' 45}
                }}
            } else {$meta.ADForwardStatus='NO_NAMES'}
        }
        $auditNames=@{}
        foreach ($item in $AuditDetails) {
            foreach ($name in @([string]$item.Target,[string]$item.Data.ComputerName)) {if (Test-DiscoveryName $name) {$auditNames[$name.TrimEnd('.')]=[string]$item.Data.Overall}}
        }
        foreach ($h in $devices.Values) {
            $match=Resolve-DiscoveryADMatch -Names $h._Names -FqdnIndex $fqdnIndex -ShortIndex $shortIndex -CatalogStatus $meta.ADCatalogStatus
            $h.ADMatchStatus=$match.Status
            if ($match.Record) {
                $h.ADComputerName=[string]$match.Record.Name;$h.ADEnabled=[bool]$match.Record.Enabled
                if (-not $h.OperatingSystem -and $match.Record.OperatingSystem) {$h.OperatingSystem=[string]$match.Record.OperatingSystem;$h.OSBuild=[string]$match.Record.OperatingSystemVersion;$h.OSSource='AD_RECORD_UNVERIFIED'}
                # AD is a candidate, not an authenticated host or membership assertion.
                $h.ADComputerFQDN=[string]$match.Record.DNSHostName
            }
            if ($h.AuditStatus -eq 'NOT_AUDITED') {
                foreach ($n in $h._Names) {if ($auditNames.ContainsKey($n)) {
                    $h.AuditStatus=if ($auditNames[$n] -eq 'REMOTE_FAILED') {'AUDIT_ATTEMPT_FAILED_NAME_MATCH'} else {'AUDIT_NAME_MATCH_ONLY'};break
                }}
            }
            $h.DNSAliases=@($h._Aliases | Where-Object {$_ -ne $h.FQDN} | Sort-Object -Unique) -join ', '
            $h.NameCandidates=$h._Names -join ', '
            # Different short labels or conflicting MACs must not be reported as a high-confidence identity.
            $distinctNames=@($h._Names | ForEach-Object {$_.Split('.')[0]} | Sort-Object -Unique)
            if ($distinctNames.Count -gt 1 -or $h._MACs.Count -gt 1) {$h.IdentityConflict=$true;$h.HostNameConfidence='LOW';if ($h.AuditStatus -eq 'AUDIT_RESULT_AVAILABLE') {$h.AuditStatus='IP_IDENTITY_REVIEW'}}
            $h.DiscoverySources=$h._Sources -join '; '
        }
        # Optional second phase: only responsive, scoped IPs without verified OS evidence.
        # Separate bounded time budget; never probe cache-only devices or authenticate.
        $osTargets=@($devices.Values | Where-Object {
            $_.OnlineStatus -eq 'RESPONDED' -and -not $_.IdentityConflict -and $_.OSSource -notin @('AUTHENTICATED_AUDIT','LOCAL_OS')
        } | Sort-Object {Convert-DiscoveryIPv4Number $_.IPAddress})
        if ($DetectOS) {
            foreach ($h in $devices.Values) {
                $h.OSDetectionStatus=if ($h.OSSource -in @('AUTHENTICATED_AUDIT','LOCAL_OS')) {'NOT_NEEDED'} elseif ($h.IdentityConflict) {'IDENTITY_REVIEW'} elseif ($h.OnlineStatus -ne 'RESPONDED') {'NOT_RESPONDED'} else {'NOT_CHECKED'}
            }
            if (-not $osTargets.Count) {$meta.OSDetectionStatus='NOT_NEEDED'}
            elseif (-not $nmapPath) {
                $meta.OSDetectionStatus='NMAP_NOT_INSTALLED'
                foreach ($h in $osTargets) {$h.OSDetectionStatus='NMAP_NOT_INSTALLED'}
                $notes.Add('OS fingerprinting needs Nmap/Npcap; existing AD, audit and inventory evidence retained. https://nmap.org/download.html')
            } else {
                $selected=@($osTargets | Select-Object -First 256)
                $meta.OSDetectionTargetCount=$selected.Count
                foreach ($h in $osTargets) {$h.OSDetectionStatus='LIMIT_SKIPPED'}
                foreach ($h in $selected) {$h.OSDetectionStatus='NO_MATCH'}
                $targetIndex=@{};foreach ($h in $selected) {$targetIndex[$h.IPAddress]=$true}
                $osr=Invoke-NmapDiscovery -Executable $nmapPath -Addresses @($selected | ForEach-Object {$_.IPAddress}) -Throttle ([math]::Min($Throttle,16)) -TimeoutSeconds $TimeBudget -DetectOS
                if ($osr.Status -eq 'SUCCESS') {
                    $meta.OSDetectionStatus=if ($osTargets.Count -gt $selected.Count) {'PARTIAL'} else {'SUCCESS'}
                    foreach ($entry in @($osr.Results)) {
                        if (-not $entry -or -not $targetIndex.ContainsKey([string]$entry.IPAddress)) {continue}
                        $h=$devices[[string]$entry.IPAddress];$h.OSCandidates=@($entry.Candidates)
                        if ($h.OSCandidates.Count) {$h.OSDetectionStatus='MATCH_CANDIDATES';$meta.OSDetectionMatchCount++}
                    }
                } else {
                    $meta.OSDetectionStatus='FAILED'
                    foreach ($h in $selected) {$h.OSDetectionStatus='FAILED'}
                    $notes.Add("Nmap OS detection: $($osr.Error)")
                }
            }
        }
        $meta.Status=if ($meta.ProbeCoverage -eq 'SUCCESS' -and $meta.NameCoverage -in @('SUCCESS','NO_HOSTS') -and -not $skipped.Count) {'COMPLETED'} else {'PARTIAL'}
    } catch {$meta.Status='PARTIAL_OR_FAILED';$notes.Add($_.Exception.Message)}
    $meta.Notes=$notes.ToArray();$meta.CompletedAt=(Get-Date -Format 'yyyy-MM-dd HH:mm')
    $meta.RespondedCount=@($devices.Values | Where-Object OnlineStatus -eq 'RESPONDED').Count
    $meta.ObservedOnlyCount=$devices.Count-$meta.RespondedCount
    $meta.NamedCount=@($devices.Values | Where-Object {$_.HostName}).Count
    $output=@(foreach ($h in $devices.Values | Sort-Object {Convert-DiscoveryIPv4Number $_.IPAddress}) {
        $h.DiscoverySources=$h._Sources -join '; '
        $h.NameCandidates=$h._Names -join ', '
        $classification=Resolve-DiscoveryOS -Name $h.OperatingSystem -Source $h.OSSource -IdentityConflict $h.IdentityConflict -Candidates $h.OSCandidates
        $h.OSFamily=$classification.OSFamily;$h.OSConfidence=$classification.OSConfidence;$h.OSDetectionSource=$classification.OSDetectionSource;$h.OSIdentityConflict=$classification.OSIdentityConflict;$h.NmapMatchAccuracy=$classification.NmapMatchAccuracy
        if ($classification.OSDetectionSource -eq 'NMAP_OS_FINGERPRINT') {$h.OperatingSystem=$classification.OperatingSystem;$h.OSBuild='';$h.OSSource='NMAP_OS_FINGERPRINT'}
        $out=[ordered]@{};foreach ($key in $h.Keys) {if (-not $key.StartsWith('_')) {$out[$key]=$h[$key]}}
        [pscustomobject]$out
    })
    $meta.WindowsCount=@($output | Where-Object OSFamily -eq 'Windows').Count
    $meta.UnknownOSCount=@($output | Where-Object OSFamily -eq 'Unknown').Count
    [pscustomobject]@{Metadata=[pscustomobject]$meta;Hosts=$output}
}

$targets = @()
$auditSelectionError=''
if ($PSCmdlet.ParameterSetName -eq 'Local') { $targets = @($env:COMPUTERNAME) }
elseif ($PSCmdlet.ParameterSetName -eq 'Names') { $targets = @($ComputerName | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) }
else {
    try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $ad = @{ Filter='Enabled -eq $true -and OperatingSystem -like "*Windows Server*"'; Properties=@('DNSHostName','OperatingSystem') }
    if ($AllDomainComputers) {$ad.Filter='Enabled -eq $true'}
    if ($SearchBase) { $ad.SearchBase = $SearchBase }
    if ($Credential) { $ad.Credential = $Credential }
    # All enabled Windows Server objects are included, even if AD OS data is stale.
    $targets = @(Get-ADComputer @ad | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } } | Sort-Object -Unique)
    } catch {if (-not $NetworkDiscovery) {throw};$auditSelectionError=$_.Exception.Message;Write-Warning "AD audit target selection failed: $auditSelectionError"}
}
if (-not $targets.Count) {
    if (-not $NetworkDiscovery) {throw 'No target computers found. Check scope / AD permissions.'}
    if (-not $auditSelectionError) {$auditSelectionError='No audit target computers found.'}
    Write-Warning 'No security audit targets; the opted-in network inventory will still run.'
}
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$rows = New-Object 'System.Collections.Generic.List[object]'
$updates = New-Object 'System.Collections.Generic.List[object]'
$details = New-Object 'System.Collections.Generic.List[object]'
$extra=@{}; foreach ($n in @('Files','Apps','Workers','Findings')) {$extra[$n]=New-Object 'System.Collections.Generic.List[object]'}
function Add-Result($target,$data,$failure) {
    if ($null -eq $data) {
        $data = [pscustomobject]@{ ComputerName=$target; ScanTimeUtc=[datetime]::UtcNow.ToString('o'); BaselineDate='2026-12-16'; Overall='REMOTE_FAILED'; Notes=$failure }
    }
    $details.Add([pscustomobject]@{Target=$target;Data=$data})
    foreach ($n in @('Files','Apps','Workers','Findings')) {foreach ($item in @($data.$n)) {if ($null -ne $item) {$extra[$n].Add(($item | Select-Object -Property (@(@{n='Target';e={$target}})+@($item.PSObject.Properties.Name | Where-Object {$_ -notin @('PSComputerName','RunspaceId','PSShowComputerName')}))))}}}
    foreach ($u in @($data.MissingUpdates)) { if ($null -ne $u) { $updates.Add(($u | Select-Object @{n='Target';e={$target}},ComputerName,KB,Title,Severity,SecurityOrCritical,Hidden,Categories,UpdateId)) } }
    $fields = @('ComputerName','IPAddress','IPv6Address','IPInventoryStatus','ScanTimeLocal','TimeZone','TimeZoneOffset','ScanTimeUtc','BaselineDate','OS','Edition','Build','RequiredBuild','IIS','Framework','Release','DotNetVersion','SystemWeb64','SystemWeb32','WindowsKB','WindowsKBEvidence','WindowsStatus','DotNetKB','DotNetKBEvidence','DotNetStatus','LastBoot','LastBootUtc','PendingReboot','RestartStatus','SecurityPatchRestartStatus','GeneralRebootStatus','WorkerRestartStatus','WuaRebootStatus','WuaRebootSource','WuaDirectStatus','WuaDirectError','LocalWuaCleanup','RebootEvidenceCoverage','CBSRebootPending','WindowsUpdateRebootRequired','PendingFileRenameOperations','CBSPackagesPending','WindowsPatchInstalledAt','DotNetPatchInstalledAt','WindowsPatchInstalledAtUtc','DotNetPatchInstalledAtUtc','DotNetParentKB','DotNetComponentKB','WindowsPatchTimePrecision','DotNetPatchTimePrecision','InstallEvidenceSource','WuaHistoryStatus','SystemEventStatus','OperationalEventStatus','CBSInventoryStatus','InstallEvidence','RebootEvidence','UpdateAssessment','CVE142748','CVE105519','CVE145705','Net35','Net35Status','FileStatus','WorkerStatus','ConfigStatus','HuntStatus','FindingsCount','HighFindingsCount','UpdateSource','WSUS','ScanStatus','MissingSecurity','MissingSoftware','HiddenSecurity','Overall','Notes')
    $rows.Add(($data | Select-Object -Property (@(@{n='Target';e={$target}}) + $fields)))
}
function Save-Reports {
    if ($rows.Count) {$rows.ToArray() | Export-Csv -Path (Join-Path $OutputDirectory 'Servers.csv') -NoTypeInformation -Encoding UTF8}
    else {'Target,Overall,Notes' | Set-Content -Path (Join-Path $OutputDirectory 'Servers.csv') -Encoding UTF8}
    $upPath = Join-Path $OutputDirectory 'MissingUpdates.csv'
    if ($updates.Count) { $updates.ToArray() | Export-Csv -Path $upPath -NoTypeInformation -Encoding UTF8 }
    else { '"Target","ComputerName","KB","Title","Severity","SecurityOrCritical","Hidden","Categories","UpdateId"' | Set-Content -Path $upPath -Encoding UTF8 }
    $headers=@{Files='Target,Path,Version,Family,Minimum,Status';Apps='Target,Site,Application,Pool,CLR,Enable32Bit,TargetFramework,CompilationTarget,Debug,UrlLinePragmas,Authentication,StaticMachineKey,LocalLegacyPath,PhysicalPath,MaxRequestKB,ExecutionTimeout';Workers='Target,PID,Pool,Started,StartedUtc,Module,Path,FileVersion,Status';Findings='Target,Kind,Severity,Location,Detail'}
    foreach ($n in $extra.Keys) {
        $path=Join-Path $OutputDirectory "$n.csv"
        if ($extra[$n].Count) {$extra[$n].ToArray() | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8}
        else {$headers[$n] | Set-Content -Path $path -Encoding UTF8}
    }
}
Write-Host "Targets: $($targets.Count) | FastOnly: $FastOnly | Output: $OutputDirectory" -ForegroundColor Cyan
if ($PSCmdlet.ParameterSetName -eq 'Local') {
    $data = & $worker ([bool]$FastOnly) ([bool]$ThreatHunt) $HuntDays $false ([bool]$LocalWuaCollector)
    Add-Result $targets[0] $data ''
    Save-Reports
} else {
    $options = New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 180000
    for ($i=0; $i -lt $targets.Count; $i += $ThrottleLimit) {
        $batch = @($targets[$i..([Math]::Min($i+$ThrottleLimit-1,$targets.Count-1))])
        Write-Host "Auditing $($i+1)-$($i+$batch.Count) / $($targets.Count)" -ForegroundColor Cyan
        $job = $null; $raw = @(); $errors = @()
        try {
            $invoke = @{ ComputerName=$batch; ScriptBlock=$worker; ArgumentList=@([bool]$FastOnly,[bool]$ThreatHunt,$HuntDays,$true,[bool]$LocalWuaCollector); Authentication='Kerberos'; ThrottleLimit=$ThrottleLimit; SessionOption=$options; AsJob=$true; ErrorAction='Stop' }
            if ($Credential) { $invoke.Credential=$Credential }
            $job = Invoke-Command @invoke
            $null = Wait-Job -Job $job -Timeout $BatchTimeoutSeconds
            if ($job.State -notin @('Completed','Failed','Stopped')) { Stop-Job -Job $job -ErrorAction SilentlyContinue }
            $raw = @(Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable +errors)
            foreach ($target in $batch) {
                $d = @($raw | Where-Object { $_.PSComputerName -eq $target -and $_.Overall }) | Select-Object -Last 1
                $child = $job.ChildJobs | Where-Object { $_.Location -eq $target } | Select-Object -First 1
                $why = if ($child -and $child.JobStateInfo.Reason) { $child.JobStateInfo.Reason.Message } elseif ($child -and $child.Error.Count) { ($child.Error | ForEach-Object { $_.ToString() }) -join '; ' } else { 'No result; check WinRM, DNS, access or batch timeout.' }
                Add-Result $target $d $why
            }
        } catch {
            foreach ($target in $batch) { if (-not @($rows | Where-Object Target -eq $target).Count) { Add-Result $target $null $_.Exception.Message } }
        } finally { if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        Save-Reports
    }
}
if (-not $rows.Count) {Save-Reports}
$rows | Select-Object Target,IIS,Build,Framework,WindowsStatus,DotNetStatus,SecurityPatchRestartStatus,GeneralRebootStatus,WuaRebootStatus,ScanStatus,Overall | Format-Table -AutoSize
Write-Host "`nSummary:" -ForegroundColor Cyan
$rows | Group-Object Overall | Select-Object Count,Name | Format-Table -AutoSize
Write-Host "Reports saved to: $OutputDirectory" -ForegroundColor Cyan

# Discovery is opt-in and does not change security audit targets or Overall.
$networkInventory=[pscustomobject]@{Metadata=[pscustomobject]@{Status='NOT_RUN'};Hosts=@()}
if ($NetworkDiscovery) {
    $networkInventory=Invoke-NetworkInventory -Cidr $DiscoveryCidr -Throttle $DiscoveryThrottleLimit -ProbeTimeout $DiscoveryProbeTimeoutMs -TimeBudget $DiscoveryTimeoutSeconds -MaxAddresses $DiscoveryMaxAddresses -AdDnsMaxNames $DiscoveryAdDnsMaxNames -DhcpServers $DiscoveryDhcpServer -InventoryCsv $DiscoveryInventoryCsv -AuditDetails ($details.ToArray()) -AdCredential $Credential -AuditSelectionError $auditSelectionError -DetectOS:$DiscoveryOSDetection -WindowsOnly:$DiscoveryWindowsOnly
    $displayHosts=if ($DiscoveryWindowsOnly) {@($networkInventory.Hosts | Where-Object OSFamily -eq 'Windows')} else {@($networkInventory.Hosts)}
    $displayHosts | Select-Object IPAddress,HostName,OSFamily,OperatingSystem,OSConfidence,ADMatchStatus,AuditStatus | Format-Table -AutoSize
    if (@($networkInventory.Hosts).Count) {$networkInventory.Hosts | Export-Csv -Path (Join-Path $OutputDirectory 'NetworkDiscovery.csv') -NoTypeInformation -Encoding UTF8}
    else {'IPAddress,HostName,FQDN,FQDNSource,NetBIOSName,DNSAliases,MACAddress,OperatingSystem,OSBuild,OSSource,OSFamily,OSConfidence,OSDetectionSource,OSIdentityConflict,OSDetectionStatus,NmapMatchAccuracy,OSCandidates,DomainName,DomainNameSource,DomainMembership,OnlineStatus,HostNameSource,HostNameConfidence,DiscoverySources,ADMatchStatus,ADComputerName,ADComputerFQDN,ADEnabled,AuditStatus,NameCandidates,IdentityConflict' | Set-Content -Path (Join-Path $OutputDirectory 'NetworkDiscovery.csv') -Encoding UTF8}
    ConvertTo-Json -InputObject $networkInventory -Depth 10 | Set-Content -Path (Join-Path $OutputDirectory 'NetworkDiscovery.json') -Encoding UTF8
    Write-Host "Network discovery: $($networkInventory.Metadata.Status); $(@($networkInventory.Hosts).Count) observed devices." -ForegroundColor Cyan
}
# Extended assessments run on the controller; no inventory is sent to Microsoft.
$extended=Invoke-ExtendedAssessment -AuditDetails ($details.ToArray()) -Enabled:$MsrcAssessment -Months $MsrcMonth -CvrfPaths $MsrcCvrfPath -ReleasePath $DotNetReleaseIndexPath -Timeout $AdvisoryTimeoutSeconds
$extendedJson=ConvertTo-Json -InputObject $extended -Depth 12
$extendedJson | Set-Content -LiteralPath (Join-Path $OutputDirectory 'ExtendedAssessment.json') -Encoding UTF8
foreach ($export in @(@{Name='CVEAssessment';Rows=$extended.Assessments;Header='Target,CVE,Title,Severity,Product,InstalledVersion,KB,FixedBuild,Status,Evidence,Document'},@{Name='MsrcCatalog';Rows=$extended.Catalog;Header='CVE,Title,ProductID,ProductName,Severity,KB,FixedBuild,Document,Revision,SourceStatus'},@{Name='ModernRuntimes';Rows=$extended.Runtimes;Header='Target,Product,Version,Architecture,Path,Channel,LatestRuntime,EndOfSupport,Status'},@{Name='HostingInventory';Rows=$extended.Hosting;Header='Target,Kind,Name,Version,Path,Status'})) {
    $path=Join-Path $OutputDirectory ($export.Name+'.csv')
    if (@($export.Rows).Count) {$export.Rows | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8}
    else {$export.Header | Set-Content -LiteralPath $path -Encoding UTF8}
}
$extendedB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($extendedJson))
# Final local reports. No remote upload, external scripts, or network dependencies.
# Base64 embeds the exact JSON safely: hostile hostnames, event text and paths are data,
# never interpreted as HTML/JS. Export includes ALL targets and all detailed evidence.
$fullJson=ConvertTo-Json -InputObject ($details.ToArray()) -Depth 10
$fullJson | Set-Content -Path (Join-Path $OutputDirectory 'Details.json') -Encoding UTF8
$summaryJson=ConvertTo-Json -InputObject ($rows.ToArray()) -Depth 5 -Compress
$summaryB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($summaryJson))
$fullB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($fullJson))
$networkJson=ConvertTo-Json -InputObject $networkInventory -Depth 10 -Compress
$networkB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($networkJson))
$runTime=(Get-Date).ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
$controllerZone=[System.Net.WebUtility]::HtmlEncode([TimeZoneInfo]::Local.Id)
$head=@'
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{color-scheme:light;--bg:#f4f6fa;--ink:#17233a;--muted:#52647b;--border:#d9e1eb;--accent:#245b91}
*{box-sizing:border-box}body{font:14px 'Segoe UI',Arial,sans-serif;margin:0;padding:24px;color:var(--ink);background:var(--bg)}
h1{font-size:25px;margin:0 0 6px}h2{font-size:18px;margin:0 0 12px}p{line-height:1.55}.meta{color:var(--muted);font-size:13px;margin:0}
.top{display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:12px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:20px 0 16px}.metric{flex:1 1 155px;background:white;border:1px solid var(--border);border-radius:8px;padding:13px;text-align:left}.metric strong{display:block;font-size:25px}.metric span{color:var(--muted);font-size:12px}.metric.active{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent)}
.panel{border:1px solid var(--border);border-radius:9px;background:white;padding:14px;margin:12px 0}.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
button,input,select{font:inherit}button{cursor:pointer;border:1px solid #bdcbd9;background:white;border-radius:6px;padding:8px 12px;color:var(--ink)}button:hover{background:#edf3fa}button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible{outline:2px solid #3176bd;outline-offset:2px}
.primary{background:#245b91;color:white;border-color:#245b91}.primary:hover{background:#184876}.search{padding:9px;border:1px solid #bdcbd9;border-radius:6px;min-width:220px;flex:1}select{padding:8px;border:1px solid #bdcbd9;border-radius:6px;background:white;max-width:100%}
details summary{cursor:pointer;font-weight:600;color:var(--accent)}.columnbox{margin:0 0 10px}.colgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(225px,1fr));gap:7px 12px;max-height:300px;overflow:auto;padding:10px 0}.colgrid label{display:flex;align-items:center;gap:7px;padding:3px 0;overflow-wrap:anywhere}
#servers{overflow:auto;max-height:72vh;border:1px solid var(--border);border-radius:7px}table{border-collapse:separate;border-spacing:0;width:max-content;min-width:100%;font-size:13px}th,td{border-right:1px solid var(--border);border-bottom:1px solid var(--border);padding:8px;text-align:left;vertical-align:middle;white-space:nowrap}th{position:sticky;top:0;z-index:2;background:#e8eef5;font-weight:600}th:first-child,td:first-child{position:sticky;left:0;z-index:1;background:#f8fafc;min-width:150px}th:first-child{z-index:3;background:#e8eef5}
tr:nth-child(even) td:not(:first-child){background:#f8fafc}tr:hover td{background:#eef4fc}td.long{white-space:normal;overflow-wrap:anywhere;min-width:200px;max-width:390px}td.long details{max-width:350px}td.long p{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0}.headsort{border:0;background:transparent;padding:0 3px 0 0;font-weight:600;white-space:nowrap}.headsort:hover{background:transparent;text-decoration:underline}
.help{display:inline-flex;align-items:center;justify-content:center;vertical-align:middle;margin-left:4px;width:19px;height:19px;border:1px solid #aebed0;border-radius:50%;background:white;color:#315b80;font-size:12px;font-weight:bold;padding:0}.help:hover{background:#dcecff}.state{display:inline-block;padding:3px 6px;border-radius:4px;font-size:11px;font-weight:600;line-height:1.4;white-space:nowrap}.good{color:#17643c;background:#e5f4e9}.bad{color:#a62325;background:#fce8e7}.warn{color:#805600;background:#fff0d3}.neutral{color:#53657a;background:#edf1f5}.empty{color:var(--muted);font-size:12px}
.count{font-size:12px;color:var(--muted);margin:8px 0}.notice{font-size:12px;color:var(--muted);margin-top:16px}.notice p{max-width:1000px}
dialog{max-width:min(580px,94vw);width:100%;padding:22px;border:1px solid var(--border);border-radius:10px;box-shadow:0 12px 60px #25354a35;color:var(--ink)}dialog::backdrop{background:#23324865}dialog h2{overflow-wrap:anywhere}dialog p{overflow-wrap:anywhere}dialog .close{float:right}dialog .label{font-weight:600;color:var(--muted);font-size:12px;margin:16px 0 4px}dialog .value{font-weight:600;overflow-wrap:anywhere}dialog p[dir=rtl]{text-align:right;font-family:Tahoma,'Segoe UI',Arial,sans-serif;line-height:1.9}
@media(max-width:700px){body{padding:12px}h1{font-size:21px}.panel{padding:9px}.metric{flex-basis:125px}}
</style>
'@
$script=@'
<script>
"use strict";
const byId=id=>document.getElementById(id);
function bytesFromBase64(id){return Uint8Array.from(atob(byId(id).textContent.trim()),c=>c.charCodeAt(0))}
const data=JSON.parse(new TextDecoder("utf-8").decode(bytesFromBase64("summary-data")));
const networkData=JSON.parse(new TextDecoder("utf-8").decode(bytesFromBase64("network-data")));
const extendedData=JSON.parse(new TextDecoder("utf-8").decode(bytesFromBase64("extended-data")));
const rows=Array.isArray(data)?data:[data];
// Every exported summary field has a human-readable label, explanation and action.
const fields={
Target:["Server","Target name supplied to the audit.","Confirm it is an authorized and current computer object."],
Overall:["Overall","Prioritized audit roll-up. Other columns and findings can still require attention.","Open the status help and investigate independent patch, restart, coverage and finding results."],
ComputerName:["Computer name","Host-reported Windows computer name.","Compare to the target if DNS or identity is unexpected."],
IPAddress:["IPv4 address","IPv4 addresses reported by IP-enabled target adapters, excluding loopback and unspecified addresses.","Verify the correct management/service interface; multiple addresses can be normal. Blank is not a DNS or connectivity verdict."],
IPv6Address:["IPv6 address","IPv6 addresses reported by IP-enabled target adapters, including link-local addresses but excluding loopback and unspecified addresses.","Check the intended interface and scope if IPv6 is used; protect this inventory."],
IPInventoryStatus:["IP inventory","Coverage of target-local network adapter address collection.","If unavailable, verify local CIM access. A remote-failed host has no verified address inventory."],
ScanTimeLocal:["Scan time","Target-local time at collection, to the minute.","Check report freshness and target time zone."],
TimeZone:["Time zone","Windows time-zone ID on the target; AD has no single time-zone setting.","Verify that domain servers use the expected local time zone."],
TimeZoneOffset:["UTC offset at scan","Target offset at collection, not necessarily at historical installation time.","Use the raw UTC timestamps for cross-time-zone ordering."],
ScanTimeUtc:["Scan UTC (raw)","Full machine-readable collection timestamp in UTC.","Use for integration or comparison across time zones."],
BaselineDate:["Baseline date","Date of the embedded CVE criteria.","Check vendor guidance and update the baseline when new fixes are released."],
OS:["Operating system","Windows product caption.","Verify supported lifecycle, edition and servicing channel."],
Edition:["Edition","Windows EditionID.","Confirm that the baseline matches the edition and servicing channel."],
Build:["Build","Observed Windows build and update build revision.","Compare with RequiredBuild and the official applicable servicing branch."],
RequiredBuild:["Required build","Minimum embedded Windows build for this baseline.","If below the requirement, validate applicability and install approved updates."],
IIS:["IIS","IIS installation or feature detection.","If unknown, verify IIS role and permissions. If not installed, IIS-specific results may not apply."],
Framework:[".NET","Installed .NET Framework runtime family inferred from Release.","Compare with supported runtime versions and verify the servicing branch."],
Release:[".NET release","Registry Release value for installed .NET Framework 4.x.","Use Microsoft release-key documentation to identify the installed runtime."],
DotNetVersion:[".NET version","Version string from the Framework registry.","Review alongside Release and System.Web file evidence."],
SystemWeb64:["System.Web x64","64-bit Framework System.Web.dll backing file version.","Compare with the relevant minimum in Files.csv."],
SystemWeb32:["System.Web x86","32-bit Framework System.Web.dll backing file version.","Compare with the relevant minimum in Files.csv; consider 32-bit pools."],
WindowsKB:["Windows KB","Expected Windows baseline KB.","Validate installed/superseding cumulative updates against vendor guidance."],
WindowsKBEvidence:["Windows KB evidence","QFE or build evidence for the Windows KB.","Review exact servicing branch and any missing evidence."],
WindowsStatus:["Windows patch","Windows baseline assessment.","Investigate missing or unverified patch evidence."],
DotNetKB:[".NET KB","Expected component update for the detected Framework.","Verify installed component and supported servicing branch."],
DotNetKBEvidence:[".NET KB evidence","Evidence of the component KB or file baseline.","Use QFE/CBS/file evidence together; file version alone does not establish a package identity."],
DotNetStatus:[".NET patch",".NET baseline assessment.","Review Files.csv and install applicable approved fixes if below baseline."],
LastBoot:["Last boot","Target-local last boot time, to the minute.","Compare with installation chronology; restart under change control if required."],
LastBootUtc:["Last boot UTC (raw)","Full UTC boot timestamp for machine processing.","Use for precise ordering across time zones."],
PendingReboot:["Pending reboot","Compatibility roll-up: true means positive or review evidence; false requires complete general probes; blank means unknown.","Review independent security chronology, general flags and worker status before scheduling any restart."],
RestartStatus:["Restart roll-up","Legacy restart/chronology assessment.","Read the separate security, general and worker fields for the reason."],
SecurityPatchRestartStatus:["Patch restart","Ordering of baseline installation evidence versus last boot.","If restart is required, review applicability and schedule approved downtime. Unverified chronology needs more evidence."],
GeneralRebootStatus:["General reboot","Whether any available general registry/WUA reboot indicators are positive.","Review RebootEvidence; negative observations do not imply complete coverage."],
WorkerRestartStatus:["IIS worker restart","Whether an observed IIS worker predates available patch evidence.","Verify old workers and use approved recycle/restart if needed. No older worker observed is not a memory-integrity check."],
WuaRebootStatus:["WUA reboot","Final WUA reboot flag from direct COM or optional local task.","If unavailable remotely, use local execution or approved -LocalWuaCollector. Do not weaken DCOM/UAC."],
WuaRebootSource:["WUA method","Collection method used for the final WUA reboot flag.","If a local task was used, review LocalWuaCleanup."],
WuaDirectStatus:["WUA direct attempt","Initial direct COM result, retained separately from the final probe.","If final local probe succeeds, remote access denied is informational only."],
WuaDirectError:["WUA direct error","Diagnostic from the initial direct attempt.","Compare with final WuaRebootStatus; no permissions change is required for expected WinRM restrictions."],
LocalWuaCleanup:["Task cleanup","Cleanup result of the optional local WUA task.","If failed or interrupted, inspect the named task on the target and remove it only after verification."],
RebootEvidenceCoverage:["Reboot coverage","Coverage of four registry indicators plus direct/fallback WUA reboot flag.","Partial or unavailable coverage requires additional evidence, not an automatic restart."],
CBSRebootPending:["CBS reboot flag","CBS RebootPending registry indicator.","If true, verify servicing state and plan approved restart."],
WindowsUpdateRebootRequired:["WU registry flag","Windows Update RebootRequired registry indicator.","If true, verify pending updates and schedule restart under change control."],
PendingFileRenameOperations:["Pending file rename","Session Manager pending-file rename indicator; can be unrelated to security patches.","Inspect pending file operations and their owning software before restarting."],
CBSPackagesPending:["CBS packages pending","CBS PackagesPending registry indicator.","Review pending servicing packages and planned maintenance."],
WindowsPatchInstalledAt:["Windows installed","Target-local Windows baseline installation date/time; date only if exact evidence is absent.","Compare with LastBoot and WindowsPatchTimePrecision."],
DotNetPatchInstalledAt:[".NET installed","Target-local component installation date/time; date only if exact evidence is absent.","Compare with LastBoot and DotNetPatchTimePrecision."],
WindowsPatchInstalledAtUtc:["Windows install UTC (raw)","Full UTC time for exact Windows evidence only.","Use for machine integration; blank is not a date-only midnight."],
DotNetPatchInstalledAtUtc:[".NET install UTC (raw)","Full UTC time for exact .NET evidence only.","Use for machine integration; blank is not a date-only midnight."],
DotNetParentKB:[".NET parent KB","Offering KB associated with the component baseline.","An offering event alone cannot establish component installation."],
DotNetComponentKB:[".NET component KB","Framework-specific component KB in the baseline.","Verify QFE or installed CBS package before relying on parent chronology."],
WindowsPatchTimePrecision:["Windows time precision","Exact, calendar date only, or unknown.","Do not infer time-of-day from date-only evidence."],
DotNetPatchTimePrecision:[".NET time precision","Exact, calendar date only, or unknown.","Do not infer time-of-day from date-only evidence."],
InstallEvidenceSource:["Install sources","Sources used for Windows and .NET chronology.","Review matched KB, source and precision in InstallEvidence."],
WuaHistoryStatus:["WUA history","Coverage of WUA installation history query.","Review errors or caps; consult both event logs and CBS independently."],
SystemEventStatus:["System events","Coverage of WindowsUpdateClient ID 19 in System.","NO_EVENTS is distinct from access denied; review other sources."],
OperationalEventStatus:["Operational events","Coverage of WindowsUpdateClient Operational event ID 19.","NO_EVENTS can occur even when the channel is enabled."],
CBSInventoryStatus:["CBS inventory","Installed Windows package collection status.","If unavailable, consult QFE and event history; absence is inconclusive."],
InstallEvidence:["Installation evidence","Matched component/parent KB, source, timestamp and precision.","Compare with vendor and servicing branch evidence."],
RebootEvidence:["Restart evidence","Positive and review-only indicators behind the legacy restart roll-up.","Read each reason before deciding whether restart or recycle is needed."],
UpdateAssessment:["Update assessment","Result of configured-source online update assessment.","Review missing updates and verify WSUS product/approval coverage."],
CVE142748:["142748","CVE-2026-142748 (.NET/ASP.NET) dated baseline.","Validate relevant Framework file/package evidence; apply vendor fixes when missing."],
CVE105519:["105519","CVE-2026-105519 (IIS) dated Windows baseline.","Check Windows build and applicable cumulative update."],
CVE145705:["145705","CVE-2026-145705 (HTTP.sys) dated baseline.","Check applicable Windows branch and cumulative fix."],
Net35:[".NET 3.5","NetFx3 feature installation state.","If installed, verify its own file/package baseline."],
Net35Status:[".NET 3.5 patch","Assessment of applicable .NET 2.0/3.5 files.","If unknown or missing, verify feature and servicing evidence."],
FileStatus:["File baseline","Observed System.Web file-version baseline assessment.","Inspect Files.csv; do not rely on one architecture alone."],
WorkerStatus:["Worker scan","Coverage of IIS process/module observation.","Check Workers.csv; no active workers cannot demonstrate loaded versions."],
ConfigStatus:["IIS config","Coverage of IIS configuration reads, not proof of safe settings.","Review Apps.csv and Findings.csv even if SUCCESS."],
HuntStatus:["Threat hunt","Coverage of optional bounded incident triage.","Review Findings.csv; use EDR and incident response if suspicious."],
FindingsCount:["Findings","Number of informational, review and high findings.","Inspect Findings.csv; this is not a vulnerability count."],
HighFindingsCount:["High findings","Number of findings tagged High, irrespective of Overall.","Prioritize these findings; review the actual evidence before action."],
UpdateSource:["Update source","Configured WUA source selection.","Verify WSUS or Microsoft Update scope and approvals."],
WSUS:["WSUS","Configured WSUS endpoint if present.","Check approved server/product configuration; treat endpoint as sensitive."],
ScanStatus:["Update scan","Coverage/result of online WUA search.","If not run, remove -FastOnly; if failed, verify local WUA and configured source."],
MissingSecurity:["Missing security","Count of offered security/critical updates; blank if search did not succeed.","Review MissingUpdates.csv and approved remediation plan; zero is source-limited."],
MissingSoftware:["Missing software","Count of offered software updates.","Review applicability and approved deployment."],
HiddenSecurity:["Hidden security","Count of offered security/critical updates marked hidden.","Review why each was hidden and whether it should be approved."],
Notes:["Notes","Diagnostics and collection limitations.","Read for affected checks, then retry only those checks if needed."]
};
const defaults=["Target","IPAddress","Overall","Build","CVE142748","CVE105519","CVE145705","SecurityPatchRestartStatus","GeneralRebootStatus","RebootEvidenceCoverage","ScanStatus","MissingSecurity","HighFindingsCount"];
const keys=rows.length?[...new Set(rows.flatMap(r=>Object.keys(r)))]:["Target","Overall"];
const order=[...defaults.filter(k=>keys.includes(k)),...keys.filter(k=>!defaults.includes(k))];
const visible=new Set(defaults.filter(k=>keys.includes(k)));
const statusHelp={
NO_ADDRESSES:["No non-loopback, non-unspecified IP addresses were returned by the adapter query.","Verify adapter configuration locally; do not infer connectivity from this alone.","warn"],
PASS:["Baseline evidence meets the applicable embedded threshold.","Keep current, verify vendor applicability and review other findings.","good"],
PASS_HOTPATCH:["Windows Hotpatch baseline evidence accepted.","Review Hotpatch-specific chronology and current servicing guidance.","good"],
PASS_CUMULATIVE:["Applicable cumulative Windows baseline meets the threshold.","Check the servicing branch and other independent evidence.","good"],
BASELINE_PASS_ONLY:["Baseline checks passed; online update search was not run.","Run without -FastOnly for configured-source update search; review reboot coverage.","good"],
PASS_CONFIGURED_SOURCE:["Baseline checks passed and configured source reported no remaining security updates.","Confirm WSUS scope, approvals, other findings and incident evidence.","good"],
UPDATE_REQUIRED:["Missing baseline or offered security updates detected.","Review CVE and MissingUpdates evidence; install approved applicable fixes, then rescan.","bad"],
REBOOT_REVIEW:["One or more restart, same-day or worker chronology indicators exist.","Read RebootEvidence; plan an approved restart or recycle only if needed.","warn"],
INVESTIGATE:["High-severity threat triage evidence was detected.","Escalate to incident response and preserve evidence; do not assume confirmed compromise.","bad"],
REVIEW:["One or more checks need clarification or have incomplete evidence.","Review findings, source-specific statuses and applicable vendor guidance.","warn"],
REMOTE_FAILED:["No usable remote result was collected.","Verify DNS, WinRM, firewall and permissions without weakening security; retry or run locally.","bad"],
AUDIT_ERROR:["The collector encountered an error.","Review Notes and retry affected target; do not treat as passed.","bad"],
SCAN_INCOMPLETE:["Online update search did not complete successfully.","Check WUA/WSUS and run locally if necessary.","warn"],
MISSING:["Required baseline evidence is below the threshold or a required update is offered.","Validate applicability; deploy approved fix and rescan.","bad"],
BELOW_BASELINE:["Observed file version is below the embedded minimum.","Verify file branch and apply approved servicing update.","bad"],
NOT_VERIFIED:["Available evidence cannot establish the expected baseline.","Inspect exact OS/Framework branch and package/file evidence.","warn"],
UNKNOWN:["No reliable conclusion available for this field.","Check source coverage or update the baseline; do not assume safe.","warn"],
NOT_LISTED_REVIEW:["This product is not listed in the embedded applicability matrix.","Verify official vendor applicability; do not assume PASS.","warn"],
REVIEW_HOTPATCH:["Hotpatch branch needs independent verification.","Verify applicable Hotpatch packages and servicing history.","warn"],
HOTPATCH_REVIEW:["Standard restart chronology is not sufficient for Hotpatch.","Check Hotpatch-specific vendor guidance and maintenance history.","warn"],
VERIFIED:["Exact baseline installation evidence precedes the observed boot.","Review general reboot and worker status separately.","good"],
DATE_ONLY_BEFORE_BOOT:["Baseline installation calendar date precedes boot date; exact time unavailable.","Use exact event/history evidence if needed; review other restart indicators.","warn"],
SAME_DAY_UNVERIFIED:["Install and boot share a date without reliable time ordering.","Retrieve exact event/CBS/history evidence before deciding on restart.","warn"],
RESTART_REQUIRED:["Observed baseline installation evidence follows the last boot.","Verify the servicing requirements and schedule approved restart.","bad"],
BASELINE_KB_CHRONOLOGY_OK:["Baseline chronology is acceptable with available evidence.","Review independent restart coverage and workers.","good"],
PENDING_OR_REVIEW:["Positive or review-only restart evidence exists.","Read RebootEvidence; do not assume every indicator requires restart.","warn"],
INDICATORS_FOUND:["At least one general reboot indicator is positive.","Review the evidence and schedule maintenance as appropriate.","warn"],
NO_INDICATORS_FOUND:["No positive indicator was found among available checks.","Check RebootEvidenceCoverage before concluding no reboot is needed.","good"],
NO_OLDER_WORKER_OBSERVED:["No observed worker started before available patch evidence.","Review module/worker coverage; this is not proof of memory integrity.","good"],
NO_ACTIVE_WORKERS:["No IIS worker was running during collection.","Inspect or recheck active applications under normal operation.","neutral"],
REQUIRED:["WUA directly reported a pending restart.","Schedule approved reboot after verifying the maintenance context.","warn"],
NOT_REQUIRED:["WUA directly reported no reboot requirement.","Review registry, chronology and worker evidence separately.","good"],
UNAVAILABLE_REMOTE:["Direct WUA reboot interface rejected the WinRM session (commonly 0x80070005).","Use approved -LocalWuaCollector or local elevated PowerShell. Do not modify DCOM/UAC/firewall solely for this.","warn"],
ACCESS_DENIED:["A collection source denied access.","Verify authorized access; use local execution when remote APIs are restricted.","warn"],
ERROR:["The requested check failed.","Inspect Notes and method-specific diagnostics; retry on an authorized host.","bad"],
TIMEOUT:["A bounded probe did not finish in time.","Check the target/task state, cleanup and retry with approved settings.","warn"],
COMPLETE:["All defined general reboot probes returned a known result.","Review their values; complete is not a statement of overall security.","good"],
PARTIAL:["Some evidence is missing or incomplete.","Review source statuses, Notes and findings; collect missing evidence if relevant.","warn"],
UNAVAILABLE:["This source could not be collected.","Check source availability and use other independent evidence.","warn"],
UNVERIFIED:["Evidence is insufficient to verify this condition.","Collect missing timestamps, settings or runtime evidence.","warn"],
SUCCESS:["The collection operation succeeded.","Review the actual values and findings; success does not establish safe configuration.","neutral"],
FAILED:["Collection or cleanup failed.","Review Notes; retry or inspect the affected resource under change control.","bad"],
CAPPED:["Collection reached the configured event/history limit.","Query older or targeted records if evidence is missing.","warn"],
NO_EVENTS:["No matching records were returned.","This is not evidence that updates are missing; check other sources.","neutral"],
DISABLED:["Event channel is disabled.","Use available sources; enable logging only through approved policy if necessary.","warn"],
NOT_RUN:["Optional or online check was not executed.","Run explicitly if this coverage is needed.","neutral"],
NOT_CHECKED:["Check did not run or was not needed for this execution.","Review applicability and request the relevant collection if needed.","neutral"],
NOT_APPLICABLE:["This specific check does not apply to the observed host.","Verify the applicability if the host inventory is unexpected.","neutral"],
NOT_INSTALLED:["Feature or role was not detected as installed.","Verify inventory if the service is expected.","neutral"],
INSTALLED:["Feature or role was detected as installed.","Review applicable patch and configuration assessments.","neutral"],
NOT_OBSERVED:["Expected runtime evidence was not observed.","Retry with a relevant worker or inspect locally.","warn"],
NOT_REQUESTED:["Optional task was not requested.","No task cleanup action is needed.","neutral"],
NOT_NEEDED:["Optional task was requested but direct collection already sufficed, or execution was local.","No task cleanup action is needed.","neutral"],
NOT_CREATED:["Task was not successfully registered.","Check task error/permissions; do not weaken security policy.","warn"],
REMOVED:["Temporary local WUA task was removed successfully.","No further cleanup indicated.","good"],
PENDING:["Temporary task cleanup is not confirmed.","Inspect the target for orphan tasks before manual cleanup.","warn"],
EXACT:["An exact timestamp was available (display is truncated to minutes).","Use optional raw UTC for precise comparisons.","neutral"],
DATE_ONLY:["Only a calendar date was available.","Do not infer a time or compare same-day ordering without exact evidence.","warn"],
SECURITY_UPDATES_OFFERED:["Configured source offers security or critical updates.","Review and deploy approved applicable updates.","bad"],
OTHER_UPDATES_OFFERED:["Configured source offers other software updates.","Assess applicability and change-control requirements.","neutral"],
NO_UPDATES_OFFERED_BY_CONFIGURED_SOURCE:["No software updates were returned by the configured source.","Verify update source, product scope, approval and synchronization.","good"],
WINRM_COM:["Direct COM in a remote session.","Expected remote restrictions can be handled without relaxing security.","neutral"],
LOCAL_COM:["Direct COM on the target.","Inspect local WUA if access fails.","neutral"],
LOCAL_SYSTEM_TASK:["Opt-in local SYSTEM task returned the reboot probe result.","Verify final status and cleanup; this is not full WUA search.","neutral"],
QFE:["Installed hotfix inventory matched the KB.","Confirm branch and exact installation time if needed.","neutral"],
BUILD:["Windows build met the baseline.","Confirm correct branch and supersedence.","neutral"],
CBS_INSTALLED:["Installed CBS package identity matched the KB.","Verify package applicability and chronology.","neutral"],
OLDER:["Runtime family is older than recognized supported families.","Check Microsoft lifecycle and plan approved upgrade.","warn"]
};
const fieldsFa={
 "Target": [
  "نام یا نشانی سروری که برای بررسی انتخاب شده است.",
  "مطمئن شوید این سرور در فهرست تجهیزات سازمان قرار دارد و مجوز بررسی آن را دارید."
 ],
 "Overall": [
  "نتیجه کلی بررسی سرور است. این ستون مهم‌ترین مشکل شناسایی‌شده را نشان می‌دهد، اما ممکن است مشکلات دیگری نیز وجود داشته باشند.",
  "روی علامت سؤال کنار وضعیت کلی کلیک کنید و سپس ستون‌های مربوط به وصله‌ها، راه‌اندازی مجدد و یافته‌های امنیتی را بررسی کنید."
 ],
 "ComputerName": [
  "نام واقعی رایانه که از خود ویندوز خوانده شده است.",
  "اگر با نام سرور مورد انتظار تفاوت دارد، صحت نام و تنظیمات DNS را بررسی کنید."
 ],
 "IPAddress": [
  "آدرس‌های IPv4 تنظیم‌شده روی کارت‌های شبکه خود سرور است. آدرس‌های داخلی Loopback و آدرس نامشخص در این فهرست نمی‌آیند.",
  "آدرس مربوط به شبکه مدیریتی یا سرویس موردنظر را مشخص کنید. وجود چند آدرس طبیعی است. اگر این ستون خالی است، وضعیت IP inventory را بررسی کنید."
 ],
 "IPv6Address": [
  "آدرس‌های IPv6 کارت‌های شبکه سرور، از جمله آدرس‌های محلی Link-local است. آدرس‌های Loopback و نامشخص در فهرست نمی‌آیند.",
  "در صورت استفاده از IPv6، آدرس و کارت شبکه مربوط را بررسی کنید. این اطلاعات را خارج از سازمان منتشر نکنید."
 ],
 "IPInventoryStatus": [
  "نشان می‌دهد آیا ابزار توانسته آدرس‌های شبکه را از خود سرور دریافت کند یا خیر.",
  "در صورت ناموفق بودن، دسترسی به CIM را روی سرور بررسی کنید. برای سروری که پاسخ نداده است، نمی‌توان آدرس IP را تأیید کرد."
 ],
 "ScanTimeLocal": [
  "زمان انجام بررسی بر اساس ساعت محلی سرور، با دقت نمایش دقیقه است.",
  "مطمئن شوید گزارش مربوط به بررسی اخیر است و ساعت سرور درست تنظیم شده است."
 ],
 "TimeZone": [
  "منطقه زمانی تنظیم‌شده در ویندوز سرور است. عضویت در دامین به‌خودی‌خود منطقه زمانی مشترکی تعیین نمی‌کند.",
  "بررسی کنید ساعت و منطقه زمانی سرورهای سازمان مطابق تنظیمات مورد انتظار باشند."
 ],
 "TimeZoneOffset": [
  "اختلاف ساعت محلی سرور با UTC هنگام بررسی است. این اختلاف ممکن است در تاریخ نصب وصله‌ها متفاوت بوده باشد.",
  "برای مقایسه دقیق زمان رویدادهای سرورهایی با مناطق زمانی متفاوت، از ستون‌های UTC استفاده کنید."
 ],
 "ScanTimeUtc": [
  "زمان دقیق انجام بررسی بر اساس ساعت جهانی UTC است.",
  "برای مقایسه ماشینی گزارش‌ها یا مرتب‌کردن رویدادهای سرورهای مناطق زمانی مختلف از این مقدار استفاده کنید."
 ],
 "BaselineDate": [
  "تاریخی است که معیارهای تشخیص سه آسیب‌پذیری در ابزار برای آن تنظیم شده‌اند.",
  "اگر پس از این تاریخ وصله یا هشدار جدیدی منتشر شده است، مستندات مایکروسافت و نسخه جدید ابزار را بررسی کنید."
 ],
 "OS": [
  "نام و نوع سیستم‌عامل نصب‌شده روی سرور است.",
  "بررسی کنید نسخه ویندوز همچنان تحت پشتیبانی مایکروسافت باشد و وصله مناسب همان محصول را دریافت کند."
 ],
 "Edition": [
  "ویرایش دقیق ویندوز، مانند Standard یا Datacenter است.",
  "هنگام بررسی وصله‌ها، از تطابق آن‌ها با ویرایش و نوع به‌روزرسانی ویندوز مطمئن شوید."
 ],
 "Build": [
  "شماره ساخت ویندوز به همراه شماره بازبینی آن پس از نصب به‌روزرسانی‌ها است.",
  "این مقدار را با RequiredBuild و مستندات رسمی مربوط به همان نسخه ویندوز مقایسه کنید."
 ],
 "RequiredBuild": [
  "حداقل شماره ساختی است که ابزار برای تأیید وصله‌های ویندوز در نظر گرفته است.",
  "اگر Build سرور پایین‌تر است، ابتدا مطمئن شوید معیار مربوط به همین نسخه ویندوز است؛ سپس وصله مناسب را پس از تأیید سازمان نصب کنید."
 ],
 "IIS": [
  "مشخص می‌کند آیا نصب نقش وب‌سرور IIS روی این سرور شناسایی شده است یا خیر.",
  "اگر نتیجه نامشخص است، نقش IIS و دسترسی ابزار را بررسی کنید. اگر IIS نصب نیست، برخی بررسی‌های اختصاصی آن برای این سرور کاربرد ندارند."
 ],
 "Framework": [
  "خانواده نسخه واقعی .NET Framework نصب‌شده روی سرور است که از مقدار Release رجیستری به دست می‌آید.",
  "نسخه نصب‌شده را با نسخه‌های تحت پشتیبانی مایکروسافت مقایسه کنید و وصله متناسب با آن را بررسی کنید."
 ],
 "Release": [
  "عدد ثبت‌شده در رجیستری ویندوز برای شناسایی نسخه نصب‌شده .NET Framework 4.x است.",
  "برای تشخیص دقیق نسخه نصب‌شده، این عدد را با جدول رسمی Release مایکروسافت مقایسه کنید."
 ],
 "DotNetVersion": [
  "رشته نسخه .NET Framework ثبت‌شده در رجیستری است.",
  "برای اطمینان از نسخه واقعی و وضعیت وصله، مقدار Release و نسخه فایل System.Web را نیز بررسی کنید."
 ],
 "SystemWeb64": [
  "نسخه فایل System.Web.dll روی دیسک در مسیر ۶۴ بیتی .NET Framework است.",
  "این نسخه را با حداقل نسخه امن مربوط در Files.csv مقایسه کنید."
 ],
 "SystemWeb32": [
  "نسخه فایل System.Web.dll روی دیسک در مسیر ۳۲ بیتی .NET Framework است.",
  "آن را با حداقل نسخه لازم در Files.csv مقایسه کنید. اگر App Poolهای ۳۲ بیتی دارید، بررسی این نسخه اهمیت ویژه‌ای دارد."
 ],
 "WindowsKB": [
  "شماره KB وصله ویندوز است که ابزار برای بررسی آسیب‌پذیری‌های موردنظر انتظار دارد.",
  "بررسی کنید این وصله یا یک به‌روزرسانی تجمعی جدیدتر که جایگزین آن شده، برای همان نسخه ویندوز نصب شده باشد."
 ],
 "WindowsKBEvidence": [
  "نشان می‌دهد ابزار از چه طریقی، مانند فهرست وصله‌های نصب‌شده یا شماره Build، وضعیت KB ویندوز را بررسی کرده است.",
  "اگر شواهد کافی نیست، نسخه ویندوز و وصله‌های نصب‌شده یا جایگزین آن را با مستندات مایکروسافت تطبیق دهید."
 ],
 "WindowsStatus": [
  "نتیجه بررسی وصله‌های ویندوز در برابر معیارهای امنیتی فعلی ابزار است.",
  "اگر نتیجه MISSING یا نامشخص است، شماره Build، KB موردنیاز و وصله‌های جایگزین را بررسی کنید."
 ],
 "DotNetKB": [
  "شماره KB بسته به‌روزرسانی مخصوص نسخه .NET Framework نصب‌شده روی سرور است.",
  "بررسی کنید بسته مناسب همین نسخه Framework نصب شده باشد."
 ],
 "DotNetKBEvidence": [
  "مدرکی است که ابزار برای بررسی نصب وصله .NET به دست آورده؛ مانند فهرست وصله‌ها، بسته‌های CBS یا نسخه فایل.",
  "این منابع را در کنار هم بررسی کنید. نسخه فایل به‌تنهایی شماره دقیق بسته نصب‌شده را ثابت نمی‌کند."
 ],
 "DotNetStatus": [
  "نتیجه بررسی وصله امنیتی .NET Framework بر اساس معیارهای فعلی ابزار است.",
  "نسخه فایل‌های گزارش‌شده در Files.csv را بررسی کنید. اگر پایین‌تر از حد لازم هستند، وصله مناسب و مجاز را نصب کنید."
 ],
 "LastBoot": [
  "تاریخ و ساعت محلی آخرین راه‌اندازی سرور است.",
  "این زمان را با زمان نصب وصله‌ها مقایسه کنید. اگر پس از نصب وصله راه‌اندازی مجدد لازم بوده ولی انجام نشده است، زمان مناسب را با مسئول سرویس هماهنگ کنید."
 ],
 "LastBootUtc": [
  "زمان دقیق آخرین راه‌اندازی سرور بر اساس UTC است.",
  "برای مقایسه دقیق با رویدادها و زمان نصب وصله‌ها در سرورهای مناطق زمانی مختلف از این مقدار استفاده کنید."
 ],
 "PendingReboot": [
  "جمع‌بندی بررسی‌های راه‌اندازی مجدد است. True یعنی نشانه‌ای از نیاز به راه‌اندازی مجدد یا بررسی بیشتر وجود دارد؛ False یعنی بررسی‌های عمومی کامل بوده و نشانه‌ای ثبت نشده است. مقدار خالی یعنی اطلاعات کافی نداریم.",
  "قبل از تصمیم برای راه‌اندازی مجدد، ستون‌های Patch restart، General reboot و IIS worker restart را جداگانه بررسی کنید."
 ],
 "RestartStatus": [
  "نتیجه خلاصه بررسی زمان نصب وصله‌ها و نشانه‌های نیاز به راه‌اندازی مجدد است که برای سازگاری با گزارش‌های قبلی نگه داشته شده است.",
  "برای یافتن علت دقیق، وضعیت راه‌اندازی پس از نصب وصله، وضعیت عمومی سرور و پردازش‌های IIS را جداگانه بررسی کنید."
 ],
 "SecurityPatchRestartStatus": [
  "مشخص می‌کند آیا سرور پس از نصب وصله‌های امنیتی مورد بررسی، دوباره راه‌اندازی شده است یا خیر.",
  "اگر وصله بعد از آخرین راه‌اندازی نصب شده، نیاز به Restart را تأیید و زمان مناسب را هماهنگ کنید. اگر زمان نصب مشخص نیست، ابتدا آن را از تاریخچه آپدیت یا رویدادهای ویندوز به دست آورید."
 ],
 "GeneralRebootStatus": [
  "نشان می‌دهد آیا ویندوز یا سرویس به‌روزرسانی آن نشانه‌ای از نیاز به راه‌اندازی مجدد گزارش کرده است؛ حتی اگر این نیاز ربطی به سه وصله امنیتی نداشته باشد.",
  "دلیل را در RebootEvidence ببینید. اگر نشانه‌ای پیدا نشده ولی Reboot coverage ناقص است، هنوز نمی‌توان عدم نیاز به Restart را قطعی دانست."
 ],
 "WorkerRestartStatus": [
  "بررسی می‌کند آیا پردازش‌های فعال IIS پیش از نصب وصله‌های امنیتی شروع به کار کرده‌اند و ممکن است همچنان از نسخه قبلی استفاده کنند.",
  "پردازش و App Pool مربوط را شناسایی کنید و در صورت نیاز با هماهنگی Recycle یا Restart انجام دهید. نبود پردازش قدیمی، سلامت محتوای حافظه را اثبات نمی‌کند."
 ],
 "WuaRebootStatus": [
  "نتیجه نهایی پرس‌وجو از Windows Update Agent درباره نیاز به راه‌اندازی مجدد است؛ چه به‌صورت مستقیم و چه از طریق Task محلی اختیاری.",
  "اگر نتیجه از راه دور در دسترس نیست، اسکریپت را روی خود سرور اجرا کنید یا در صورت داشتن مجوز از LocalWuaCollector استفاده کنید. تنظیمات امنیتی DCOM یا UAC را تضعیف نکنید."
 ],
 "WuaRebootSource": [
  "روشی را نشان می‌دهد که ابزار با آن نتیجه نهایی نیاز به Restart را از WUA دریافت کرده است.",
  "اگر از Task محلی استفاده شده، ستون LocalWuaCleanup را بررسی کنید تا از حذف Task مطمئن شوید."
 ],
 "WuaDirectStatus": [
  "نتیجه نخستین تلاش برای خواندن وضعیت Restart از WUA است؛ حتی اگر روش جایگزین بعداً موفق شده باشد.",
  "اگر نتیجه نهایی WuaRebootStatus موفق است، خطای دسترسی اولیه از راه دور فقط برای عیب‌یابی ثبت شده و به اقدام جداگانه نیاز ندارد."
 ],
 "WuaDirectError": [
  "متن خطایی است که هنگام نخستین تلاش برای ارتباط مستقیم با WUA ثبت شده است.",
  "آن را با نتیجه نهایی مقایسه کنید. خطای معمول دسترسی در WinRM به‌تنهایی دلیل تغییر مجوزهای امنیتی سرور نیست."
 ],
 "LocalWuaCleanup": [
  "نشان می‌دهد آیا Task موقتی که برای خواندن وضعیت Restart ایجاد شده بود، پس از پایان کار حذف شده است یا خیر.",
  "اگر حذف ناموفق بوده یا اجرای اسکریپت قطع شده است، Task مشخص‌شده را روی سرور بررسی کنید و پس از اطمینان از اینکه متعلق به همین ابزار است، آن را حذف کنید."
 ],
 "RebootEvidenceCoverage": [
  "مشخص می‌کند چه مقدار از بررسی‌های عمومی نیاز به راه‌اندازی مجدد انجام شده است: چهار نشانه رجیستری و نتیجه WUA.",
  "اگر وضعیت PARTIAL یا UNAVAILABLE است، بررسی‌های انجام‌نشده را مشخص و در صورت نیاز تکمیل کنید. ناقص بودن اطلاعات به‌تنهایی دلیل Restart نیست."
 ],
 "CBSRebootPending": [
  "نشان می‌دهد آیا بخش مدیریت اجزای ویندوز (CBS) در رجیستری درخواست راه‌اندازی مجدد ثبت کرده است.",
  "اگر True است، وضعیت نصب بسته‌های ویندوز را بررسی کنید و در صورت تأیید نیاز، Restart را هماهنگ کنید."
 ],
 "WindowsUpdateRebootRequired": [
  "نشان می‌دهد آیا Windows Update در رجیستری درخواست راه‌اندازی مجدد ثبت کرده است.",
  "اگر True است، آپدیت‌های در انتظار تکمیل را بررسی کنید و زمان Restart را با مسئول سرویس هماهنگ کنید."
 ],
 "PendingFileRenameOperations": [
  "نشان می‌دهد آیا ویندوز برای جابه‌جایی، تغییر نام یا حذف فایل‌ها در راه‌اندازی بعدی عملیاتی در انتظار دارد. ممکن است این عملیات به وصله امنیتی مربوط نباشد.",
  "پیش از Restart، فایل‌ها و نرم‌افزاری را که این درخواست را ثبت کرده بررسی کنید."
 ],
 "CBSPackagesPending": [
  "نشان می‌دهد آیا بسته‌هایی از اجزای ویندوز در CBS در انتظار تکمیل هستند.",
  "وضعیت نصب بسته‌ها را بررسی کنید و در صورت نیاز عملیات نگهداری را هماهنگ کنید."
 ],
 "WindowsPatchInstalledAt": [
  "تاریخ و ساعت محلی نصب وصله ویندوز موردنظر است. اگر ساعت دقیق قابل تشخیص نباشد، فقط تاریخ نمایش داده می‌شود.",
  "این مقدار را با LastBoot مقایسه کنید و از ستون WindowsPatchTimePrecision برای تشخیص دقت زمان استفاده کنید."
 ],
 "DotNetPatchInstalledAt": [
  "تاریخ و ساعت محلی نصب وصله .NET Framework موردنظر است. اگر ساعت دقیق در دسترس نباشد، فقط تاریخ نمایش داده می‌شود.",
  "این مقدار را با LastBoot و وضعیت دقت زمان در DotNetPatchTimePrecision مقایسه کنید."
 ],
 "WindowsPatchInstalledAtUtc": [
  "زمان دقیق نصب وصله ویندوز بر اساس UTC است؛ فقط زمانی مقدار دارد که ساعت دقیق نصب معلوم باشد.",
  "برای پردازش ماشینی و مقایسه دقیق زمان استفاده کنید. خالی بودن آن به معنی نصب وصله در نیمه‌شب نیست."
 ],
 "DotNetPatchInstalledAtUtc": [
  "زمان دقیق نصب وصله .NET بر اساس UTC است؛ فقط زمانی مقدار دارد که ساعت دقیق نصب معلوم باشد.",
  "برای پردازش ماشینی استفاده کنید. اگر فقط تاریخ نصب معلوم باشد، برای این ستون ساعت فرضی در نظر گرفته نمی‌شود."
 ],
 "DotNetParentKB": [
  "شماره KB بسته مادر است که ممکن است چند بسته به‌روزرسانی .NET Framework را در خود داشته باشد.",
  "مشاهده شماره بسته مادر در تاریخچه Windows Update کافی نیست؛ نصب بسته مخصوص نسخه Framework سرور نیز باید تأیید شود."
 ],
 "DotNetComponentKB": [
  "شماره KB بسته مخصوص نسخه .NET Framework نصب‌شده روی سرور است.",
  "قبل از استناد به زمان نصب بسته مادر، وجود بسته اختصاصی را در Get-HotFix یا CBS تأیید کنید."
 ],
 "WindowsPatchTimePrecision": [
  "مشخص می‌کند آیا زمان نصب وصله ویندوز دقیقاً معلوم است، فقط تاریخ آن معلوم است یا اصلاً اطلاعات کافی وجود ندارد.",
  "اگر فقط تاریخ مشخص است، درباره ساعت نصب یا ترتیب نصب و Restart در همان روز حدس نزنید."
 ],
 "DotNetPatchTimePrecision": [
  "مشخص می‌کند آیا زمان نصب وصله .NET دقیقاً معلوم است، فقط تاریخ آن معلوم است یا اطلاعات کافی وجود ندارد.",
  "در صورت نیاز به تعیین ترتیب نصب و راه‌اندازی در یک روز، شواهد زمانی دقیق‌تری پیدا کنید."
 ],
 "InstallEvidenceSource": [
  "منابعی را نشان می‌دهد که ابزار برای تعیین زمان نصب وصله‌های ویندوز و .NET استفاده کرده است.",
  "برای جزئیات شماره KB، منبع و دقت زمان، ستون InstallEvidence را باز کنید."
 ],
 "WuaHistoryStatus": [
  "نشان می‌دهد ابزار تا چه حد توانسته تاریخچه نصب آپدیت‌ها را از Windows Update Agent بخواند.",
  "اگر خطا رخ داده یا تعداد رکوردها به سقف بررسی رسیده، از System Event Log، Operational Log و CBS نیز برای یافتن زمان نصب استفاده کنید."
 ],
 "SystemEventStatus": [
  "نتیجه جست‌وجوی رویدادهای نصب موفق آپدیت (Event ID 19) در System Log ویندوز است.",
  "اگر NO_EVENTS می‌بینید، رویداد مرتبط پیدا نشده است؛ این با خطای دسترسی فرق دارد. تاریخچه WUA و سایر منابع را بررسی کنید."
 ],
 "OperationalEventStatus": [
  "نتیجه جست‌وجوی رویدادهای نصب موفق آپدیت (Event ID 19) در لاگ اختصاصی WindowsUpdateClient/Operational است.",
  "حتی اگر لاگ فعال باشد، ممکن است رویداد موردنظر در آن ثبت نشده باشد. System Log و تاریخچه نصب را هم بررسی کنید."
 ],
 "CBSInventoryStatus": [
  "نشان می‌دهد آیا فهرست بسته‌های نصب‌شده اجزای ویندوز از CBS قابل دریافت بوده است یا خیر.",
  "در صورت ناموفق بودن، فهرست Get-HotFix و تاریخچه رویدادهای نصب را بررسی کنید. نبود اطلاعات به معنی نصب نبودن بسته نیست."
 ],
 "InstallEvidence": [
  "جزئیات مدرک نصب وصله است: شماره KB پیدا شده، منبع اطلاعات، زمان نصب و دقت آن.",
  "این اطلاعات را با شماره بسته صحیح و مستندات رسمی مایکروسافت تطبیق دهید."
 ],
 "RebootEvidence": [
  "دلایل مشخصی را فهرست می‌کند که باعث شده ابزار احتمال نیاز به راه‌اندازی مجدد یا بررسی بیشتر را گزارش کند.",
  "هر دلیل را جداگانه بخوانید؛ ممکن است فقط Recycle یک App Pool لازم باشد یا اصلاً نیاز به راه‌اندازی مجدد نباشد."
 ],
 "UpdateAssessment": [
  "جمع‌بندی جست‌وجوی آنلاین آپدیت‌ها از منبعی است که روی سرور تنظیم شده است.",
  "آپدیت‌های ارائه‌شده را بررسی کنید. اگر WSUS دارید، مطمئن شوید محصولات و وصله‌های موردنیاز همگام‌سازی و تأیید شده‌اند."
 ],
 "CVE142748": [
  "نتیجه بررسی وضعیت وصله مربوط به آسیب‌پذیری CVE-2026-142748 در .NET Framework و ASP.NET است.",
  "در صورت کمبود وصله، بسته مناسب نسخه Framework و نسخه فایل System.Web را بررسی و اصلاح کنید. PASS به‌تنهایی عدم نفوذ را ثابت نمی‌کند."
 ],
 "CVE105519": [
  "نتیجه بررسی وضعیت وصله ویندوز برای آسیب‌پذیری CVE-2026-105519 در IIS است.",
  "شماره Build و آپدیت تجمعی مناسب نسخه ویندوز را بررسی کنید. در صورت کمبود وصله، آن را مطابق فرایند سازمان نصب کنید."
 ],
 "CVE145705": [
  "نتیجه بررسی وضعیت وصله ویندوز برای آسیب‌پذیری CVE-2026-145705 در HTTP.sys است.",
  "نسخه ویندوز و آپدیت تجمعی مناسب آن را بررسی کنید و در صورت نیاز وصله را نصب کنید."
 ],
 "Net35": [
  "مشخص می‌کند آیا قابلیت .NET Framework 3.5 روی سرور نصب شده است یا خیر.",
  "اگر نصب است، وضعیت وصله و نسخه فایل‌های مربوط به آن را نیز بررسی کنید."
 ],
 "Net35Status": [
  "نتیجه بررسی نسخه فایل‌های مربوط به .NET Framework 2.0 و 3.5 است.",
  "اگر وضعیت MISSING یا UNKNOWN است، نصب قابلیت و بسته‌های به‌روزرسانی مربوط به آن را بررسی کنید."
 ],
 "FileStatus": [
  "نتیجه مقایسه نسخه فایل‌های System.Web پیدا شده با حداقل نسخه موردنیاز برای رفع آسیب‌پذیری است.",
  "فایل Files.csv را بررسی کنید؛ تنها بررسی نسخه ۳۲ بیتی یا ۶۴ بیتی برای همه محیط‌ها کافی نیست."
 ],
 "WorkerStatus": [
  "نشان می‌دهد ابزار تا چه حد توانسته پردازش‌های IIS و ماژول‌های آن‌ها را مشاهده کند.",
  "جزئیات را در Workers.csv ببینید. اگر Worker فعالی وجود نداشته، نسخه ماژول‌هایی که در زمان اجرا استفاده می‌شوند تأیید نشده است."
 ],
 "ConfigStatus": [
  "نشان می‌دهد آیا خواندن تنظیمات IIS موفق بوده است یا خیر؛ نه اینکه همه تنظیمات امن هستند.",
  "حتی در وضعیت SUCCESS، فایل‌های Apps.csv و Findings.csv را برای یافتن تنظیمات پرخطر بررسی کنید."
 ],
 "HuntStatus": [
  "نشان می‌دهد بررسی اختیاری و محدود نشانه‌های احتمالی نفوذ تا چه حد انجام شده است.",
  "Findings.csv را مرور کنید. در صورت مشاهده رفتار مشکوک، از ابزارهای امنیتی سازمان و تیم پاسخ به رخداد کمک بگیرید."
 ],
 "FindingsCount": [
  "تعداد کل مواردی است که ابزار برای اطلاع، بازبینی یا رسیدگی با اولویت بالا ثبت کرده است. این عدد تعداد آسیب‌پذیری‌ها نیست.",
  "برای تشخیص اهمیت هر مورد و اقدام لازم، جزئیات Findings.csv را بخوانید."
 ],
 "HighFindingsCount": [
  "تعداد یافته‌هایی است که ابزار با اهمیت بالا (High) علامت‌گذاری کرده است؛ حتی اگر وضعیت کلی سرور چیز دیگری باشد.",
  "این موارد را در اولویت بررسی قرار دهید. ابتدا شواهد را تأیید کنید و سپس اقدام اصلاحی مناسب را انجام دهید."
 ],
 "UpdateSource": [
  "منبعی را نشان می‌دهد که Windows Update Agent برای یافتن آپدیت‌ها از آن استفاده می‌کند.",
  "بررسی کنید منبع موردنظر سازمان، مانند WSUS یا سرویس به‌روزرسانی مایکروسافت، محصولات و وصله‌های لازم را پوشش دهد."
 ],
 "WSUS": [
  "آدرس سرور WSUS تنظیم‌شده روی این رایانه است، در صورتی که چنین تنظیمی وجود داشته باشد.",
  "صحت آدرس، تنظیمات و محصولات تأییدشده در WSUS را بررسی کنید. این آدرس را عمومی نکنید."
 ],
 "ScanStatus": [
  "نشان می‌دهد جست‌وجوی آنلاین آپدیت‌های نصب‌نشده انجام شده و با چه نتیجه‌ای به پایان رسیده است.",
  "اگر NOT_RUN است، برای انجام جست‌وجو پارامتر FastOnly را حذف کنید. اگر ناموفق است، WUA و دسترسی به منبع آپدیت را بررسی کنید."
 ],
 "MissingSecurity": [
  "تعداد آپدیت‌های امنیتی یا بحرانی است که منبع فعلی برای نصب پیشنهاد کرده است. مقدار خالی یعنی جست‌وجوی موفق انجام نشده است.",
  "جزئیات MissingUpdates.csv را بررسی و نصب وصله‌های قابل اعمال را برنامه‌ریزی کنید. صفر بودن این عدد فقط درباره منبع فعلی آپدیت معتبر است."
 ],
 "MissingSoftware": [
  "تعداد آپدیت‌های نرم‌افزاری نصب‌نشده است که منبع فعلی ارائه کرده است.",
  "بررسی کنید هر آپدیت برای سرور لازم است یا خیر و نصب موارد تأییدشده را هماهنگ کنید."
 ],
 "HiddenSecurity": [
  "تعداد آپدیت‌های امنیتی یا بحرانی ارائه‌شده است که به‌صورت Hidden علامت خورده‌اند.",
  "علت مخفی شدن هر وصله را پیدا کنید و بررسی کنید آیا باید برای نصب آن اقدام شود."
 ],
 "Notes": [
  "توضیحات تکمیلی درباره خطاها، محدودیت‌ها یا بررسی‌هایی است که کامل انجام نشده‌اند.",
  "مشخص کنید کدام بخش بررسی تحت تأثیر قرار گرفته و در صورت نیاز همان بخش را دوباره بررسی کنید."
 ]
};
const statusHelpFa={
 "NO_ADDRESSES": [
  "هیچ آدرس IP قابل گزارش روی کارت‌های شبکه دارای IP پیدا نشد.",
  "تنظیمات کارت‌های شبکه را روی خود سرور بررسی کنید. این نتیجه به‌تنهایی قطع بودن شبکه را ثابت نمی‌کند."
 ],
 "PASS": [
  "اطلاعات به‌دست‌آمده با معیار امنیتی مربوط به این بررسی مطابقت دارد.",
  "از به‌روز بودن معیار برای نسخه سرور مطمئن شوید و سایر یافته‌های گزارش را نیز بررسی کنید. این وضعیت به معنی تضمین امنیت کامل نیست."
 ],
 "PASS_HOTPATCH": [
  "وضعیت وصله ویندوز بر اساس معیار مخصوص Hotpatch قابل قبول است.",
  "تاریخچه Hotpatch و الزامات راه‌اندازی مجدد را طبق مستندات همان شاخه ویندوز جداگانه بررسی کنید."
 ],
 "PASS_CUMULATIVE": [
  "شماره ساخت یا وصله تجمعی ویندوز معیار امنیتی مربوط را تأمین می‌کند.",
  "از تطابق وصله با نسخه و شاخه به‌روزرسانی ویندوز مطمئن شوید و سایر بررسی‌های گزارش را نیز مرور کنید."
 ],
 "BASELINE_PASS_ONLY": [
  "بررسی معیارهای امنیتی موفق بوده، اما جست‌وجوی آنلاین آپدیت‌های نصب‌نشده انجام نشده است.",
  "برای بررسی کامل‌تر اسکریپت را بدون FastOnly اجرا کنید. وضعیت راه‌اندازی مجدد و یافته‌های امنیتی را نیز جداگانه ببینید."
 ],
 "PASS_CONFIGURED_SOURCE": [
  "معیارهای امنیتی مورد بررسی تأیید شده‌اند و منبع فعلی به‌روزرسانی، وصله امنیتی نصب‌نشده‌ای گزارش نکرده است.",
  "اگر از WSUS استفاده می‌کنید، پوشش محصولات و تأییدیه‌ها را کنترل کنید. یافته‌های امنیتی و احتمال نفوذ را جداگانه بررسی کنید."
 ],
 "UPDATE_REQUIRED": [
  "حداقل یکی از وصله‌های موردنیاز موجود نیست یا منبع به‌روزرسانی، وصله امنیتی دیگری برای نصب پیشنهاد کرده است.",
  "ستون‌های CVE و فایل MissingUpdates.csv را بررسی کنید. وصله مناسب را پس از تأیید نصب کنید و دوباره اسکن بگیرید."
 ],
 "REBOOT_REVIEW": [
  "شواهدی وجود دارد که احتمال نیاز به راه‌اندازی مجدد سرور یا پردازش‌های IIS را مطرح می‌کند، یا زمان نصب و راه‌اندازی دقیقاً مشخص نیست.",
  "علت را در RebootEvidence بخوانید. فقط اگر ضرورت Restart یا Recycle تأیید شد، با مسئول سرویس زمان انجام آن را هماهنگ کنید."
 ],
 "INVESTIGATE": [
  "در بررسی اولیه، مورد مشکوکی با اهمیت بالا پیدا شده است. این نتیجه به معنی تأیید قطعی نفوذ نیست.",
  "موضوع را برای بررسی تخصصی به تیم پاسخ به رخداد ارجاع دهید و لاگ‌ها و سایر شواهد مرتبط را حفظ کنید."
 ],
 "REVIEW": [
  "نتیجه یک یا چند بررسی قطعی نیست یا مشکلی وجود دارد که باید جداگانه بررسی شود.",
  "ستون‌های دارای هشدار، Notes و Findings.csv را مرور کنید و اطلاعات ناقص یا تنظیمات مشکوک را بررسی کنید."
 ],
 "REMOTE_FAILED": [
  "ابزار نتوانسته نتیجه قابل استفاده‌ای از سرور مقصد دریافت کند.",
  "روشن بودن سرور، DNS، ارتباط WinRM، Firewall و مجوز حساب را بررسی کنید. در صورت نیاز اسکریپت را روی خود سرور اجرا کنید؛ امنیت شبکه را تضعیف نکنید."
 ],
 "AUDIT_ERROR": [
  "هنگام جمع‌آوری اطلاعات سرور خطایی رخ داده و نتیجه کامل نیست.",
  "متن خطا را در Notes بخوانید، علت را رفع کنید و بررسی را تکرار کنید. این سرور را بررسی‌شده و سالم فرض نکنید."
 ],
 "SCAN_INCOMPLETE": [
  "جست‌وجوی آنلاین آپدیت‌های نصب‌نشده به‌طور کامل و موفق انجام نشده است.",
  "وضعیت WUA، منبع آپدیت و دسترسی به WSUS را بررسی کنید. در صورت محدودیت اجرای از راه دور، اسکن را محلی انجام دهید."
 ],
 "MISSING": [
  "حداقل نسخه موردنیاز تأمین نشده یا آپدیت مورد انتظار هنوز برای نصب پیشنهاد می‌شود.",
  "شماره وصله و نسخه محصول را تأیید کنید؛ سپس وصله مناسب را پس از هماهنگی نصب و بررسی را تکرار کنید."
 ],
 "BELOW_BASELINE": [
  "نسخه فایل پیدا شده از حداقل نسخه موردنیاز برای رفع آسیب‌پذیری پایین‌تر است.",
  "مطمئن شوید فایل مربوط به همان نسخه و معماری است، سپس به‌روزرسانی مناسب آن را نصب کنید."
 ],
 "NOT_VERIFIED": [
  "اطلاعات موجود برای تأیید نصب وصله یا تأمین معیار امنیتی کافی نیست.",
  "نسخه دقیق ویندوز یا Framework، بسته‌های نصب‌شده و نسخه فایل‌ها را بررسی کنید."
 ],
 "UNKNOWN": [
  "ابزار نتوانسته وضعیت این مورد را با اطمینان مشخص کند.",
  "منبع اطلاعات یا معیار مورد استفاده را بررسی کنید. تا زمانی که شواهد کافی ندارید، نتیجه را موفق فرض نکنید."
 ],
 "NOT_LISTED_REVIEW": [
  "برای این نسخه محصول در جدول معیارهای فعلی ابزار نتیجه قطعی تعریف نشده است.",
  "با مراجعه به هشدار رسمی مایکروسافت بررسی کنید آیا این آسیب‌پذیری شامل محصول شما می‌شود یا خیر."
 ],
 "REVIEW_HOTPATCH": [
  "وضعیت وصله در شاخه Hotpatch هنوز نیازمند تأیید جداگانه است.",
  "بسته‌های Hotpatch نصب‌شده، نسخه محصول و تاریخچه به‌روزرسانی را با راهنمای مایکروسافت تطبیق دهید."
 ],
 "HOTPATCH_REVIEW": [
  "روش معمول مقایسه زمان نصب وصله با آخرین Boot برای Hotpatch کافی نیست.",
  "طبق دستورالعمل مخصوص Hotpatch بررسی کنید که وصله فعال است و آیا راه‌اندازی مجدد لازم بوده است یا خیر."
 ],
 "VERIFIED": [
  "زمان دقیق نصب وصله‌های مورد بررسی پیش از آخرین راه‌اندازی سرور بوده است؛ یعنی سرور پس از نصب آن‌ها راه‌اندازی شده است.",
  "برای همین وصله‌ها، ترتیب زمانی نصب و راه‌اندازی تأیید شده است. وضعیت عمومی نیاز به Restart و پردازش‌های IIS را جداگانه بررسی کنید."
 ],
 "DATE_ONLY_BEFORE_BOOT": [
  "تاریخ نصب وصله قبل از تاریخ آخرین راه‌اندازی است، اما ساعت دقیق نصب معلوم نیست.",
  "اگر به زمان دقیق نیاز دارید، تاریخچه آپدیت و Event Log را بررسی کنید. سایر نشانه‌های نیاز به Restart را نیز ببینید."
 ],
 "SAME_DAY_UNVERIFIED": [
  "نصب وصله و آخرین راه‌اندازی در یک روز بوده‌اند، اما مشخص نیست کدام‌یک زودتر انجام شده است.",
  "زمان دقیق نصب را از Event Log، CBS یا تاریخچه Windows Update پیدا کنید؛ سپس درباره نیاز به Restart تصمیم بگیرید."
 ],
 "RESTART_REQUIRED": [
  "طبق شواهد موجود، وصله پس از آخرین راه‌اندازی سرور نصب شده است.",
  "بررسی کنید آیا تکمیل نصب وصله به Restart نیاز دارد. در صورت تأیید، راه‌اندازی مجدد را با هماهنگی انجام دهید."
 ],
 "BASELINE_KB_CHRONOLOGY_OK": [
  "ترتیب نصب وصله‌های مورد بررسی و آخرین راه‌اندازی، با اطلاعات موجود قابل قبول است.",
  "پوشش بررسی نیاز عمومی به Restart و وضعیت پردازش‌های IIS را نیز جداگانه مرور کنید."
 ],
 "PENDING_OR_REVIEW": [
  "یک یا چند نشانه از نیاز به Restart یا ضرورت بررسی بیشتر وجود دارد.",
  "دلایل را در RebootEvidence بخوانید. هر نشانه لزوماً به معنی نیاز قطعی به Restart نیست."
 ],
 "INDICATORS_FOUND": [
  "حداقل یکی از نشانه‌های عمومی نیاز به راه‌اندازی مجدد سرور مشاهده شده است.",
  "علت را بررسی کنید و اگر Restart واقعاً لازم است، زمان مناسب را هماهنگ کنید."
 ],
 "NO_INDICATORS_FOUND": [
  "در بررسی‌هایی که انجام شده‌اند، هیچ نشانه‌ای از نیاز عمومی به راه‌اندازی مجدد پیدا نشده است.",
  "قبل از نتیجه‌گیری قطعی، مطمئن شوید RebootEvidenceCoverage کامل است. در صورت ناقص بودن، بررسی‌های باقی‌مانده را انجام دهید."
 ],
 "NO_OLDER_WORKER_OBSERVED": [
  "در میان پردازش‌های مشاهده‌شده IIS، پردازشی که پیش از زمان نصب وصله شروع به کار کرده باشد پیدا نشد.",
  "پوشش بررسی پردازش‌ها و ماژول‌ها را نیز مرور کنید. این نتیجه به‌تنهایی سلامت محتوای حافظه پردازش‌ها را تضمین نمی‌کند."
 ],
 "NO_ACTIVE_WORKERS": [
  "هنگام اسکن، هیچ پردازش فعال IIS مشاهده نشده است.",
  "در زمانی که برنامه‌های وب در حال سرویس‌دهی هستند، وضعیت Workerها را دوباره بررسی کنید."
 ],
 "REQUIRED": [
  "Windows Update Agent اعلام کرده است سرور به راه‌اندازی مجدد نیاز دارد.",
  "پس از بررسی علت و هماهنگی با مسئول سرویس، Restart را در زمان مناسب انجام دهید."
 ],
 "NOT_REQUIRED": [
  "Windows Update Agent در زمان بررسی درخواست راه‌اندازی مجدد گزارش نکرده است.",
  "نشانه‌های رجیستری، زمان نصب وصله و وضعیت پردازش‌های IIS را نیز جداگانه بررسی کنید."
 ],
 "UNAVAILABLE_REMOTE": [
  "Windows Update اجازه خواندن وضعیت نیاز به Restart را از طریق WinRM نداده است. این خطا معمولاً با کد 0x80070005 دیده می‌شود و لزوماً نشانه خرابی Windows Update نیست.",
  "در صورت نیاز، اسکریپت را روی خود سرور با دسترسی Administrator اجرا کنید یا از گزینه مجاز LocalWuaCollector استفاده کنید. برای رفع این محدودیت نیازی به تضعیف DCOM، UAC یا Firewall نیست."
 ],
 "ACCESS_DENIED": [
  "ابزار برای خواندن اطلاعات از این منبع اجازه دسترسی نداشته است.",
  "مجوز حساب مورد استفاده را بررسی کنید. اگر رابط موردنظر اجرای از راه دور را پشتیبانی نمی‌کند، بررسی را محلی انجام دهید."
 ],
 "ERROR": [
  "عملیات بررسی این مورد با خطا مواجه شده است.",
  "متن خطا را در Notes و جزئیات روش جمع‌آوری بخوانید، علت را رفع و بررسی را تکرار کنید."
 ],
 "TIMEOUT": [
  "عملیات در مهلت تعیین‌شده به پایان نرسیده است.",
  "وضعیت سرور، اجرای Task و حذف آن را بررسی کنید و در صورت نیاز با تنظیمات مناسب دوباره تلاش کنید."
 ],
 "COMPLETE": [
  "همه بررسی‌های تعریف‌شده برای تشخیص نیاز عمومی به Restart پاسخ مشخصی داشته‌اند.",
  "مقادیر تک‌تک بررسی‌ها را مرور کنید. کامل بودن این بخش به معنی امن بودن همه قسمت‌های سرور نیست."
 ],
 "PARTIAL": [
  "بخشی از اطلاعات موردنیاز به دست آمده، اما بعضی بررسی‌ها ناقص مانده‌اند.",
  "ستون‌های مربوط به منابع اطلاعات، Notes و Findings.csv را ببینید تا مشخص شود چه بررسی‌هایی باید تکمیل شوند."
 ],
 "UNAVAILABLE": [
  "ابزار نتوانسته اطلاعات این منبع را دریافت کند.",
  "علت عدم دسترسی را بررسی کنید و در صورت امکان از منبع مستقل دیگری برای تأیید وضعیت استفاده کنید."
 ],
 "UNVERIFIED": [
  "اطلاعات کافی برای تأیید این وضعیت وجود ندارد.",
  "بسته به نوع بررسی، زمان نصب، تنظیمات یا اطلاعات پردازش‌های موردنیاز را تکمیل کنید."
 ],
 "SUCCESS": [
  "عملیات خواندن و جمع‌آوری اطلاعات با موفقیت انجام شده است. این نتیجه لزوماً به معنی امن بودن تنظیمات یا نبود مشکل نیست.",
  "اطلاعات جمع‌آوری‌شده و یافته‌های مربوط را مرور کنید."
 ],
 "FAILED": [
  "عملیات جمع‌آوری اطلاعات یا پاک‌سازی Task ناموفق بوده است.",
  "علت خطا را در Notes بررسی کنید و در صورت نیاز عملیات مربوط را با هماهنگی تکرار کنید."
 ],
 "CAPPED": [
  "تعداد اطلاعات یا رویدادهای قابل بررسی به سقف تعیین‌شده ابزار رسیده است.",
  "اگر اطلاعات موردنظر پیدا نشده، جست‌وجوی دقیق‌تر یا بررسی رویدادهای قدیمی‌تر را انجام دهید."
 ],
 "NO_EVENTS": [
  "رویدادی مطابق شرایط جست‌وجو پیدا نشده است.",
  "از این نتیجه نصب نبودن وصله را استنباط نکنید. تاریخچه Windows Update، CBS و سایر لاگ‌ها را بررسی کنید."
 ],
 "DISABLED": [
  "کانال ثبت رویداد موردنظر روی سرور غیرفعال است.",
  "از سایر منابع موجود استفاده کنید. اگر ثبت این رویدادها لازم است، فعال‌سازی را طبق سیاست سازمان انجام دهید."
 ],
 "NOT_RUN": [
  "این بررسی اختیاری یا آنلاین در اجرای فعلی انجام نشده است.",
  "اگر به نتیجه آن نیاز دارید، اسکریپت را با گزینه مربوط به آن اجرا کنید؛ برای جست‌وجوی آپدیت‌ها FastOnly را حذف کنید."
 ],
 "NOT_CHECKED": [
  "این بخش بررسی نشده است یا در اجرای فعلی نیازی به بررسی آن نبوده است.",
  "بررسی کنید آیا این بخش برای سرور شما کاربرد دارد و در صورت نیاز اطلاعات آن را جمع‌آوری کنید."
 ],
 "NOT_APPLICABLE": [
  "این بررسی برای شرایط فعلی سرور کاربرد ندارد؛ برای مثال ممکن است قابلیت موردنظر نصب نشده باشد.",
  "اگر انتظار دارید قابلیت مربوط روی سرور وجود داشته باشد، ابتدا وضعیت نصب آن را تأیید کنید."
 ],
 "NOT_INSTALLED": [
  "نصب نقش یا قابلیت موردنظر روی سرور شناسایی نشده است.",
  "اگر انتظار دارید این سرویس نصب باشد، فهرست نقش‌ها و قابلیت‌های ویندوز را بررسی کنید."
 ],
 "INSTALLED": [
  "نصب نقش یا قابلیت موردنظر روی سرور شناسایی شده است.",
  "وضعیت وصله‌ها و تنظیمات امنیتی مربوط به آن را نیز بررسی کنید."
 ],
 "NOT_OBSERVED": [
  "اطلاعات مورد انتظار از پردازش یا ماژول در زمان اسکن مشاهده نشده است.",
  "در صورت نیاز، بررسی را زمانی انجام دهید که پردازش مربوط فعال است یا از روی خود سرور اطلاعات را جمع‌آوری کنید."
 ],
 "NOT_REQUESTED": [
  "در اجرای فعلی گزینه Task محلی اختیاری درخواست نشده است.",
  "برای حذف Task مربوط به این اجرا اقدامی لازم نیست."
 ],
 "NOT_NEEDED": [
  "گزینه Task محلی درخواست شده، اما نتیجه از روش مستقیم به دست آمده یا اجرا روی خود سرور بوده است؛ بنابراین Task لازم نبوده است.",
  "برای حذف Task اقدامی لازم نیست."
 ],
 "NOT_CREATED": [
  "ایجاد Task موقت با موفقیت انجام نشده است.",
  "علت خطا و مجوزهای Task Scheduler را بررسی کنید. تنظیمات امنیتی را برای دور زدن خطا تضعیف نکنید."
 ],
 "REMOVED": [
  "Task موقت WUA پس از پایان کار با موفقیت حذف شده است.",
  "برای پاک‌سازی این Task اقدام دیگری لازم نیست."
 ],
 "PENDING": [
  "هنوز تأیید نشده است که Task موقت حذف شده باشد.",
  "روی سرور بررسی کنید آیا Task متعلق به همین اجرا باقی مانده است؛ سپس در صورت اطمینان آن را حذف کنید."
 ],
 "EXACT": [
  "ساعت دقیق رویداد در دسترس است، هرچند گزارش آن را تا دقیقه نمایش می‌دهد.",
  "برای مقایسه دقیق‌تر زمان، ستون UTC مربوط را فعال کنید."
 ],
 "DATE_ONLY": [
  "فقط تاریخ رویداد معلوم است و ساعت آن در دسترس نیست.",
  "ساعت فرضی برای آن در نظر نگیرید. برای تعیین ترتیب رویدادهای همان روز به زمان دقیق نیاز دارید."
 ],
 "SECURITY_UPDATES_OFFERED": [
  "منبع فعلی به‌روزرسانی، یک یا چند آپدیت امنیتی یا بحرانی برای نصب پیشنهاد کرده است.",
  "فهرست آپدیت‌ها را بررسی و موارد مناسب و تأییدشده را نصب کنید."
 ],
 "OTHER_UPDATES_OFFERED": [
  "منبع فعلی به‌روزرسانی، آپدیت‌های نرم‌افزاری دیگری برای نصب پیشنهاد کرده است.",
  "ضرورت هر آپدیت را بررسی و نصب موارد تأییدشده را برنامه‌ریزی کنید."
 ],
 "NO_UPDATES_OFFERED_BY_CONFIGURED_SOURCE": [
  "منبع فعلی به‌روزرسانی هیچ آپدیت نرم‌افزاری برای نصب گزارش نکرده است.",
  "صحت منبع آپدیت، پوشش محصولات، تأییدیه‌ها و آخرین همگام‌سازی WSUS را کنترل کنید."
 ],
 "WINRM_COM": [
  "نتیجه بررسی از طریق رابط COM در نشست WinRM جمع‌آوری شده است.",
  "اگر محدودیت دسترسی وجود دارد، از روش محلی مجاز استفاده کنید؛ نیازی به کاهش امنیت سرور نیست."
 ],
 "LOCAL_COM": [
  "رابط COM مستقیماً روی خود سرور فراخوانی شده است.",
  "اگر خطایی رخ داده، وضعیت Windows Update Agent و دسترسی محلی را بررسی کنید."
 ],
 "LOCAL_SYSTEM_TASK": [
  "نتیجه نیاز به Restart از طریق Task محلی اختیاری با حساب SYSTEM خوانده شده است.",
  "نتیجه نهایی و حذف Task را بررسی کنید. این روش فقط وضعیت Restart را می‌خواند و جایگزین جست‌وجوی کامل آپدیت‌ها نیست."
 ],
 "QFE": [
  "شماره KB در فهرست وصله‌های نصب‌شده ویندوز پیدا شده است.",
  "در صورت نیاز، تطابق بسته با نسخه محصول و زمان دقیق نصب را نیز بررسی کنید."
 ],
 "BUILD": [
  "شماره ساخت ویندوز به حد مورد انتظار رسیده است.",
  "از تطابق شاخه ویندوز و اینکه آپدیت نصب‌شده شامل اصلاح امنیتی لازم است مطمئن شوید."
 ],
 "CBS_INSTALLED": [
  "بسته دارای شماره KB موردنظر در فهرست بسته‌های نصب‌شده CBS پیدا شده است.",
  "تطابق بسته با نسخه محصول و زمان نصب آن را بررسی کنید."
 ],
 "OLDER": [
  "نسخه Runtime شناسایی‌شده از خانواده‌های جدیدتر شناخته‌شده در ابزار قدیمی‌تر است.",
  "وضعیت پشتیبانی رسمی آن را بررسی کنید و در صورت نیاز ارتقا به نسخه پشتیبانی‌شده را برنامه‌ریزی کنید."
 ]
};
const statusFields=new Set(["IPInventoryStatus","Overall","IIS","WindowsStatus","DotNetStatus","PendingReboot","RestartStatus","SecurityPatchRestartStatus","GeneralRebootStatus","WorkerRestartStatus","WuaRebootStatus","WuaRebootSource","WuaDirectStatus","LocalWuaCleanup","RebootEvidenceCoverage","CBSRebootPending","WindowsUpdateRebootRequired","PendingFileRenameOperations","CBSPackagesPending","WindowsPatchTimePrecision","DotNetPatchTimePrecision","WuaHistoryStatus","SystemEventStatus","OperationalEventStatus","CBSInventoryStatus","UpdateAssessment","CVE142748","CVE105519","CVE145705","Net35","Net35Status","FileStatus","WorkerStatus","ConfigStatus","HuntStatus","ScanStatus","WindowsKBEvidence","DotNetKBEvidence","Framework"]);
const booleanFields=new Set(["PendingReboot","CBSRebootPending","WindowsUpdateRebootRequired","PendingFileRenameOperations","CBSPackagesPending"]);
const longFields=new Set(["IPv6Address","OS","Notes","RebootEvidence","InstallEvidence","InstallEvidenceSource","WuaDirectError","WSUS"]);
const discoveryFieldHelp={"Discovery_IPAddress":["IP address","Scoped IPv4 address with at least one observation.","Verify the address belongs to the expected device before connecting.","آدرس IPv4 دستگاهی است که دست‌کم از یک منبع شناسایی شده است.","پیش از اتصال، مطمئن شوید این آدرس متعلق به دستگاه موردنظر است."],"Discovery_HostName":["Host name","Best available short host name; it may be a DNS label, not a confirmed computer name.","Check name source, confidence and candidates.","معتبرترین نام کوتاهی است که ابزار پیدا کرده است. ممکن است نام ثبت‌شده در DNS باشد، نه نام واقعی رایانه.","منبع نام، میزان اطمینان و نام‌های احتمالی دیگر را بررسی کنید. اگر لازم است، نام واقعی را روی خود دستگاه تأیید کنید."],"Discovery_FQDN":["FQDN","Qualified name obtained from identity evidence; the AD-record FQDN is separate.","Review FQDNSource and ADComputerFQDN in details.","نام کامل دستگاه همراه با نام دامین یا پسوند DNS است که از منابع شناسایی به دست آمده؛ نام ثبت‌شده در AD جداگانه نگهداری می‌شود.","در جزئیات دستگاه، FQDNSource و ADComputerFQDN را مقایسه کنید."],"Discovery_NetBIOSName":["NetBIOS name","NetBIOS name when node-status discovery or imported inventory provides one.","Blank is normal where NetBIOS is disabled or filtered.","نام NetBIOS دستگاه است که در صورت پاسخ‌گویی به درخواست شناسایی یا وجود در فایل اطلاعات تجهیزات ثبت می‌شود.","خالی بودن این ستون در سیستم‌های Linux یا شبکه‌هایی که NetBIOS غیرفعال یا مسدود است طبیعی است."],"Discovery_MACAddress":["MAC address","MAC addresses from neighbor cache, Nmap, DHCP or imported evidence.","Multiple values can indicate stale leases, proxy ARP or address reuse.","آدرس‌های MAC که از جدول همسایگی شبکه، Nmap، DHCP یا فایل اطلاعات تجهیزات به دست آمده‌اند.","اگر چند MAC ثبت شده، احتمال اطلاعات قدیمی، Proxy ARP یا استفاده مجدد از IP را بررسی کنید. در شبکه‌های Routed ممکن است MAC مقصد در دسترس نباشد."],"Discovery_ADMatchStatus":["AD match","Name correlation with the queried AD domain, not authenticated membership.","Review the name evidence and AD catalog coverage.","نتیجه مقایسه نام‌های پیدا شده با رایانه‌های ثبت‌شده در AD است؛ این بررسی عضویت واقعی دستگاه در دامین را ثابت نمی‌کند.","منبع نام و وضعیت خواندن اطلاعات AD را بررسی کنید. اگر عضویت دامین مهم است، آن را روی خود دستگاه تأیید کنید."],"Discovery_AuditStatus":["Audit coverage","Whether discovery links to an existing security audit result by IP or by name only.","Manually audit devices without a reliable result using authorized access.","مشخص می‌کند برای این دستگاه نتیجه ممیزی امنیتی وجود دارد یا فقط نام آن با یکی از مقصدهای ممیزی مطابقت دارد.","اگر نتیجه قابل اتکایی برای دستگاه ندارید، با دسترسی مجاز آن را جداگانه بررسی کنید."],"Discovery_OnlineStatus":["Network observation","A probe response or observation from another source.","Do not infer that an unlisted address is offline.","مشخص می‌کند آیا دستگاه به درخواست شبکه پاسخ داده یا فقط نشانی آن در منبع دیگری مانند DHCP یا ARP پیدا شده است.","پاسخ ندادن به درخواست شبکه یا نبودن در این فهرست را به معنی خاموش بودن دستگاه ندانید."],"Discovery_HostNameSource":["Name source","Source used for the chosen short host name.","Prefer authenticated observations; DNS and inventory are candidates.","منبعی که نام اصلی دستگاه از آن انتخاب شده است.","نام خوانده‌شده از خود دستگاه معتبرتر است. نام‌های DNS و فهرست‌های مدیریتی ممکن است قدیمی باشند."],"Discovery_HostNameConfidence":["Name confidence","Qualitative evidence ranking, not a statistical probability.","Verify medium/low confidence and conflicts.","میزان اطمینان ابزار به نام پیدا شده، بر اساس اعتبار منبع اطلاعات است؛ درصد احتمال نیست.","نام‌هایی با اطمینان متوسط یا پایین و موارد دارای اختلاف را پیش از استفاده به‌عنوان هویت دستگاه بررسی کنید."],"Discovery_IdentityConflict":["Identity conflict","Different short-name candidates or multiple MACs were observed.","Check for stale inventory, proxy ARP or IP reuse.","برای این IP بیش از یک نام کوتاه متفاوت یا چند MAC ثبت شده است.","بررسی کنید آیا اطلاعات قدیمی، Proxy ARP، واگذاری مجدد IP یا وجود چند دستگاه باعث اختلاف شده است."],"Discovery_DiscoverySources":["Discovery sources","All discovery sources contributing to this IP record.","Review source evidence; none alone proves domain membership.","تمام روش‌ها و منابعی است که در شناسایی این IP نقش داشته‌اند.","منابع و جزئیات نام‌های احتمالی را بررسی کنید. هیچ‌یک از این روش‌ها به‌تنهایی عضویت دستگاه در دامین را ثابت نمی‌کند."],"Discovery_OSFamily":["OS family","Best available OS family; Unknown includes conflicts.","Use Unknown filter to review potentially missed Windows systems.","خانواده سیستم‌عامل بر اساس اطلاعات موجود مشخص شده است. اگر اطلاعات کافی نباشد یا منابع با هم اختلاف داشته باشند، Unknown نمایش داده می‌شود.","دستگاه‌های Unknown را هم بررسی کنید؛ ممکن است بعضی از آن‌ها ویندوز باشند."],"Discovery_OperatingSystem":["Operating system","OS name from audit, AD, imported records or Nmap.","Check OS confidence and detection source before relying on the version.","نام سیستم‌عامل از ممیزی، AD، فایل موجودی یا Nmap به دست آمده است.","قبل از استناد به نسخه سیستم‌عامل، منبع اطلاعات و میزان اطمینان را بررسی کنید."],"Discovery_OSConfidence":["OS confidence","Qualitative confidence in OS classification, not probability.","Verify estimates on the actual device when necessary.","میزان اطمینان ابزار به تشخیص سیستم‌عامل است، نه درصد احتمال.","در صورت نیاز، سیستم‌عامل را با دسترسی مجاز روی خود دستگاه تأیید کنید."],"Discovery_OSDetectionStatus":["OS probe","Outcome of optional Nmap OS fingerprinting.","Review missing Nmap, privileges, time limits and unknown results.","نتیجه تلاش اختیاری Nmap برای تشخیص سیستم‌عامل است.","اگر تشخیص موفق نبوده، نصب Nmap و Npcap، دسترسی و محدودیت زمان را بررسی کنید."],"Extended_Target":["Target","Server audited by the original authorized audit.","Verify the server identity.","نام سروری که ممیزی روی آن انجام شده است.","مطمئن شوید نتیجه به سرور موردنظر تعلق دارد."],"Extended_CVE":["CVE","Identifier read from the selected CVRF document.","Review the official MSRC advisory for applicability.","شناسه آسیب‌پذیری که از سند MSRC خوانده شده است.","برای بررسی شرایط دقیق آسیب‌پذیری، هشدار رسمی مربوط به همین شناسه را بخوانید."],"Extended_Title":["Advisory title","Title published in the selected document.","Check the product and affected conditions.","عنوان هشدار امنیتی در سند انتخاب‌شده.","محصول و شرایط آسیب‌پذیری را در هشدار رسمی بررسی کنید."],"Extended_Severity":["Severity","Severity tied to the product ID if published.","Unknown is not a low severity rating.","شدت آسیب‌پذیری برای محصول مربوط، در صورت انتشار در سند.","Unknown به معنی پایین بودن خطر نیست؛ هشدار رسمی را بررسی کنید."],"Extended_Product":["Product","Product or runtime evidence matched to a vendor advisory.","Confirm product, architecture and servicing branch.","محصولی که با اطلاعات سرور و هشدار سازنده تطبیق داده شده است.","نسخه محصول، معماری و نوع به‌روزرسانی را تأیید کنید."],"Extended_InstalledVersion":["Installed version","Observed OS build, Framework family or shared runtime version.","An installed version is not a loaded module or running application proof.","شماره Build ویندوز، نسخه Framework یا نسخه Runtime موجود روی دیسک.","وجود فایل یا Runtime روی دیسک، استفاده برنامه از همان نسخه را ثابت نمی‌کند."],"Extended_KB":["Vendor KB","Vendor fix KB for the exact CVRF product ID; may be blank.","Verify applicable package and supersedence.","شماره KB اصلاحیه‌ای که سازنده برای همین محصول اعلام کرده است.","بسته مناسب و جایگزین‌های تجمعی آن را بررسی کنید."],"Extended_FixedBuild":["Vendor fixed version","Exact FixedBuild text from the advisory; may be compound or an SDK version.","Do not compare mismatched product versions.","نسخه اصلاح‌شده اعلام‌شده در سند؛ ممکن است شامل چند نسخه فایل یا نسخه SDK باشد.","نسخه SDK را با Runtime یا نسخه فایل Framework را با Build ویندوز مقایسه نکنید."],"Extended_Status":["Assessment status","Evidence for one vendor fix or one installed component, not a whole-server security result.","Read the specific status, evidence and source coverage.","نتیجه بررسی یک اصلاحیه یا یک جزء نصب‌شده است؛ نه نتیجه قطعی امنیت کل سرور.","معنی وضعیت، شواهد و کامل بودن اطلاعات منبع را بررسی کنید."],"Extended_Evidence":["Evidence","Reason for the recorded assessment status.","Verify incomplete or conflicting evidence.","دلیل ثبت نتیجه ارزیابی را نشان می‌دهد.","اگر اطلاعات ناقص یا متناقض است، شواهد دقیق‌تری پیدا کنید."],"Extended_Version":["Version","Observed component version.","Check the corresponding supported channel.","نسخه جزء نصب‌شده که از فایل یا رجیستری به دست آمده است.","آن را با نسخه‌های پشتیبانی‌شده محصول مقایسه کنید."],"Extended_Architecture":["Architecture","Observed or inferred installation root architecture.","Check x86, x64 and ARM64 installations separately.","معماری ثبت‌شده برای مسیر نصب Runtime است.","نسخه‌های ۳۲ بیتی، ۶۴ بیتی و ARM64 را جداگانه بررسی کنید."],"Extended_LatestRuntime":["Latest recorded runtime","Latest runtime in the supplied release index, not a guarantee of application safety.","Refresh metadata and plan applicable updates.","آخرین نسخه Runtime که در فهرست انتشار مایکروسافت ثبت شده است.","از به‌روز بودن فهرست اطمینان پیدا کنید و نصب نسخه مناسب را برنامه‌ریزی کنید."],"Extended_EndOfSupport":["End of support","End-of-support date in the selected release index.","Migrate unsupported channels after testing.","تاریخ پایان پشتیبانی نسخه اصلی Runtime طبق فهرست مایکروسافت.","برای نسخه‌های خارج از پشتیبانی، مهاجرت به نسخه پشتیبانی‌شده را پس از آزمایش برنامه‌ریزی کنید."],"Extended_Kind":["Component type","Registry hosting bundle or ANCM module file.","Review both runtime and IIS module inventory.","نوع جزء شناسایی‌شده؛ بسته Hosting یا فایل ماژول ANCM.","هم نسخه Runtime و هم ماژول IIS را بررسی کنید."],"Extended_Name":["Component name","Observed installed component name.","Verify its version and applicability.","نام جزء نصب‌شده روی سرور.","نسخه و کاربرد آن را بررسی کنید."],"Extended_Path":["Path","Observed local installation path.","Review correct architecture and custom deployment paths.","مسیر نصب یا فایل شناسایی‌شده روی سرور.","معماری و مسیرهای نصب سفارشی را نیز در نظر بگیرید."]};
const discoveryStatusHelp={"AD_FQDN_MATCH":["An observed name matches a qualified AD name.","Verify the actual device separately.","یک نام پیدا شده با نام کامل یکی از رایانه‌های AD مطابقت دارد.","هویت واقعی و عضویت در دامین را روی خود دستگاه جداگانه تأیید کنید.","neutral"],"AD_SHORT_NAME_MATCH":["Only a short name matches an AD object.","Verify FQDN and identity.","فقط نام کوتاه با یک رایانه ثبت‌شده در AD مطابقت دارد.","نام کامل و هویت دستگاه را تأیید کنید؛ ممکن است دستگاه دیگری با همین نام وجود داشته باشد.","warn"],"NO_AD_MATCH":["No observed name matched the queried AD catalog.","Review other domains or stale DNS and audit manually if authorized.","هیچ‌یک از نام‌های پیدا شده در فهرست AD بررسی‌شده پیدا نشد.","ممکن است دستگاه عضو دامین دیگری باشد یا نام آن درست ثبت نشده باشد. در صورت داشتن مجوز، دستگاه را جداگانه بررسی کنید.","warn"],"NAME_UNKNOWN":["No usable host name was obtained.","Use authorized inventory, local access or DNS/DHCP evidence.","ابزار نتوانسته نام قابل استفاده‌ای برای این IP پیدا کند.","فهرست تجهیزات، DHCP یا DNS را بررسی کنید یا نام دستگاه را با دسترسی مجاز از روی خود آن بخوانید.","warn"],"AMBIGUOUS_AD_MATCH":["More than one AD record matches the names.","Resolve identity before linking to AD.","نام‌های پیدا شده با بیش از یک رایانه در AD مطابقت دارند.","قبل از نسبت دادن دستگاه به یک رایانه در AD، نام و هویت واقعی آن را مشخص کنید.","warn"],"AD_UNAVAILABLE":["The AD catalog could not be queried.","Verify AD access; no membership conclusion is possible.","ابزار نتوانسته فهرست رایانه‌های AD را بخواند.","دسترسی به AD را بررسی کنید. در این وضعیت نمی‌توان درباره وجود یا عضویت دستگاه در دامین نتیجه قطعی گرفت.","warn"],"AD_LOOKUP_INCOMPLETE":["The AD catalog was incomplete and no match was found.","Complete the catalog query before claiming absence.","فهرست رایانه‌های AD ناقص بوده و نام دستگاه در اطلاعات موجود پیدا نشده است.","پیش از نتیجه‌گیری درباره نبود دستگاه در AD، بررسی فهرست رایانه‌ها را تکمیل کنید.","warn"],"AUDIT_RESULT_AVAILABLE":["An audit result matched a reported IP.","Read the original audit status; this is not a PASS.","IP دستگاه با آدرسی که از یک سرور ممیزی‌شده خوانده شده مطابقت دارد و نتیجه ممیزی آن موجود است.","نتیجه اصلی ممیزی را بخوانید؛ وجود گزارش به معنی سالم بودن سرور نیست.","good"],"AUDIT_INCOMPLETE":["An IP-matched audit reported an error.","Review and retry with authorized access.","برای این IP نتیجه ممیزی وجود دارد، اما بررسی با خطا همراه بوده است.","خطای گزارش را بررسی و در صورت نیاز با دسترسی مجاز ممیزی را تکرار کنید.","warn"],"NOT_AUDITED":["No IP-matched audit result exists.","Audit manually if in scope and authorized.","برای این IP نتیجه ممیزی امنیتی پیدا نشده است.","اگر دستگاه در محدوده مسئولیت شماست و مجوز دسترسی دارید، آن را جداگانه ممیزی کنید.","warn"],"AUDIT_NAME_MATCH_ONLY":["Only a name matches an audit target.","Confirm the identity before applying the other audit result.","نام دستگاه با یکی از مقصدهای ممیزی مطابقت دارد، اما ارتباط IP آن با نتیجه ممیزی تأیید نشده است.","پیش از استفاده از نتیجه ممیزی آن سرور، مطمئن شوید هر دو نام و IP به همان دستگاه تعلق دارند.","warn"],"AUDIT_ATTEMPT_FAILED_NAME_MATCH":["The observed name matches a failed remote audit target.","Review the failed audit and manually verify if authorized.","نام دستگاه با یکی از مقصدهایی مطابقت دارد که ممیزی از راه دور آن ناموفق بوده است.","علت خطای ممیزی را بررسی کنید و در صورت داشتن مجوز، دستگاه را محلی یا با روش مجاز دیگری بررسی کنید.","warn"],"IP_IDENTITY_REVIEW":["An audit IP matched but conflicting evidence exists.","Resolve the conflict before relying on the association.","IP با یک نتیجه ممیزی مطابقت دارد، اما اطلاعات نام یا MAC دستگاه با هم سازگار نیستند.","قبل از استناد به نتیجه ممیزی، مشخص کنید کدام اطلاعات به دستگاه فعلی تعلق دارند.","warn"],"RESPONDED":["A network response was observed.","A response is not proof of identity or security.","هنگام شناسایی، پاسخی از شبکه برای این IP دریافت شده است.","این پاسخ به معنی وجود نشانه ارتباط شبکه است؛ هویت دستگاه یا امن بودن آن را ثابت نمی‌کند.","good"],"OBSERVED_ONLY":["The address was observed without a current active response.","The device may be online or offline.","IP از فهرست تجهیزات، نتیجه ممیزی یا حافظه موقت شبکه پیدا شده، اما پاسخ فعال شبکه در این مرحله ثبت نشده است.","ممکن است دستگاه روشن یا خاموش باشد؛ در صورت نیاز وضعیت فعلی را جداگانه بررسی کنید.","neutral"],"HIGH":["The chosen name came from authenticated or local OS evidence without recorded conflict.","Verify again if the IP has been reassigned.","نام انتخاب‌شده از خود سیستم‌عامل یا ممیزی با دسترسی معتبر خوانده شده و اختلافی ثبت نشده است.","اگر IP دستگاه تغییر کرده یا دوباره واگذار شده، هویت آن را دوباره بررسی کنید.","good"],"MEDIUM":["The chosen name comes from name resolution or NetBIOS.","Confirm identity through an authorized management source if important.","نام دستگاه از روش‌هایی مانند DNS یا NetBIOS به دست آمده است.","اگر هویت دستگاه اهمیت دارد، نام را با یک منبع مدیریتی معتبر یا از روی خود دستگاه تأیید کنید.","warn"],"LOW":["The name is a candidate or conflicting evidence exists.","Resolve identity before relying on the name.","نام از اطلاعات غیرقطعی مانند فهرست تجهیزات یا DNS به دست آمده یا بین اطلاعات پیدا شده اختلاف وجود دارد.","نام و MAC را از منابع معتبرتر بررسی کنید و قبل از اقدام، هویت واقعی دستگاه را مشخص کنید.","warn"],"VERIFIED":["OS read from the audited host.","Check for identity changes.","سیستم‌عامل از خود سرور ممیزی‌شده خوانده شده است.","اگر هویت دستگاه یا IP تغییر کرده، دوباره بررسی کنید.","good"],"Windows":["Evidence points to Windows.","Review confidence; this is not a patch assessment.","اطلاعات موجود نشان می‌دهد دستگاه احتمالاً ویندوز است.","میزان اطمینان را بررسی کنید؛ این نتیجه وضعیت وصله‌ها را مشخص نمی‌کند.","neutral"],"Unknown":["OS could not be established or sources conflict.","Keep this device in manual review.","سیستم‌عامل مشخص نشده یا منابع اطلاعات با یکدیگر اختلاف دارند.","این دستگاه را از بررسی دستی حذف نکنید.","warn"],"NMAP_NOT_INSTALLED":["Nmap was not found.","Install Nmap/Npcap from official sources if authorized.","Nmap روی سیستم مدیریتی پیدا نشد.","در صورت نیاز و داشتن مجوز، Nmap و Npcap را از سایت رسمی نصب کنید.","warn"],"NO_MATCH":["No usable OS match returned.","Review other evidence; do not assume non-Windows.","Nmap نتوانست سیستم‌عامل را با اطمینان تشخیص دهد.","از منابع دیگر استفاده کنید؛ این نتیجه به معنی ویندوز نبودن دستگاه نیست.","warn"],"MATCH_CANDIDATES":["Nmap returned OS candidates.","Review OS confidence and candidates.","Nmap یک یا چند سیستم‌عامل احتمالی پیشنهاد کرده است.","میزان اطمینان و گزینه‌های پیشنهادی را بررسی کنید.","neutral"],"LIMIT_SKIPPED":["OS probe target cap reached.","Run smaller authorized scopes if needed.","سقف تعداد دستگاه‌های بررسی سیستم‌عامل پر شده است.","در صورت نیاز محدوده مجاز کوچک‌تری را بررسی کنید.","warn"],"NOT_RESPONDED":["No active discovery response; OS probe skipped.","Review cache/inventory evidence or verify locally.","دستگاه در مرحله شناسایی پاسخ فعال نداده و تشخیص تکمیلی اجرا نشده است.","اطلاعات موجود را بررسی کنید یا با دسترسی مجاز روی خود دستگاه بررسی انجام دهید.","neutral"],"IDENTITY_REVIEW":["Conflicting identity evidence; active OS probe skipped.","Resolve name/MAC conflict.","اطلاعات هویتی دستگاه با هم سازگار نیست و بررسی تکمیلی انجام نشده است.","ابتدا اختلاف نام یا MAC را بررسی کنید.","warn"],"NOT_REQUESTED":["Optional OS detection was not requested.","Enable DiscoveryOSDetection if needed.","گزینه تشخیص تکمیلی سیستم‌عامل فعال نشده است.","در صورت نیاز DiscoveryOSDetection را فعال کنید.","neutral"],"NOT_NEEDED":["Verified OS evidence already exists or no eligible target.","Review existing evidence.","اطلاعات معتبر سیستم‌عامل موجود است یا دستگاهی برای بررسی تکمیلی وجود ندارد.","اطلاعات موجود را بررسی کنید.","neutral"],"KB_PRESENT":["Exact product-linked KB was found in QFE inventory.","Verify reboot/activation and other alternatives.","شماره KB مربوط به همین محصول در فهرست وصله‌های نصب‌شده پیدا شد.","راه‌اندازی مجدد لازم و سایر شواهد نصب را نیز بررسی کنید.","good"],"FIX_BUILD_MET":["Installed build meets this explicit same-branch vendor threshold.","Confirm servicing branch and patch activation.","شماره Build ویندوز به حد اعلام‌شده برای همین شاخه رسیده است.","شاخه به‌روزرسانی و تکمیل نصب وصله پس از Restart را بررسی کنید.","good"],"BELOW_FIXED_BUILD":["Observed build is below this vendor threshold.","Review other applicable fixes and install the approved update if required.","شماره Build ویندوز از نسخه اصلاح‌شده اعلام‌شده پایین‌تر است.","اصلاحیه‌های جایگزین و شاخه به‌روزرسانی را بررسی کنید و در صورت نیاز وصله مناسب را نصب کنید.","warn"],"UPDATE_OFFERED":["Configured WUA source offered the matching KB.","Review applicability and approved deployment.","منبع فعلی Windows Update همین KB را برای نصب پیشنهاد کرده است.","قابلیت اعمال وصله را تأیید و نصب آن را هماهنگ کنید.","warn"],"CONFLICTING_KB_EVIDENCE":["The same KB is both recorded as installed and offered.","Resolve evidence conflict before declaring fixed.","همان KB هم در فهرست نصب‌شده و هم در فهرست آپدیت‌های پیشنهادی دیده شده است.","قبل از اعلام رفع آسیب‌پذیری، علت اختلاف را بررسی کنید.","warn"],"PRODUCT_MAPPING_REVIEW":["No exact supported product mapping was established.","Check the catalog and actual affected product; not proof of absence.","ابزار نتوانسته محصول نصب‌شده را دقیقاً با یکی از محصولات این هشدار تطبیق دهد.","فهرست محصولات آسیب‌پذیر و نسخه واقعی سرور را بررسی کنید؛ این نتیجه به معنی عدم آسیب‌پذیری نیست.","warn"],"SERVICING_BRANCH_REVIEW":["Vendor and installed build families differ.","Check actual OS servicing branch.","شاخه Build اصلاحیه با Build ویندوز نصب‌شده مطابقت ندارد.","شاخه صحیح ویندوز و اصلاحیه مناسب را بررسی کنید.","warn"],"KB_OR_BRANCH_REVIEW":["No exact KB or comparable supported build evidence.","Check component version and servicing applicability.","اطلاعات نصب KB یا Build قابل مقایسه برای نتیجه قطعی کافی نیست.","نسخه جزء، بسته نصب‌شده و نوع به‌روزرسانی را جداگانه تأیید کنید.","warn"],"NO_VENDOR_FIX_REVIEW":["No product-linked vendor fix was present in the selected document.","Check official advisory and remediation guidance.","در سند انتخاب‌شده اصلاحیه‌ای برای همین محصول پیدا نشده است.","آخرین هشدار رسمی و راهنمای رفع مشکل را بررسی کنید.","warn"],"AUDIT_UNAVAILABLE":["The target audit did not complete.","Retry authorized local or remote audit.","ممیزی سرور با موفقیت کامل نشده است.","علت خطا را بررسی و ممیزی را با دسترسی مجاز تکرار کنید.","warn"],"RUNTIME_APPLICABILITY_REVIEW":["Runtime channel matches, but the exact component/platform or fix version is not confirmed.","Check the actual affected package and official advisory.","نسخه اصلی Runtime با هشدار مرتبط است، اما نوع دقیق جزء، سیستم‌عامل یا نسخه اصلاح‌شده قابل تأیید نیست.","بسته و نسخه آسیب‌پذیر را در هشدار رسمی بررسی کنید.","warn"],"BELOW_RUNTIME_FIX":["Installed shared runtime is below an explicitly corroborated fix version.","Plan applicable runtime update and app restart/testing.","نسخه Runtime موجود روی دیسک از نسخه اصلاح‌شده تأییدشده پایین‌تر است.","به‌روزرسانی Runtime و آزمایش برنامه را هماهنگ کنید؛ نسخه در حال اجرا را هم بررسی کنید.","warn"],"RUNTIME_FIX_VERSION_MET":["Installed shared runtime meets a corroborated fixed version.","Verify actual loaded runtime and app-specific exposure.","نسخه Runtime نصب‌شده به نسخه اصلاح‌شده اعلام‌شده رسیده است.","مطمئن شوید برنامه واقعاً از همین نسخه استفاده می‌کند و سایر شرایط هشدار را بررسی کنید.","good"],"OUT_OF_SUPPORT":["Runtime channel is beyond published support.","Plan migration to a supported channel.","دوره پشتیبانی این نسخه اصلی Runtime پایان یافته است.","مهاجرت به نسخه تحت پشتیبانی را با آزمایش سازگاری برنامه برنامه‌ریزی کنید.","warn"],"UPDATE_AVAILABLE":["An installed runtime is older than the latest recorded channel patch.","Review side-by-side versions and update applicable applications.","نسخه Runtime نصب‌شده از آخرین نسخه ثبت‌شده همان شاخه قدیمی‌تر است.","بررسی کنید کدام برنامه از این نسخه استفاده می‌کند و نسخه مناسب را نصب کنید.","warn"],"LATEST_RECORDED_OR_NEWER":["Installed version is at least the recorded latest runtime.","Confirm metadata freshness and loaded version; not a CVE PASS.","نسخه موجود با آخرین نسخه ثبت‌شده برابر یا جدیدتر است.","از تازگی فهرست و نسخه مورد استفاده برنامه مطمئن شوید؛ این نتیجه به معنی رفع همه آسیب‌پذیری‌ها نیست.","good"],"RELEASE_DATA_UNAVAILABLE":["No usable release index was loaded.","Supply official metadata online or offline.","فهرست انتشار نسخه‌های Runtime در دسترس نیست.","فهرست رسمی مایکروسافت را به‌صورت آنلاین یا فایل آفلاین در اختیار ابزار قرار دهید.","warn"],"RELEASE_VERSION_REVIEW":["The recorded release version cannot be compared safely.","Verify product and official metadata.","نسخه ثبت‌شده در فهرست به شکل قابل مقایسه نیست.","نسخه محصول و اطلاعات رسمی انتشار را بررسی کنید.","warn"],"CHANNEL_NOT_LISTED":["Installed channel is missing or ambiguous in the selected index.","Review official support information.","شاخه نسخه نصب‌شده در فهرست انتخاب‌شده پیدا نشده یا اطلاعات آن مبهم است.","وضعیت پشتیبانی را در مستند رسمی مایکروسافت بررسی کنید.","warn"],"PRERELEASE_OR_VERSION_REVIEW":["Prerelease or nonstandard version; stable comparison not asserted.","Check its support and advisory conditions separately.","نسخه پیش‌انتشار یا دارای قالب غیرمعمول است و با نسخه پایدار مقایسه نشده است.","شرایط پشتیبانی و هشدارهای مربوط به همان نسخه را جداگانه بررسی کنید.","warn"],"INVENTORY_ONLY":["Component was observed; no component-specific security conclusion.","Review vendor release guidance and actual application usage.","وجود جزء ثبت شده، اما نتیجه امنیتی اختصاصی برای آن اعلام نشده است.","راهنمای انتشار سازنده و نحوه استفاده برنامه از این جزء را بررسی کنید.","neutral"]};
const info=k=>fields[k]||(discoveryFieldHelp[k]?discoveryFieldHelp[k].slice(0,3):[k,"Additional audit evidence.","Review the corresponding evidence and documentation."]);
function stateInfo(k,v){
 if(k==="Discovery_OSConfidence"&&["HIGH","MEDIUM","LOW"].includes(v))return ["OS classification confidence: "+v+".","Review source and candidates; verify locally if needed.",v==="HIGH"?"good":"warn"];
 if((k.startsWith("Discovery_")||k.startsWith("Extended_"))&&Object.prototype.hasOwnProperty.call(discoveryStatusHelp,String(v))){const d=discoveryStatusHelp[String(v)];return [d[0],d[1],d[4]]}
 if(k==="Discovery_IdentityConflict"&&v!==null&&v!==undefined)return String(v).toLowerCase()==="true"?["Conflicting identity evidence exists.","Verify the name and MAC candidates.","warn"]:["No conflicting evidence was recorded.","This does not independently confirm identity.","neutral"];
 if(v===null||v===undefined||v==="")return ["No value was collected or this field is not applicable.","Check the associated status and Notes. Blank never means False or zero.","neutral"];
 if(booleanFields.has(k)){const yes=String(v).toLowerCase()==="true";return yes?["The indicator is positive or needs review.","Read the independent reboot evidence; approve maintenance if needed.","warn"]:["This specific indicator is negative.","Review other indicators and coverage before drawing conclusions.","good"]}
 if(k==="MissingSecurity"||k==="HiddenSecurity"||k==="HighFindingsCount"){return Number(v)>0?["One or more items require attention.","Open detailed evidence and prioritize validated findings or applicable updates.","bad"]:["No items counted by this completed collection.","Confirm coverage before relying on zero.","good"]}
 if(k==="FindingsCount"||k==="MissingSoftware"){return ["Number of items reported by the relevant collection.","Read the detailed records and verify collection coverage.","neutral"]}
 if(String(v).startsWith("PARTIAL_OR_FAILED_"))return ["WUA returned an incomplete or failed operation result code.","Review Notes and retry through an approved update source.","warn"];
 if(String(v).startsWith("FILE_BASELINE"))return ["File baseline evidence exists, but package identity requires verification.","Check the applicable servicing branch and component package.","warn"];
 return statusHelp[String(v)]||["Observed value: "+String(v),info(k)[2],"neutral"];
}
let sortKey="Target",ascending=true,selectedRows=[],helpLanguage="en",activeHelp=null;
function stateInfoFa(k,v){
 if(k==="Discovery_OSConfidence"&&["HIGH","MEDIUM","LOW"].includes(v))return ["میزان اطمینان به تشخیص سیستم‌عامل: "+({HIGH:"بالا",MEDIUM:"متوسط",LOW:"پایین"}[v])+".","منبع تشخیص و گزینه‌های احتمالی را بررسی کنید؛ در صورت نیاز سیستم‌عامل را روی خود دستگاه تأیید کنید."];
 if((k.startsWith("Discovery_")||k.startsWith("Extended_"))&&Object.prototype.hasOwnProperty.call(discoveryStatusHelp,String(v))){const d=discoveryStatusHelp[String(v)];return [d[2],d[3]]}
 if(k==="Discovery_IdentityConflict"&&v!==null&&v!==undefined)return String(v).toLowerCase()==="true"?["بین اطلاعات هویتی دستگاه اختلاف وجود دارد.","نام‌ها و آدرس‌های MAC پیدا شده را بررسی کنید."]:["اختلافی در اطلاعات جمع‌آوری‌شده ثبت نشده است.","این نتیجه به‌تنهایی هویت دستگاه را تأیید نمی‌کند."];
 if(v===null||v===undefined||v==="")return ["اطلاعات این مورد در دسترس نیست یا این بررسی برای سرور کاربرد ندارد.","وضعیت مرتبط و ستون Notes را بررسی کنید. مقدار خالی به معنی False یا صفر نیست."];
 if(booleanFields.has(k))return String(v).toLowerCase()==="true"?["این بررسی نشانه‌ای از نیاز به Restart یا بررسی بیشتر پیدا کرده است.","علت را در RebootEvidence ببینید و فقط در صورت تأیید نیاز، راه‌اندازی مجدد را هماهنگ کنید."]:["این بررسی نشانه‌ای از نیاز به Restart پیدا نکرده است.","قبل از نتیجه‌گیری، سایر بررسی‌ها و میزان کامل بودن اطلاعات را مرور کنید."];
 if(["MissingSecurity","HiddenSecurity","HighFindingsCount"].includes(k)){
  if(Number(v)>0){
   if(k==="HighFindingsCount")return ["تعداد یک یا چند یافته با اهمیت بالا ثبت شده است.","جزئیات Findings.csv را بخوانید و این موارد را در اولویت بررسی قرار دهید."];
   if(k==="HiddenSecurity")return ["یک یا چند آپدیت امنیتی در فهرست آپدیت‌های مخفی قرار دارد.","در MissingUpdates.csv علت مخفی بودن هر وصله را بررسی کنید و درباره نصب آن تصمیم بگیرید."];
   return ["یک یا چند آپدیت امنیتی یا بحرانی برای نصب پیشنهاد شده است.","جزئیات MissingUpdates.csv را بررسی و نصب وصله‌های مناسب را هماهنگ کنید."];
  }
  return ["در این بررسی موردی از این نوع گزارش نشده است.","قبل از اتکا به عدد صفر، مطمئن شوید بررسی مربوط با موفقیت و به‌طور کامل انجام شده است."];
 }
 if(["FindingsCount","MissingSoftware"].includes(k))return ["این عدد تعداد مواردی است که در بررسی مربوط ثبت شده‌اند.","جزئیات گزارش را بخوانید تا نوع موارد و ضرورت اقدام درباره آن‌ها مشخص شود."];
 if(String(v).startsWith("PARTIAL_OR_FAILED_"))return ["جست‌وجوی Windows Update کامل نشده یا با خطا پایان یافته است.","Notes را بخوانید و پس از بررسی دسترسی به منبع آپدیت، جست‌وجو را تکرار کنید."];
 if(String(v).startsWith("FILE_BASELINE"))return ["نسخه فایل با معیار موردنظر مطابقت دارد، اما شماره دقیق بسته نصب‌شده هنوز تأیید نشده است.","بسته مخصوص نسخه Framework و شاخه به‌روزرسانی آن را بررسی کنید."];
 return statusHelpFa[String(v)]||["مقدار گزارش‌شده: "+String(v),(fieldsFa[k]||(discoveryFieldHelp[k]?discoveryFieldHelp[k].slice(3,5):["","اطلاعات مربوط به این ستون را بررسی کنید."]))[1]];
}
function paintHelp(){
 if(!activeHelp)return;
 const {k,v,hasValue}=activeHelp,m=info(k),fa=helpLanguage==="fa",translated=fieldsFa[k]||(discoveryFieldHelp[k]?discoveryFieldHelp[k].slice(3,5):["اطلاعات تکمیلی درباره سرور.","جزئیات این مورد را در گزارش بررسی کنید."]);
 byId("helpTitle").textContent=m[0]+" ("+k.replace(/^(Discovery|Extended)_/,"")+")";
 byId("helpDescription").textContent=fa?translated[0]:m[1];byId("helpAction").textContent=fa?translated[1]:m[2];
 byId("helpStateBlock").hidden=!hasValue;
 if(hasValue){const h=fa?stateInfoFa(k,v):stateInfo(k,v);byId("helpValue").textContent=v===null||v===undefined||v===""?"Not available":String(v);byId("helpMeaning").textContent=h[0];byId("helpNext").textContent=h[1]}
 for(const id of ["helpDescription","helpAction","helpMeaning","helpNext"]){byId(id).dir=fa?"rtl":"ltr";byId(id).lang=fa?"fa":"en"}
 for(const id of ["helpLang","helpLangTop"]){const b=byId(id);b.textContent=fa?"Help: English":"Help: فارسی";b.setAttribute("aria-pressed",String(fa))}
}
function toggleHelpLanguage(){helpLanguage=helpLanguage==="en"?"fa":"en";paintHelp();for(const id of ["helpLang","helpLangTop"]){byId(id).textContent=helpLanguage==="fa"?"Help: English":"Help: فارسی";byId(id).setAttribute("aria-pressed",String(helpLanguage==="fa"))}}
function el(tag,txt,cls){const n=document.createElement(tag);if(txt!==undefined)n.textContent=txt;if(cls)n.className=cls;return n}
function showHelp(k,v,hasValue){
 activeHelp={k,v,hasValue};paintHelp();
 const d=byId("helpDialog");if(typeof d.showModal==="function"){if(!d.open)d.showModal()}else{d.setAttribute("open","")}
}
function helpButton(k,v,hasValue){const b=el("button","?","help");b.type="button";b.title="Explain "+info(k)[0]+(hasValue?" value":"");b.setAttribute("aria-label",b.title);b.addEventListener("click",e=>{e.stopPropagation();showHelp(k,v,hasValue)});return b}
function setVisible(list){visible.clear();list.forEach(k=>{if(keys.includes(k))visible.add(k)});visible.add("Target");renderColumns();render()}
function renderColumns(){const box=byId("columnGrid");box.replaceChildren();for(const k of order){const label=el("label"),cb=el("input");cb.type="checkbox";cb.checked=visible.has(k);cb.disabled=k==="Target";cb.addEventListener("change",()=>{if(cb.checked)visible.add(k);else visible.delete(k);render()});label.append(cb,el("span",info(k)[0]));label.append(helpButton(k,null,false));box.append(label)}}
function applyFilter(){const q=byId("query").value.trim().toLowerCase(),st=byId("status").value;return rows.filter(r=>(!st||r.Overall===st)&&(!q||Object.values(r).some(v=>v!==null&&String(v).toLowerCase().includes(q))))}
function compare(a,b){const x=a[sortKey],y=b[sortKey],blank=v=>v===null||v===undefined||v==="";if(blank(x)&&blank(y))return 0;if(blank(x))return 1;if(blank(y))return -1;let c;if(typeof x==="number"&&typeof y==="number")c=x-y;else c=String(x).localeCompare(String(y),undefined,{numeric:true,sensitivity:"base"});return ascending?c:-c}
function render(){
 selectedRows=applyFilter().sort(compare);
 const cols=order.filter(k=>visible.has(k));const head=byId("tableHead"),body=byId("tableBody");head.replaceChildren();body.replaceChildren();
 const tr=el("tr");for(const k of cols){const th=el("th");th.scope="col";const b=el("button",info(k)[0]+(k===sortKey?(ascending?" ▲":" ▼"):""),"headsort");b.title="Sort by "+info(k)[0];b.onclick=()=>{if(sortKey===k)ascending=!ascending;else{sortKey=k;ascending=true}render()};if(k===sortKey)th.setAttribute("aria-sort",ascending?"ascending":"descending");th.append(b,helpButton(k,null,false));tr.append(th)}head.append(tr);
 const fragment=document.createDocumentFragment();for(const r of selectedRows){const row=el("tr");for(const k of cols){const v=r[k];const td=el("td");const empty=v===null||v===undefined||v==="";const isStatus=statusFields.has(k)||["FindingsCount","HighFindingsCount","MissingSecurity","MissingSoftware","HiddenSecurity"].includes(k);
 if(longFields.has(k)){td.classList.add("long");if(!empty){const d=el("details"),sum=el("summary",k==="Notes"?"Show notes":"Show evidence");d.append(sum,el("p",String(v)));td.append(d)}else td.append(el("span","—","empty"))}
 else if(isStatus){const h=stateInfo(k,v);let label=empty?"—":String(v);if(k==="Framework"&&!empty&&v!=="UNKNOWN"&&v!=="OLDER")td.append(el("span",label));else td.append(el("span",label,"state "+h[2]));td.append(helpButton(k,v,true))}
 else td.append(el("span",empty?"—":String(v),empty?"empty":""));
 row.append(td)}fragment.append(row)}body.append(fragment);
 if(!selectedRows.length){const rr=el("tr"),td=el("td","No matching targets.");td.colSpan=cols.length;rr.append(td);body.append(rr)}
 byId("rowCount").textContent=selectedRows.length+" of "+rows.length+" targets | "+cols.length+" of "+keys.length+" columns";
 for(const b of byId("metrics").querySelectorAll("button"))b.classList.toggle("active",b.dataset.filter===byId("status").value);
}
function download(name,content){const blob=new Blob([content],{type:"application/json;charset=utf-8"}),url=URL.createObjectURL(blob),a=el("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
function initDiscovery(){
 if(!networkData.Metadata||networkData.Metadata.Status==="NOT_RUN")return;
 const section=byId("discoverySection"),body=byId("discoveryRows"),head=byId("discoveryHead"),filter=byId("discoveryFilter"),query=byId("discoveryQuery"),osFilter=byId("discoveryOSFilter");
 section.hidden=false;
 const meta=networkData.Metadata,devices=Array.isArray(networkData.Hosts)?networkData.Hosts:(networkData.Hosts?[networkData.Hosts]:[]);
 byId("discoveryMeta").textContent=meta.Status+" | "+(meta.AddressCount||0)+" scoped addresses | "+devices.length+" observed devices | "+(meta.RespondedCount||0)+" responded | "+(meta.NamedCount||0)+" named | "+(meta.ProbeMethod||"")+" | AD: "+(meta.ADCatalogStatus||"");
 osFilter.value=meta.WindowsOnly?"windows":"all";
 byId("discoveryScope").textContent="Scopes: "+(meta.Scopes||[]).join(", ")+" | OS detection: "+(meta.OSDetectionStatus||"NOT_REQUESTED")+" | Windows: "+(meta.WindowsCount||0)+" | Unknown OS: "+(meta.UnknownOSCount||0);
 byId("discoveryDetails").textContent=JSON.stringify(meta,null,2);
 const cols=["IPAddress","HostName","OSFamily","OperatingSystem","OSConfidence","OSDetectionStatus","FQDN","NetBIOSName","MACAddress","ADMatchStatus","AuditStatus","OnlineStatus","HostNameSource","HostNameConfidence","IdentityConflict","DiscoverySources"];
 const tr=el("tr");for(const key of cols){const th=el("th",key);th.append(helpButton("Discovery_"+key,null,false));tr.append(th)}tr.append(el("th","Details"));head.append(tr);
 function draw(){
  const q=query.value.trim().toLowerCase(),mode=filter.value;body.replaceChildren();
  const matches=devices.filter(r=>(osFilter.value==="all"||(osFilter.value==="windows"&&r.OSFamily==="Windows")||(osFilter.value==="unknown"&&r.OSFamily==="Unknown")||(osFilter.value==="other"&&r.OSFamily!=="Windows"&&r.OSFamily!=="Unknown"))&&(mode==="all"|| (mode==="unaudited"&&r.AuditStatus!=="AUDIT_RESULT_AVAILABLE") || (mode==="noad"&&r.ADMatchStatus==="NO_AD_MATCH") || (mode==="unresolved"&&!["AD_FQDN_MATCH","AD_SHORT_NAME_MATCH"].includes(r.ADMatchStatus)))&&(!q||Object.values(r).some(v=>v!==null&&String(v).toLowerCase().includes(q))));
  const fragment=document.createDocumentFragment();for(const r of matches){const row=el("tr");for(const k of cols){const td=el("td",r[k]===null||r[k]===undefined||r[k]===""?"—":String(r[k]));if(["ADMatchStatus","AuditStatus","OnlineStatus","HostNameConfidence","IdentityConflict","OSFamily","OSConfidence","OSDetectionStatus"].includes(k)){const h=stateInfo("Discovery_"+k,r[k]);td.replaceChildren(el("span",r[k]===null||r[k]===undefined||r[k]===""?"—":String(r[k]),"state "+h[2]),helpButton("Discovery_"+k,r[k],true));}row.append(td)}const td=el("td"),d=el("details");d.append(el("summary","Show details"),el("pre",JSON.stringify(r,null,2)));td.append(d);row.append(td);fragment.append(row)}body.append(fragment);
  byId("discoveryCount").textContent=matches.length+" of "+devices.length+" observed devices";
 }
 filter.onchange=draw;osFilter.onchange=draw;query.oninput=draw;byId("downloadDiscovery").onclick=()=>download("NetworkDiscovery.json",bytesFromBase64("network-data"));draw();
}
function initExtended(){
 const m=extendedData.Metadata;
 byId("extendedMeta").textContent=m.Status+" | "+m.AdvisoryCount+" selected CVEs | "+m.ProductRuleCount+" product/fix entries";
 byId("extendedSources").textContent=JSON.stringify(m,null,2);
 byId("downloadExtended").onclick=()=>download("ExtendedAssessment.json",bytesFromBase64("extended-data"));
 const configs=[["cve",extendedData.Assessments,["Target","CVE","Title","Severity","Product","InstalledVersion","KB","FixedBuild","Status","Evidence"]],["runtime",extendedData.Runtimes,["Target","Product","Version","Architecture","LatestRuntime","EndOfSupport","Status"]],["hosting",extendedData.Hosting,["Target","Kind","Name","Version","Path","Status"]]];
 for(const [id,items,cols] of configs){
  const list=Array.isArray(items)?items:[],head=byId(id+"Head"),body=byId(id+"Body"),query=byId(id+"Query");
  const tr=el("tr");for(const c of cols){const th=el("th",c);th.append(helpButton("Extended_"+c,null,false));tr.append(th)}head.append(tr);
  function draw(){const q=query.value.toLowerCase();body.replaceChildren();let matches=list.filter(r=>!q||Object.values(r).some(v=>String(v??"").toLowerCase().includes(q)));const frag=document.createDocumentFragment();for(const r of matches.slice(0,2000)){const row=el("tr");for(const c of cols){const td=el("td",String(r[c]??"—"));if(c==="Status"){const h=stateInfo("Extended_Status",r[c]);td.replaceChildren(el("span",String(r[c]??"—"),"state "+h[2]),helpButton("Extended_Status",r[c],true))}row.append(td)}frag.append(row)}body.append(frag);byId(id+"Count").textContent=Math.min(matches.length,2000)+" of "+matches.length+" matching rows (full data in JSON/CSV)";}
  query.oninput=draw;draw();
 }
}
function init(){
 const status=byId("status"),metrics=byId("metrics");const counts=new Map();for(const r of rows){const key=r.Overall||"UNKNOWN";counts.set(key,(counts.get(key)||0)+1)}
 const total=el("button",undefined,"metric");total.dataset.filter="";total.append(el("strong",String(rows.length)),el("span","All targets"));total.onclick=()=>{status.value="";render()};metrics.append(total);
 for(const [key,n] of [...counts].sort((a,b)=>a[0].localeCompare(b[0]))){const option=el("option",key);option.value=key;status.append(option);const b=el("button",undefined,"metric");b.dataset.filter=key;b.append(el("strong",String(n)),el("span",key));b.title=stateInfo("Overall",key)[0];b.onclick=()=>{status.value=key;render()};metrics.append(b)}
 byId("query").addEventListener("input",render);status.addEventListener("change",render);byId("resetCols").onclick=()=>setVisible(defaults);byId("allCols").onclick=()=>setVisible(order);byId("downloadFull").onclick=()=>download("Details.json",bytesFromBase64("full-data"));byId("downloadFiltered").onclick=()=>download("Servers-filtered.json",JSON.stringify(selectedRows,null,2));byId("closeHelp").onclick=()=>{const d=byId("helpDialog");if(typeof d.close==="function")d.close();else d.removeAttribute("open")};
 byId("helpLang").onclick=toggleHelpLanguage;byId("helpLangTop").onclick=toggleHelpLanguage;
 renderColumns();render();initDiscovery();initExtended();
}
init();
</script>
'@
$body=@"
<div class="top"><div><h1>IIS Security Auditor v2.7-preview</h1><p class="meta">Baseline: 2026-12-16 &nbsp; | &nbsp; Report: $runTime &nbsp; | &nbsp; Controller time zone: $controllerZone</p><p class="meta">Displayed target timestamps use each server's local Windows time (YYYY-MM-DD HH:mm).</p></div><div class="toolbar"><button id="helpLangTop" type="button" aria-pressed="false">Help: فارسی</button><button id="downloadFull" class="primary" type="button">Download full JSON</button><button id="downloadFiltered" type="button">Download filtered JSON</button></div></div>
<div class="cards" id="metrics"></div>
<section class="panel"><h2>Server audit results</h2>
<div class="toolbar"><input id="query" class="search" aria-label="Search all fields" placeholder="Search all fields, servers, CVEs, notes"><select id="status" aria-label="Filter by overall status"><option value="">All statuses</option></select></div>
<details class="columnbox"><summary>Choose columns</summary><div class="toolbar" style="margin-top:10px"><button id="resetCols" type="button">Essential columns</button><button id="allCols" type="button">Show all columns</button></div><div class="colgrid" id="columnGrid"></div></details>
<p id="rowCount" class="count"></p>
<div id="servers"><table aria-label="Server audit results"><thead id="tableHead"></thead><tbody id="tableBody"></tbody></table></div>
<noscript><p>JavaScript is required for this offline dashboard. Open Servers.csv or Details.json for the same data.</p></noscript>
</section>
<section class="panel"><div class="top"><div><h2>MSRC and modern .NET — preview assessment</h2><p id="extendedMeta" class="meta"></p></div><button id="downloadExtended" type="button">Download extended JSON</button></div><p>Separate from the legacy three-CVE baseline. KB/build evidence does not establish activation or absence of compromise. Product mapping review and unknown are not PASS.</p><p dir="rtl" lang="fa">این بخش تکمیلی است و نتیجه سه آسیب‌پذیری قبلی را تغییر نمی‌دهد. اگر محصول یا شاخه به‌روزرسانی دقیقاً قابل تطبیق نباشد، ابزار نتیجه قطعی اعلام نمی‌کند. نصب وصله به معنی رفع آثار نفوذ قبلی نیست.</p><details><summary>Sources and coverage</summary><pre id="extendedSources" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto"></pre></details><h3>CVE assessments</h3><input class="search" id="cveQuery" aria-label="Search CVE assessments" placeholder="Search CVE assessments"><p class="count" id="cveCount"></p><div style="overflow:auto;max-height:55vh"><table><thead id="cveHead"></thead><tbody id="cveBody"></tbody></table></div><h3>Shared .NET runtimes</h3><input class="search" id="runtimeQuery" aria-label="Search Shared .NET runtimes" placeholder="Search Shared .NET runtimes"><p class="count" id="runtimeCount"></p><div style="overflow:auto;max-height:55vh"><table><thead id="runtimeHead"></thead><tbody id="runtimeBody"></tbody></table></div><h3>Hosting bundles and ANCM</h3><input class="search" id="hostingQuery" aria-label="Search Hosting bundles and ANCM" placeholder="Search Hosting bundles and ANCM"><p class="count" id="hostingCount"></p><div style="overflow:auto;max-height:55vh"><table><thead id="hostingHead"></thead><tbody id="hostingBody"></tbody></table></div></section>
<section class="panel" id="discoverySection" hidden><div class="top"><div><h2>Network discovery — devices and audit coverage</h2><p class="meta" id="discoveryMeta"></p><p class="meta" id="discoveryScope"></p></div><button id="downloadDiscovery" type="button">Download discovery JSON</button></div>
<p class="notice">Discovery is not a security audit. Names and MAC addresses may be stale or conflict; the details include sources and name candidates. An AD name match is not proof of domain membership; no match is not proof of workgroup membership. A device observed only in a cache or lease may be offline. Nonresponding addresses are not listed as offline. OS fingerprints are estimates; Windows-only is a display filter. All devices remain in the full discovery JSON and CSV.</p>
<div class="toolbar"><input id="discoveryQuery" class="search" aria-label="Search discovered devices" placeholder="Search IP, host name or evidence"><select id="discoveryFilter" aria-label="Discovery filter"><option value="unaudited">No IP-matched audit result</option><option value="noad">No AD match</option><option value="unresolved">No AD match / unresolved identity</option><option value="all">All observed devices</option></select><select id="discoveryOSFilter" aria-label="Operating system filter"><option value="all">All operating systems</option><option value="windows">Windows only</option><option value="unknown">Unknown OS</option><option value="other">Other operating systems</option></select></div>
<p class="count" id="discoveryCount"></p><div style="overflow:auto;max-height:65vh"><table aria-label="Network discovery"><thead id="discoveryHead"></thead><tbody id="discoveryRows"></tbody></table></div>
<details><summary>Discovery scope, sources and limitations</summary><p dir="rtl" lang="fa">این بخش تجهیزات مشاهده‌شده در شبکه را نشان می‌دهد، نه نتیجه ممیزی امنیتی آن‌ها. نبود نام در AD به معنی عضو نبودن دستگاه در دامین نیست. اگر دستگاه ممیزی نشده باشد، برای بررسی آن باید جداگانه با دسترسی مجاز اقدام کنید. پاسخ ندادن به Ping نیز به معنی خاموش بودن نیست.</p><pre id="discoveryDetails" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:360px;overflow:auto"></pre></details></section>
<details class="panel notice"><summary>How to interpret this report and its limitations</summary>
<p>Patch evidence is not proof of no compromise: verify incident evidence separately. Unknown CVE baselines remain REVIEW; verify OS applicability against official guidance. WUA reflects the configured update source (including WSUS approvals). Blank PendingReboot means incomplete evidence, not False. Target times are displayed in local Windows time to the minute; exact UTC values remain available in optional columns and JSON. Date-only QFE evidence has no inferred time. Worker versions describe backing files, not memory integrity.</p>
<p>The full JSON includes all targets and detailed findings, files, apps, workers and missing updates. Filtered JSON includes complete summary records for the currently matching targets, irrespective of visible columns. Protect reports as confidential infrastructure data.</p>
<p>Use the ? button beside a column or status to see its meaning and recommended action. See Findings.csv, Files.csv, Apps.csv, Workers.csv, MissingUpdates.csv and Details.json for detailed evidence.</p></details>
<dialog id="helpDialog" aria-labelledby="helpTitle"><div class="toolbar" style="justify-content:flex-end"><button id="helpLang" type="button" aria-pressed="false">Help: فارسی</button><button id="closeHelp" type="button">Close</button></div><h2 id="helpTitle"></h2><p id="helpDescription"></p><p class="label">Recommended action</p><p id="helpAction"></p><div id="helpStateBlock" hidden><hr><p class="label">Observed status / value</p><p class="value" id="helpValue"></p><p id="helpMeaning"></p><p class="label">What to do</p><p id="helpNext"></p></div></dialog>
<script id="summary-data" type="application/octet-stream">$summaryB64</script>
<script id="full-data" type="application/octet-stream">$fullB64</script>
<script id="network-data" type="application/octet-stream">$networkB64</script>
<script id="extended-data" type="application/octet-stream">$extendedB64</script>
$script
"@
ConvertTo-Html -Head $head -Body $body -Title 'IIS Security Audit v2.7-preview' | Set-Content -Path (Join-Path $OutputDirectory 'Report.html') -Encoding UTF8
if ($OpenReport) {Invoke-Item (Join-Path $OutputDirectory 'Report.html')}
