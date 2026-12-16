#requires -Version 5.1
<#
.SYNOPSIS
  Version 2.4 | Windows patch and IIS security audit, baseline 2026-12-16.
  No OS allowlist for inventory/WUA. Unknown CVE baselines remain REVIEW.
  Requires Windows PowerShell 5.1 or compatible Windows host.
  References: https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
  https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519/
  File version thresholds cross-checked against https://github.com/peterschmidtdk/NemesIIS-Scan (third-party matrix).
  Run locally or centrally via Kerberos/WinRM. No updates installed or rebooted.
  Default: local full audit; use -FastOnly to skip online WUA search.
  Optional -LocalWuaCollector uses a temporary local SYSTEM task for the reboot flag only.
  WUA results reflect the configured update source, not the entire MS catalog.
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
    [switch]$ThreatHunt,
    [ValidateRange(1,90)][int]$HuntDays = 30,
    [switch]$OpenReport,
    [ValidateRange(1,32)][int]$ThrottleLimit = 12,
    [ValidateRange(30,3600)][int]$BatchTimeoutSeconds = 600,
    [string]$OutputDirectory = (Join-Path $PWD ('IIS-Audit-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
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
        IPAddress=''; IPv6Address=''; IPInventoryStatus='NOT_CHECKED';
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
        $r.OS = $cim.Caption; $r.Edition = $os.EditionID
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

$targets = @()
if ($PSCmdlet.ParameterSetName -eq 'Local') { $targets = @($env:COMPUTERNAME) }
elseif ($PSCmdlet.ParameterSetName -eq 'Names') { $targets = @($ComputerName | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) }
else {
    Import-Module ActiveDirectory -ErrorAction Stop
    $ad = @{ Filter='Enabled -eq $true -and OperatingSystem -like "*Windows Server*"'; Properties=@('DNSHostName','OperatingSystem') }
    if ($AllDomainComputers) {$ad.Filter='Enabled -eq $true'}
    if ($SearchBase) { $ad.SearchBase = $SearchBase }
    if ($Credential) { $ad.Credential = $Credential }
    # All enabled Windows Server objects are included, even if AD OS data is stale.
    $targets = @(Get-ADComputer @ad | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } } | Sort-Object -Unique)
}
if (-not $targets.Count) { throw 'No target computers found. Check scope / AD permissions.' }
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
    $rows.ToArray() | Export-Csv -Path (Join-Path $OutputDirectory 'Servers.csv') -NoTypeInformation -Encoding UTF8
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
$rows | Select-Object Target,IIS,Build,Framework,WindowsStatus,DotNetStatus,SecurityPatchRestartStatus,GeneralRebootStatus,WuaRebootStatus,ScanStatus,Overall | Format-Table -AutoSize
Write-Host "`nSummary:" -ForegroundColor Cyan
$rows | Group-Object Overall | Select-Object Count,Name | Format-Table -AutoSize
Write-Host "Reports saved to: $OutputDirectory" -ForegroundColor Cyan

# Final local reports. No remote upload, external scripts, or network dependencies.
# Base64 embeds the exact JSON safely: hostile hostnames, event text and paths are data,
# never interpreted as HTML/JS. Export includes ALL targets and all detailed evidence.
$fullJson=ConvertTo-Json -InputObject ($details.ToArray()) -Depth 10
$fullJson | Set-Content -Path (Join-Path $OutputDirectory 'Details.json') -Encoding UTF8
$summaryJson=ConvertTo-Json -InputObject ($rows.ToArray()) -Depth 5 -Compress
$summaryB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($summaryJson))
$fullB64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($fullJson))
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
const keys=[...new Set(rows.flatMap(r=>Object.keys(r)))];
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
  "نام سروری که برای ممیزی مشخص شده است.",
  "مطمئن شوید سرور در محدوده مجاز ممیزی و فهرست فعلی تجهیزات قرار دارد."
 ],
 "Overall": [
  "جمع‌بندی اولویت‌بندی‌شده ممیزی است؛ سایر ستون‌ها و یافته‌ها نیز ممکن است نیازمند اقدام باشند.",
  "راهنمای وضعیت را باز کنید و وصله‌ها، راه‌اندازی مجدد، پوشش بررسی و یافته‌ها را جداگانه بررسی کنید."
 ],
 "ComputerName": [
  "نام واقعی رایانه که Windows مقصد گزارش کرده است.",
  "در صورت اختلاف نام یا DNS، هویت سرور را با مقصد مقایسه کنید."
 ],
 "IPAddress": [
  "آدرس‌های IPv4 کارت‌های شبکه دارای IP روی سرور مقصد، به‌جز آدرس‌های Loopback و نامشخص.",
  "رابط مدیریتی یا سرویس موردنظر را بررسی کنید؛ داشتن چند IP طبیعی است. مقدار خالی نشانه قطعی اختلال شبکه نیست."
 ],
 "IPv6Address": [
  "آدرس‌های IPv6 کارت‌های شبکه مقصد، از جمله Link-local و به‌جز Loopback و آدرس نامشخص.",
  "در صورت استفاده از IPv6، رابط و محدوده آدرس را بررسی کنید. اطلاعات شبکه محرمانه است."
 ],
 "IPInventoryStatus": [
  "وضعیت جمع‌آوری آدرس‌های کارت شبکه از خود سرور.",
  "در صورت عدم دسترسی، CIM محلی را بررسی کنید. سروری که اسکن از راه دور آن ناموفق است، IP تأییدشده ندارد."
 ],
 "ScanTimeLocal": [
  "زمان محلی جمع‌آوری اطلاعات روی سرور مقصد، تا دقیقه.",
  "تازگی گزارش و منطقه زمانی سرور را بررسی کنید."
 ],
 "TimeZone": [
  "شناسه منطقه زمانی Windows سرور مقصد؛ Active Directory منطقه زمانی ذاتی واحد ندارد.",
  "مطمئن شوید سرورهای دامین از منطقه زمانی مورد انتظار استفاده می‌کنند."
 ],
 "TimeZoneOffset": [
  "اختلاف زمان سرور با UTC هنگام اسکن؛ ممکن است با زمان رویدادهای قدیمی متفاوت باشد.",
  "برای مقایسه دقیق زمان‌ها بین مناطق زمانی، از فیلدهای خام UTC استفاده کنید."
 ],
 "ScanTimeUtc": [
  "زمان دقیق جمع‌آوری به UTC برای پردازش ماشینی.",
  "برای یکپارچه‌سازی و مقایسه زمانی بین سرورها استفاده کنید."
 ],
 "BaselineDate": [
  "تاریخ معیارهای CVE تعبیه‌شده در ابزار.",
  "با انتشار وصله جدید، راهنمای سازنده و به‌روزرسانی معیارها را بررسی کنید."
 ],
 "OS": [
  "نام محصول Windows گزارش‌شده توسط سیستم‌عامل.",
  "چرخه پشتیبانی، ویرایش و شاخه به‌روزرسانی را بررسی کنید."
 ],
 "Edition": [
  "شناسه ویرایش Windows.",
  "تطابق معیار امنیتی با ویرایش و شاخه به‌روزرسانی را بررسی کنید."
 ],
 "Build": [
  "شماره Build و شماره بازبینی Windows.",
  "با RequiredBuild و شاخه رسمی قابل اعمال مقایسه کنید."
 ],
 "RequiredBuild": [
  "حداقل Build مورد انتظار طبق معیار تعبیه‌شده.",
  "اگر نسخه پایین‌تر است، قابلیت اعمال وصله را تأیید و به‌روزرسانی مجاز را نصب کنید."
 ],
 "IIS": [
  "وضعیت شناسایی نصب IIS یا قابلیت مربوطه.",
  "در وضعیت نامشخص، نقش IIS و دسترسی را بررسی کنید. در صورت عدم نصب، بررسی‌های اختصاصی IIS ممکن است موضوعیت نداشته باشند."
 ],
 "Framework": [
  "خانواده نسخه واقعی .NET Framework نصب‌شده بر اساس Release.",
  "پشتیبانی نسخه و شاخه به‌روزرسانی آن را بررسی کنید."
 ],
 "Release": [
  "مقدار Release در رجیستری .NET Framework 4.x.",
  "با مستندات رسمی مایکروسافت نسخه واقعی Runtime را شناسایی کنید."
 ],
 "DotNetVersion": [
  "رشته نسخه ثبت‌شده در رجیستری Framework.",
  "همراه با Release و شواهد فایل System.Web بررسی کنید."
 ],
 "SystemWeb64": [
  "نسخه فایل System.Web.dll در Framework شصت‌وچهار بیتی.",
  "با حداقل نسخه مربوط در Files.csv مقایسه کنید."
 ],
 "SystemWeb32": [
  "نسخه فایل System.Web.dll در Framework سی‌ودو بیتی.",
  "با حداقل نسخه مربوط در Files.csv مقایسه کنید و App Poolهای سی‌ودو بیتی را در نظر بگیرید."
 ],
 "WindowsKB": [
  "شماره KB مورد انتظار برای معیار Windows.",
  "وصله نصب‌شده یا جایگزین تجمعی آن را با مستندات سازنده تطبیق دهید."
 ],
 "WindowsKBEvidence": [
  "شواهد QFE یا Build مربوط به KB ویندوز.",
  "شاخه دقیق به‌روزرسانی و شواهد ناقص را بررسی کنید."
 ],
 "WindowsStatus": [
  "نتیجه ارزیابی معیار وصله Windows.",
  "شواهد وصله‌های ناقص یا تأییدنشده را بررسی کنید."
 ],
 "DotNetKB": [
  "شماره بسته اختصاصی مورد انتظار برای Framework شناسایی‌شده.",
  "نصب بسته و شاخه پشتیبانی‌شده آن را تأیید کنید."
 ],
 "DotNetKBEvidence": [
  "شواهد بسته اختصاصی یا نسخه فایل.",
  "QFE، CBS و نسخه فایل را با هم بررسی کنید؛ نسخه فایل به‌تنهایی هویت بسته را اثبات نمی‌کند."
 ],
 "DotNetStatus": [
  "نتیجه ارزیابی معیار وصله .NET.",
  "Files.csv را بررسی و در صورت پایین بودن نسخه، وصله مجاز و قابل اعمال را نصب کنید."
 ],
 "LastBoot": [
  "زمان محلی آخرین راه‌اندازی سرور، تا دقیقه.",
  "با زمان نصب وصله مقایسه کنید و در صورت نیاز با هماهنگی Restart انجام دهید."
 ],
 "LastBootUtc": [
  "زمان دقیق آخرین راه‌اندازی به UTC.",
  "برای مقایسه دقیق زمان‌ها بین مناطق زمانی استفاده کنید."
 ],
 "PendingReboot": [
  "جمع‌بندی سازگار با نسخه‌های قبل؛ True یعنی شاخص مثبت یا نیازمند بررسی، False مستلزم تکمیل بررسی عمومی است و مقدار خالی یعنی نامشخص.",
  "پیش از برنامه‌ریزی Restart، زمان نصب وصله، شاخص‌های عمومی و وضعیت Workerها را جداگانه بررسی کنید."
 ],
 "RestartStatus": [
  "جمع‌بندی قدیمی ترتیب زمانی و نیاز به Restart.",
  "علت را در ستون‌های مستقل Patch restart، General reboot و IIS worker restart بررسی کنید."
 ],
 "SecurityPatchRestartStatus": [
  "ترتیب زمانی نصب وصله‌های امنیتی مبنا نسبت به آخرین راه‌اندازی سرور.",
  "اگر Restart لازم است، اعتبار شواهد را بررسی و زمان توقف سرویس را هماهنگ کنید. وضعیت تأییدنشده به شواهد بیشتری نیاز دارد."
 ],
 "GeneralRebootStatus": [
  "وجود شاخص مثبت نیاز عمومی به راه‌اندازی مجدد در رجیستری یا WUA.",
  "RebootEvidence را بررسی کنید؛ نبود شاخص مثبت به معنی کامل بودن پوشش بررسی نیست."
 ],
 "WorkerRestartStatus": [
  "بررسی اینکه آیا Worker مشاهده‌شده IIS پیش از زمان نصب وصله شروع به کار کرده است.",
  "Worker قدیمی را بررسی و در صورت نیاز با هماهنگی Recycle یا Restart انجام دهید. نبود Worker قدیمی، سلامت حافظه را اثبات نمی‌کند."
 ],
 "WuaRebootStatus": [
  "نتیجه نهایی بررسی نیاز به Restart از WUA مستقیم یا Task محلی اختیاری.",
  "در صورت عدم دسترسی از راه دور، اجرای محلی یا LocalWuaCollector مجاز را استفاده کنید. تنظیمات DCOM و UAC را تضعیف نکنید."
 ],
 "WuaRebootSource": [
  "روش جمع‌آوری نتیجه نهایی WUA Reboot Flag.",
  "اگر Task محلی استفاده شده، LocalWuaCleanup را بررسی کنید."
 ],
 "WuaDirectStatus": [
  "نتیجه تلاش اولیه COM که مستقل از نتیجه نهایی ثبت می‌شود.",
  "اگر بررسی محلی موفق بوده، خطای دسترسی اولیه صرفاً اطلاعات تشخیصی است."
 ],
 "WuaDirectError": [
  "جزئیات خطای تلاش مستقیم اولیه.",
  "با WuaRebootStatus نهایی مقایسه کنید؛ محدودیت معمول WinRM مستلزم تغییر مجوزهای امنیتی نیست."
 ],
 "LocalWuaCleanup": [
  "نتیجه حذف Task موقت اختیاری WUA.",
  "در صورت خطا یا قطع اجرا، Task نام‌برده را روی مقصد بررسی و تنها پس از تأیید حذف کنید."
 ],
 "RebootEvidenceCoverage": [
  "پوشش چهار شاخص رجیستری و نتیجه WUA برای نیاز عمومی به Restart.",
  "پوشش ناقص یا ناموجود به شواهد تکمیلی نیاز دارد، نه Restart خودکار."
 ],
 "CBSRebootPending": [
  "شاخص RebootPending در رجیستری CBS.",
  "در صورت True، وضعیت سرویس‌دهی Windows را بررسی و Restart مجاز را برنامه‌ریزی کنید."
 ],
 "WindowsUpdateRebootRequired": [
  "شاخص RebootRequired در رجیستری Windows Update.",
  "در صورت True، آپدیت‌های معلق را بررسی و Restart را با هماهنگی انجام دهید."
 ],
 "PendingFileRenameOperations": [
  "شاخص عملیات معلق تغییر نام فایل؛ ممکن است ارتباطی با وصله امنیتی نداشته باشد.",
  "قبل از Restart، عملیات معلق و نرم‌افزار مسئول آن را بررسی کنید."
 ],
 "CBSPackagesPending": [
  "شاخص PackagesPending در CBS.",
  "بسته‌های در انتظار تکمیل و برنامه نگهداری را بررسی کنید."
 ],
 "WindowsPatchInstalledAt": [
  "تاریخ و زمان محلی نصب وصله Windows؛ در نبود زمان دقیق فقط تاریخ نمایش داده می‌شود.",
  "با LastBoot و WindowsPatchTimePrecision مقایسه کنید."
 ],
 "DotNetPatchInstalledAt": [
  "تاریخ و زمان محلی نصب بسته .NET؛ در نبود زمان دقیق فقط تاریخ نمایش داده می‌شود.",
  "با LastBoot و DotNetPatchTimePrecision مقایسه کنید."
 ],
 "WindowsPatchInstalledAtUtc": [
  "زمان دقیق UTC نصب وصله Windows، فقط در صورت وجود شواهد دقیق.",
  "برای پردازش ماشینی استفاده کنید؛ مقدار خالی به معنی نیمه‌شب نیست."
 ],
 "DotNetPatchInstalledAtUtc": [
  "زمان دقیق UTC نصب وصله .NET، فقط در صورت وجود شواهد دقیق.",
  "برای پردازش ماشینی استفاده کنید؛ مقدار خالی به معنی نیمه‌شب نیست."
 ],
 "DotNetParentKB": [
  "شماره بسته مادر مرتبط با معیار بسته اختصاصی .NET.",
  "ثبت رویداد بسته مادر به‌تنهایی نصب بسته اختصاصی را اثبات نمی‌کند."
 ],
 "DotNetComponentKB": [
  "شماره بسته اختصاصی Framework در معیار امنیتی.",
  "پیش از استفاده از زمان نصب بسته مادر، QFE یا بسته نصب‌شده CBS را تأیید کنید."
 ],
 "WindowsPatchTimePrecision": [
  "دقت زمان نصب Windows: دقیق، فقط تاریخ یا نامشخص.",
  "از تاریخ بدون ساعت، زمان دقیق استنباط نکنید."
 ],
 "DotNetPatchTimePrecision": [
  "دقت زمان نصب .NET: دقیق، فقط تاریخ یا نامشخص.",
  "از تاریخ بدون ساعت، زمان دقیق استنباط نکنید."
 ],
 "InstallEvidenceSource": [
  "منابع شواهد تعیین ترتیب زمانی نصب Windows و .NET.",
  "شماره KB تطبیق‌یافته، منبع و دقت را در InstallEvidence بررسی کنید."
 ],
 "WuaHistoryStatus": [
  "پوشش پرس‌وجوی تاریخچه نصب WUA.",
  "خطاها یا سقف تعداد رویدادها را بررسی کنید؛ Event Logها و CBS منابع مستقل هستند."
 ],
 "SystemEventStatus": [
  "پوشش رویداد ۱۹ WindowsUpdateClient در System Log.",
  "NO_EVENTS با خطای دسترسی متفاوت است؛ منابع دیگر را بررسی کنید."
 ],
 "OperationalEventStatus": [
  "پوشش رویداد ۱۹ در WindowsUpdateClient/Operational.",
  "حتی در Log فعال ممکن است رویداد مطابق وجود نداشته باشد."
 ],
 "CBSInventoryStatus": [
  "وضعیت جمع‌آوری فهرست بسته‌های Windows.",
  "در صورت عدم دسترسی، QFE و تاریخچه رویدادها را بررسی کنید؛ نبود اطلاعات قطعی نیست."
 ],
 "InstallEvidence": [
  "شماره بسته مادر یا اختصاصی تطبیق‌یافته، منبع، زمان و دقت شواهد نصب.",
  "با اطلاعات رسمی سازنده و شاخه به‌روزرسانی مقایسه کنید."
 ],
 "RebootEvidence": [
  "شواهد مثبت یا نیازمند بررسی در جمع‌بندی Restart.",
  "قبل از تصمیم برای Restart یا Recycle، علت هر مورد را بخوانید."
 ],
 "UpdateAssessment": [
  "نتیجه بررسی آنلاین آپدیت از منبع تنظیم‌شده.",
  "آپدیت‌های نصب‌نشده و پوشش محصولات و تأییدیه‌های WSUS را بررسی کنید."
 ],
 "CVE142748": [
  "معیار تاریخ‌دار CVE-2026-142748 مربوط به .NET و ASP.NET.",
  "شواهد نسخه فایل و بسته Framework را بررسی و وصله قابل اعمال را در صورت نیاز نصب کنید."
 ],
 "CVE105519": [
  "معیار تاریخ‌دار Windows برای CVE-2026-105519 مربوط به IIS.",
  "Build ویندوز و آپدیت تجمعی قابل اعمال را بررسی کنید."
 ],
 "CVE145705": [
  "معیار تاریخ‌دار CVE-2026-145705 مربوط به HTTP.sys.",
  "شاخه Windows و وصله تجمعی قابل اعمال را بررسی کنید."
 ],
 "Net35": [
  "وضعیت نصب قابلیت .NET Framework 3.5.",
  "در صورت نصب، معیار نسخه فایل و بسته اختصاصی آن را بررسی کنید."
 ],
 "Net35Status": [
  "ارزیابی فایل‌های قابل اعمال .NET 2.0/3.5.",
  "در صورت نامشخص بودن یا کمبود وصله، قابلیت و شواهد بسته را تأیید کنید."
 ],
 "FileStatus": [
  "ارزیابی نسخه فایل‌های System.Web مشاهده‌شده.",
  "Files.csv را بررسی کنید و فقط به یک معماری اکتفا نکنید."
 ],
 "WorkerStatus": [
  "پوشش مشاهده پردازش‌ها و ماژول‌های IIS.",
  "Workers.csv را بررسی کنید؛ نبود Worker فعال نسخه بارگذاری‌شده را اثبات نمی‌کند."
 ],
 "ConfigStatus": [
  "پوشش خواندن تنظیمات IIS، نه اثبات امن بودن تنظیمات.",
  "حتی در وضعیت SUCCESS، Apps.csv و Findings.csv را مرور کنید."
 ],
 "HuntStatus": [
  "پوشش بررسی محدود و اختیاری شواهد رخداد امنیتی.",
  "Findings.csv را بررسی و در صورت مشاهده موارد مشکوک از EDR و فرایند پاسخ به رخداد استفاده کنید."
 ],
 "FindingsCount": [
  "تعداد همه یافته‌های اطلاعاتی، نیازمند بررسی و با اهمیت بالا.",
  "Findings.csv را بررسی کنید؛ این عدد تعداد آسیب‌پذیری‌ها نیست."
 ],
 "HighFindingsCount": [
  "تعداد یافته‌های با شدت High، مستقل از وضعیت کلی.",
  "این یافته‌ها را در اولویت قرار دهید و پیش از اقدام شواهد واقعی را بررسی کنید."
 ],
 "UpdateSource": [
  "منبع تنظیم‌شده برای انتخاب آپدیت توسط WUA.",
  "محدوده محصولات و تأییدیه‌های WSUS یا Microsoft Update را بررسی کنید."
 ],
 "WSUS": [
  "آدرس سرویس WSUS تنظیم‌شده، در صورت وجود.",
  "تنظیمات سرور و محصولات مجاز را بررسی کنید؛ آدرس را محرمانه نگه دارید."
 ],
 "ScanStatus": [
  "پوشش و نتیجه جست‌وجوی آنلاین WUA.",
  "اگر اجرا نشده FastOnly را حذف کنید؛ در صورت شکست WUA محلی و منبع آپدیت را بررسی کنید."
 ],
 "MissingSecurity": [
  "تعداد آپدیت‌های امنیتی یا بحرانی ارائه‌شده؛ مقدار خالی یعنی جست‌وجوی موفق انجام نشده است.",
  "MissingUpdates.csv و برنامه مجاز نصب را بررسی کنید؛ صفر محدود به منبع فعلی است."
 ],
 "MissingSoftware": [
  "تعداد آپدیت‌های نرم‌افزاری ارائه‌شده.",
  "قابلیت اعمال و برنامه مجاز نصب را بررسی کنید."
 ],
 "HiddenSecurity": [
  "تعداد آپدیت‌های امنیتی یا بحرانی ارائه‌شده که مخفی شده‌اند.",
  "علت مخفی بودن هر وصله و ضرورت تأیید آن را بررسی کنید."
 ],
 "Notes": [
  "پیام‌های تشخیصی و محدودیت‌های جمع‌آوری.",
  "بررسی‌های تحت تأثیر را مشخص و در صورت نیاز فقط همان‌ها را تکرار کنید."
 ]
};
const statusHelpFa={
 "NO_ADDRESSES": [
  "پرس‌وجوی کارت شبکه هیچ آدرس غیر Loopback و غیر نامشخصی برنگرداند.",
  "تنظیمات کارت‌های شبکه را محلی بررسی کنید؛ از این نتیجه به‌تنهایی درباره ارتباط شبکه قضاوت نکنید."
 ],
 "PASS": [
  "شواهد با معیار تعبیه‌شده و قابل اعمال مطابقت دارند.",
  "وصله‌ها را به‌روز نگه دارید و قابلیت اعمال معیار و سایر یافته‌ها را بررسی کنید."
 ],
 "PASS_HOTPATCH": [
  "شواهد معیار Windows Hotpatch پذیرفته شده‌اند.",
  "ترتیب زمانی اختصاصی Hotpatch و راهنمای فعلی سرویس‌دهی را بررسی کنید."
 ],
 "PASS_CUMULATIVE": [
  "معیار آپدیت تجمعی قابل اعمال Windows تأمین شده است.",
  "شاخه سرویس‌دهی و سایر شواهد مستقل را بررسی کنید."
 ],
 "BASELINE_PASS_ONLY": [
  "بررسی معیارها موفق بوده؛ جست‌وجوی آنلاین آپدیت اجرا نشده است.",
  "برای بررسی منبع آپدیت، FastOnly را حذف کنید و پوشش Restart را نیز مرور کنید."
 ],
 "PASS_CONFIGURED_SOURCE": [
  "معیارها تأمین شده‌اند و منبع تنظیم‌شده آپدیت امنیتی باقی‌مانده گزارش نکرده است.",
  "محدوده WSUS، تأییدیه‌ها، سایر یافته‌ها و شواهد رخداد را بررسی کنید."
 ],
 "UPDATE_REQUIRED": [
  "کمبود وصله معیار یا آپدیت امنیتی ارائه‌شده شناسایی شده است.",
  "شواهد CVE و MissingUpdates را بررسی، وصله مجاز و قابل اعمال را نصب و دوباره اسکن کنید."
 ],
 "REBOOT_REVIEW": [
  "یک یا چند شاخص Restart، ترتیب زمانی نامشخص در یک روز یا Worker قدیمی وجود دارد.",
  "RebootEvidence را بخوانید و فقط در صورت ضرورت، Restart یا Recycle مجاز برنامه‌ریزی کنید."
 ],
 "INVESTIGATE": [
  "شواهد با اهمیت بالا در بررسی اولیه رخداد شناسایی شده است.",
  "به تیم پاسخ به رخداد ارجاع دهید و شواهد را حفظ کنید؛ نفوذ هنوز قطعی نیست."
 ],
 "REVIEW": [
  "یک یا چند بررسی نیاز به شفاف‌سازی دارد یا شواهد ناقص است.",
  "یافته‌ها، وضعیت منابع و راهنمای سازنده را بررسی کنید."
 ],
 "REMOTE_FAILED": [
  "نتیجه قابل استفاده‌ای از مقصد از راه دور دریافت نشد.",
  "DNS، WinRM، Firewall و مجوزها را بدون تضعیف امنیت بررسی کنید؛ دوباره یا محلی اجرا کنید."
 ],
 "AUDIT_ERROR": [
  "جمع‌آورنده با خطا مواجه شد.",
  "Notes را بررسی و ممیزی مقصد را تکرار کنید؛ نتیجه را موفق فرض نکنید."
 ],
 "SCAN_INCOMPLETE": [
  "جست‌وجوی آنلاین آپدیت با موفقیت کامل نشد.",
  "WUA و WSUS را بررسی و در صورت نیاز محلی اجرا کنید."
 ],
 "MISSING": [
  "شواهد زیر حد معیار است یا آپدیت مورد انتظار ارائه شده است.",
  "قابلیت اعمال را تأیید، وصله مجاز را نصب و دوباره اسکن کنید."
 ],
 "BELOW_BASELINE": [
  "نسخه فایل مشاهده‌شده از حداقل معیار پایین‌تر است.",
  "شاخه فایل را تأیید و وصله مجاز سرویس‌دهی را نصب کنید."
 ],
 "NOT_VERIFIED": [
  "شواهد موجود برای تأیید معیار مورد انتظار کافی نیست.",
  "شاخه دقیق Windows و Framework و شواهد بسته و فایل را بررسی کنید."
 ],
 "UNKNOWN": [
  "نتیجه قابل اتکایی برای این فیلد موجود نیست.",
  "پوشش منابع یا معیارها را بررسی کنید؛ سلامت را فرض نکنید."
 ],
 "NOT_LISTED_REVIEW": [
  "این محصول در جدول قابلیت اعمال تعبیه‌شده درج نشده است.",
  "قابلیت اعمال را از مستندات رسمی بررسی کنید؛ PASS فرض نکنید."
 ],
 "REVIEW_HOTPATCH": [
  "شاخه Hotpatch به تأیید مستقل نیاز دارد.",
  "بسته‌های Hotpatch قابل اعمال و تاریخچه سرویس‌دهی را بررسی کنید."
 ],
 "HOTPATCH_REVIEW": [
  "ترتیب زمانی معمول Restart برای Hotpatch کافی نیست.",
  "راهنمای اختصاصی Hotpatch و تاریخچه نگهداری را بررسی کنید."
 ],
 "VERIFIED": [
  "شواهد دقیق نصب وصله معیار پیش از آخرین Boot قرار دارد.",
  "وضعیت عمومی Restart و Workerها را جداگانه مرور کنید."
 ],
 "DATE_ONLY_BEFORE_BOOT": [
  "تاریخ نصب وصله پیش از تاریخ Boot است؛ ساعت دقیق در دسترس نیست.",
  "در صورت نیاز شواهد زمانی دقیق‌تر را جمع‌آوری و سایر شاخص‌های Restart را مرور کنید."
 ],
 "SAME_DAY_UNVERIFIED": [
  "نصب و Boot در یک روز بوده‌اند و ترتیب زمانی قابل تأیید نیست.",
  "پیش از تصمیم درباره Restart، زمان دقیق رویداد، CBS یا تاریخچه را بررسی کنید."
 ],
 "RESTART_REQUIRED": [
  "زمان نصب مشاهده‌شده وصله معیار بعد از آخرین Boot است.",
  "الزامات سرویس‌دهی را تأیید و Restart مجاز را برنامه‌ریزی کنید."
 ],
 "BASELINE_KB_CHRONOLOGY_OK": [
  "ترتیب زمانی نصب وصله معیار با شواهد موجود قابل قبول است.",
  "پوشش مستقل Restart و وضعیت Workerها را بررسی کنید."
 ],
 "PENDING_OR_REVIEW": [
  "شاخص مثبت یا نیازمند بررسی برای Restart وجود دارد.",
  "RebootEvidence را بخوانید؛ همه شاخص‌ها الزاماً نیاز به Restart ندارند."
 ],
 "INDICATORS_FOUND": [
  "حداقل یک شاخص عمومی Restart مثبت است.",
  "شواهد را بررسی و در صورت نیاز نگهداری را برنامه‌ریزی کنید."
 ],
 "NO_INDICATORS_FOUND": [
  "در بررسی‌های در دسترس هیچ شاخص مثبتی مشاهده نشد.",
  "قبل از نتیجه‌گیری درباره عدم نیاز به Restart، RebootEvidenceCoverage را بررسی کنید."
 ],
 "NO_OLDER_WORKER_OBSERVED": [
  "هیچ Worker مشاهده‌شده‌ای قبل از شواهد زمانی نصب وصله آغاز نشده است.",
  "پوشش ماژول و Worker را بررسی کنید؛ این نتیجه سلامت حافظه را اثبات نمی‌کند."
 ],
 "NO_ACTIVE_WORKERS": [
  "هنگام جمع‌آوری هیچ Worker فعال IIS وجود نداشت.",
  "در شرایط عادی فعالیت برنامه‌ها دوباره بررسی کنید."
 ],
 "REQUIRED": [
  "WUA مستقیماً نیاز به راه‌اندازی مجدد را گزارش کرده است.",
  "پس از تأیید شرایط نگهداری، Restart مجاز را برنامه‌ریزی کنید."
 ],
 "NOT_REQUIRED": [
  "WUA مستقیماً عدم نیاز به Restart را گزارش کرده است.",
  "رجیستری، ترتیب زمانی نصب و Workerها را جداگانه بررسی کنید."
 ],
 "UNAVAILABLE_REMOTE": [
  "رابط مستقیم WUA Reboot Flag درخواست WinRM را نپذیرفته است؛ معمولاً خطای 0x80070005.",
  "از LocalWuaCollector مجاز یا PowerShell محلی با دسترسی Administrator استفاده کنید. صرفاً برای رفع این خطا DCOM، UAC یا Firewall را تغییر ندهید."
 ],
 "ACCESS_DENIED": [
  "منبع جمع‌آوری اجازه دسترسی نداده است.",
  "دسترسی مجاز را بررسی کنید و در صورت محدودیت API از اجرای محلی استفاده کنید."
 ],
 "ERROR": [
  "بررسی درخواست‌شده با خطا مواجه شده است.",
  "Notes و جزئیات روش جمع‌آوری را بررسی و روی مقصد مجاز دوباره اجرا کنید."
 ],
 "TIMEOUT": [
  "بررسی در زمان تعیین‌شده کامل نشده است.",
  "وضعیت مقصد، Task و حذف آن را بررسی و با تنظیمات مجاز دوباره اجرا کنید."
 ],
 "COMPLETE": [
  "تمام بررسی‌های تعریف‌شده نیاز عمومی به Restart نتیجه مشخص دارند.",
  "مقادیر را بررسی کنید؛ کامل بودن پوشش به معنی امنیت کامل سرور نیست."
 ],
 "PARTIAL": [
  "بخشی از شواهد در دسترس نیست یا ناقص است.",
  "وضعیت منابع، Notes و یافته‌ها را بررسی و شواهد مورد نیاز را تکمیل کنید."
 ],
 "UNAVAILABLE": [
  "اطلاعات این منبع قابل جمع‌آوری نبود.",
  "دسترسی منبع را بررسی و از شواهد مستقل دیگر استفاده کنید."
 ],
 "UNVERIFIED": [
  "شواهد برای تأیید این وضعیت کافی نیست.",
  "زمان‌ها، تنظیمات یا شواهد Runtime ناقص را جمع‌آوری کنید."
 ],
 "SUCCESS": [
  "عملیات جمع‌آوری موفق بوده است.",
  "مقادیر و یافته‌ها را بررسی کنید؛ موفقیت جمع‌آوری به معنی تنظیمات امن نیست."
 ],
 "FAILED": [
  "جمع‌آوری یا حذف Task ناموفق بوده است.",
  "Notes را بررسی و عملیات یا منبع مربوط را با هماهنگی بازبینی کنید."
 ],
 "CAPPED": [
  "جمع‌آوری به سقف تعداد رویداد یا تاریخچه رسیده است.",
  "اگر شواهد کافی نیست، رویدادهای قدیمی‌تر یا هدفمند را بررسی کنید."
 ],
 "NO_EVENTS": [
  "هیچ رویداد منطبق برگردانده نشد.",
  "این وضعیت اثبات کمبود وصله نیست؛ منابع دیگر را بررسی کنید."
 ],
 "DISABLED": [
  "کانال رویداد غیرفعال است.",
  "از منابع موجود استفاده و در صورت ضرورت، ثبت رویداد را با سیاست مجاز فعال کنید."
 ],
 "NOT_RUN": [
  "بررسی اختیاری یا آنلاین اجرا نشده است.",
  "در صورت نیاز به پوشش، بررسی را صراحتاً اجرا کنید."
 ],
 "NOT_CHECKED": [
  "بررسی اجرا نشده یا در این اجرا لازم نبوده است.",
  "قابلیت اعمال را بررسی و در صورت نیاز جمع‌آوری مرتبط را درخواست کنید."
 ],
 "NOT_APPLICABLE": [
  "این بررسی اختصاصی برای وضعیت مشاهده‌شده موضوعیت ندارد.",
  "اگر فهرست تجهیزات غیرمنتظره است، قابلیت اعمال را بررسی کنید."
 ],
 "NOT_INSTALLED": [
  "نصب قابلیت یا نقش مربوط شناسایی نشده است.",
  "اگر انتظار دارید سرویس نصب باشد، فهرست قابلیت‌ها را بررسی کنید."
 ],
 "INSTALLED": [
  "قابلیت یا نقش مربوط نصب‌شده شناسایی شده است.",
  "معیار وصله و تنظیمات قابل اعمال را بررسی کنید."
 ],
 "NOT_OBSERVED": [
  "شواهد Runtime مورد انتظار مشاهده نشد.",
  "با Worker مرتبط دوباره بررسی کنید یا محلی بررسی انجام دهید."
 ],
 "NOT_REQUESTED": [
  "Task اختیاری درخواست نشده است.",
  "اقدامی برای حذف Task لازم نیست."
 ],
 "NOT_NEEDED": [
  "Task اختیاری درخواست شده، اما بررسی مستقیم کافی بوده یا اجرا محلی بوده است.",
  "اقدامی برای حذف Task لازم نیست."
 ],
 "NOT_CREATED": [
  "Task با موفقیت ثبت نشده است.",
  "خطای Task و مجوزها را بررسی کنید؛ سیاست امنیتی را تضعیف نکنید."
 ],
 "REMOVED": [
  "Task موقت WUA با موفقیت حذف شده است.",
  "اقدام دیگری برای پاک‌سازی لازم نیست."
 ],
 "PENDING": [
  "حذف Task موقت تأیید نشده است.",
  "پیش از حذف دستی، مقصد را برای Task باقی‌مانده بررسی کنید."
 ],
 "EXACT": [
  "زمان دقیق موجود است؛ نمایش به دقیقه محدود شده است.",
  "برای مقایسه دقیق از ستون خام UTC استفاده کنید."
 ],
 "DATE_ONLY": [
  "فقط تاریخ تقویمی موجود است.",
  "ساعت فرض نکنید و ترتیب رویدادهای یک روز را بدون شواهد دقیق تعیین نکنید."
 ],
 "SECURITY_UPDATES_OFFERED": [
  "منبع تنظیم‌شده آپدیت امنیتی یا بحرانی ارائه کرده است.",
  "آپدیت قابل اعمال و مجاز را بررسی و نصب کنید."
 ],
 "OTHER_UPDATES_OFFERED": [
  "منبع تنظیم‌شده سایر آپدیت‌های نرم‌افزاری را ارائه کرده است.",
  "قابلیت اعمال و الزامات تغییر را بررسی کنید."
 ],
 "NO_UPDATES_OFFERED_BY_CONFIGURED_SOURCE": [
  "منبع تنظیم‌شده هیچ آپدیت نرم‌افزاری ارائه نکرده است.",
  "منبع آپدیت، محدوده محصولات، تأییدیه و همگام‌سازی را بررسی کنید."
 ],
 "WINRM_COM": [
  "COM مستقیم در نشست از راه دور.",
  "محدودیت‌های متداول نشست Remote بدون تضعیف امنیت قابل مدیریت‌اند."
 ],
 "LOCAL_COM": [
  "COM مستقیم روی سرور مقصد.",
  "در صورت خطای دسترسی، WUA محلی را بررسی کنید."
 ],
 "LOCAL_SYSTEM_TASK": [
  "Task اختیاری SYSTEM نتیجه Reboot Flag را جمع‌آوری کرده است.",
  "نتیجه نهایی و حذف Task را تأیید کنید؛ این روش جست‌وجوی کامل WUA نیست."
 ],
 "QFE": [
  "شماره KB با فهرست وصله‌های نصب‌شده مطابقت دارد.",
  "در صورت نیاز شاخه و زمان دقیق نصب را تأیید کنید."
 ],
 "BUILD": [
  "Build ویندوز معیار را تأمین کرده است.",
  "شاخه صحیح و جایگزینی وصله‌ها را تأیید کنید."
 ],
 "CBS_INSTALLED": [
  "شماره KB با هویت بسته نصب‌شده CBS مطابقت دارد.",
  "قابلیت اعمال بسته و ترتیب زمانی نصب را بررسی کنید."
 ],
 "OLDER": [
  "خانواده Runtime قدیمی‌تر از خانواده‌های شناسایی‌شده است.",
  "چرخه پشتیبانی مایکروسافت را بررسی و ارتقای مجاز را برنامه‌ریزی کنید."
 ]
};
const statusFields=new Set(["IPInventoryStatus","Overall","IIS","WindowsStatus","DotNetStatus","PendingReboot","RestartStatus","SecurityPatchRestartStatus","GeneralRebootStatus","WorkerRestartStatus","WuaRebootStatus","WuaRebootSource","WuaDirectStatus","LocalWuaCleanup","RebootEvidenceCoverage","CBSRebootPending","WindowsUpdateRebootRequired","PendingFileRenameOperations","CBSPackagesPending","WindowsPatchTimePrecision","DotNetPatchTimePrecision","WuaHistoryStatus","SystemEventStatus","OperationalEventStatus","CBSInventoryStatus","UpdateAssessment","CVE142748","CVE105519","CVE145705","Net35","Net35Status","FileStatus","WorkerStatus","ConfigStatus","HuntStatus","ScanStatus","WindowsKBEvidence","DotNetKBEvidence","Framework"]);
const booleanFields=new Set(["PendingReboot","CBSRebootPending","WindowsUpdateRebootRequired","PendingFileRenameOperations","CBSPackagesPending"]);
const longFields=new Set(["IPv6Address","OS","Notes","RebootEvidence","InstallEvidence","InstallEvidenceSource","WuaDirectError","WSUS"]);
const info=k=>fields[k]||[k,"Additional audit evidence.","Review the corresponding evidence and documentation."];
function stateInfo(k,v){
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
 if(v===null||v===undefined||v==="")return ["مقداری جمع‌آوری نشده یا این فیلد موضوعیت ندارد.","وضعیت مرتبط و Notes را بررسی کنید؛ مقدار خالی هرگز معادل False یا صفر نیست."];
 if(booleanFields.has(k))return String(v).toLowerCase()==="true"?["شاخص مثبت است یا نیاز به بررسی دارد.","شواهد مستقل Restart را بخوانید و در صورت نیاز زمان نگهداری را هماهنگ کنید."]:["این شاخص مشخص منفی است.","پیش از نتیجه‌گیری سایر شاخص‌ها و پوشش بررسی را مرور کنید."];
 if(["MissingSecurity","HiddenSecurity","HighFindingsCount"].includes(k))return Number(v)>0?["یک یا چند مورد نیازمند توجه است.","شواهد تفصیلی را بررسی و یافته‌های تأییدشده یا وصله‌های قابل اعمال را اولویت‌بندی کنید."]:["در این جمع‌آوری موردی شمارش نشده است.","پیش از اتکا به عدد صفر، پوشش بررسی را تأیید کنید."];
 if(["FindingsCount","MissingSoftware"].includes(k))return ["تعداد موارد گزارش‌شده توسط جمع‌آوری مرتبط.","رکوردهای تفصیلی و پوشش جمع‌آوری را بررسی کنید."];
 if(String(v).startsWith("PARTIAL_OR_FAILED_"))return ["WUA کد نتیجه ناقص یا ناموفق برگردانده است.","Notes را بررسی و با منبع آپدیت مجاز دوباره اجرا کنید."];
 if(String(v).startsWith("FILE_BASELINE"))return ["شواهد نسخه فایل موجود است، اما هویت بسته نیاز به تأیید دارد.","شاخه سرویس‌دهی و بسته اختصاصی را بررسی کنید."];
 return statusHelpFa[String(v)]||["مقدار مشاهده‌شده: "+String(v),(fieldsFa[k]||["","شواهد مرتبط را بررسی کنید."])[1]];
}
function paintHelp(){
 if(!activeHelp)return;
 const {k,v,hasValue}=activeHelp,m=info(k),fa=helpLanguage==="fa",translated=fieldsFa[k]||["شواهد تکمیلی ممیزی.","شواهد مرتبط را بررسی کنید."];
 byId("helpTitle").textContent=m[0]+" ("+k+")";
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
function init(){
 const status=byId("status"),metrics=byId("metrics");const counts=new Map();for(const r of rows){const key=r.Overall||"UNKNOWN";counts.set(key,(counts.get(key)||0)+1)}
 const total=el("button",undefined,"metric");total.dataset.filter="";total.append(el("strong",String(rows.length)),el("span","All targets"));total.onclick=()=>{status.value="";render()};metrics.append(total);
 for(const [key,n] of [...counts].sort((a,b)=>a[0].localeCompare(b[0]))){const option=el("option",key);option.value=key;status.append(option);const b=el("button",undefined,"metric");b.dataset.filter=key;b.append(el("strong",String(n)),el("span",key));b.title=stateInfo("Overall",key)[0];b.onclick=()=>{status.value=key;render()};metrics.append(b)}
 byId("query").addEventListener("input",render);status.addEventListener("change",render);byId("resetCols").onclick=()=>setVisible(defaults);byId("allCols").onclick=()=>setVisible(order);byId("downloadFull").onclick=()=>download("Details.json",bytesFromBase64("full-data"));byId("downloadFiltered").onclick=()=>download("Servers-filtered.json",JSON.stringify(selectedRows,null,2));byId("closeHelp").onclick=()=>{const d=byId("helpDialog");if(typeof d.close==="function")d.close();else d.removeAttribute("open")};
 byId("helpLang").onclick=toggleHelpLanguage;byId("helpLangTop").onclick=toggleHelpLanguage;
 renderColumns();render();
}
init();
</script>
'@
$body=@"
<div class="top"><div><h1>IIS Security Auditor v2.4</h1><p class="meta">Baseline: 2026-12-16 &nbsp; | &nbsp; Report: $runTime &nbsp; | &nbsp; Controller time zone: $controllerZone</p><p class="meta">Displayed target timestamps use each server's local Windows time (YYYY-MM-DD HH:mm).</p></div><div class="toolbar"><button id="helpLangTop" type="button" aria-pressed="false">Help: فارسی</button><button id="downloadFull" class="primary" type="button">Download full JSON</button><button id="downloadFiltered" type="button">Download filtered JSON</button></div></div>
<div class="cards" id="metrics"></div>
<section class="panel"><h2>Server audit results</h2>
<div class="toolbar"><input id="query" class="search" aria-label="Search all fields" placeholder="Search all fields, servers, CVEs, notes"><select id="status" aria-label="Filter by overall status"><option value="">All statuses</option></select></div>
<details class="columnbox"><summary>Choose columns</summary><div class="toolbar" style="margin-top:10px"><button id="resetCols" type="button">Essential columns</button><button id="allCols" type="button">Show all columns</button></div><div class="colgrid" id="columnGrid"></div></details>
<p id="rowCount" class="count"></p>
<div id="servers"><table aria-label="Server audit results"><thead id="tableHead"></thead><tbody id="tableBody"></tbody></table></div>
<noscript><p>JavaScript is required for this offline dashboard. Open Servers.csv or Details.json for the same data.</p></noscript>
</section>
<details class="panel notice"><summary>How to interpret this report and its limitations</summary>
<p>Patch evidence is not proof of no compromise: verify incident evidence separately. Unknown CVE baselines remain REVIEW; verify OS applicability against official guidance. WUA reflects the configured update source (including WSUS approvals). Blank PendingReboot means incomplete evidence, not False. Target times are displayed in local Windows time to the minute; exact UTC values remain available in optional columns and JSON. Date-only QFE evidence has no inferred time. Worker versions describe backing files, not memory integrity.</p>
<p>The full JSON includes all targets and detailed findings, files, apps, workers and missing updates. Filtered JSON includes complete summary records for the currently matching targets, irrespective of visible columns. Protect reports as confidential infrastructure data.</p>
<p>Use the ? button beside a column or status to see its meaning and recommended action. See Findings.csv, Files.csv, Apps.csv, Workers.csv, MissingUpdates.csv and Details.json for detailed evidence.</p></details>
<dialog id="helpDialog" aria-labelledby="helpTitle"><div class="toolbar" style="justify-content:flex-end"><button id="helpLang" type="button" aria-pressed="false">Help: فارسی</button><button id="closeHelp" type="button">Close</button></div><h2 id="helpTitle"></h2><p id="helpDescription"></p><p class="label">Recommended action</p><p id="helpAction"></p><div id="helpStateBlock" hidden><hr><p class="label">Observed status / value</p><p class="value" id="helpValue"></p><p id="helpMeaning"></p><p class="label">What to do</p><p id="helpNext"></p></div></dialog>
<script id="summary-data" type="application/octet-stream">$summaryB64</script>
<script id="full-data" type="application/octet-stream">$fullB64</script>
$script
"@
ConvertTo-Html -Head $head -Body $body -Title 'IIS Security Audit v2.4' | Set-Content -Path (Join-Path $OutputDirectory 'Report.html') -Encoding UTF8
if ($OpenReport) {Invoke-Item (Join-Path $OutputDirectory 'Report.html')}
