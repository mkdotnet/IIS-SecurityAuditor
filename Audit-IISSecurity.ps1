#requires -Version 5.1
<#
.SYNOPSIS
  Version 2.2 | Windows patch and IIS security audit, baseline 2026-12-16.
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
            $out.TimeUtc=$latest.TimeUtc; $out.InstalledAt=$latest.TimeUtc.ToString('o')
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
        ComputerName=$env:COMPUTERNAME; ScanTimeUtc=[datetime]::UtcNow.ToString('o'); BaselineDate='2026-12-16';
        OS=''; Edition=''; Build=''; RequiredBuild=''; IIS='UNKNOWN'; Framework='UNKNOWN'; Release=$null; DotNetVersion='';
        SystemWeb64=''; SystemWeb32=''; WindowsKB=''; WindowsKBEvidence=''; WindowsStatus='UNKNOWN';
        DotNetKB=''; DotNetKBEvidence=''; DotNetStatus='UNKNOWN'; LastBoot=''; PendingReboot=$null;
        CVE142748='UNKNOWN'; CVE105519='UNKNOWN'; CVE145705='UNKNOWN'; Net35='UNKNOWN'; Net35Status='UNKNOWN'; FileStatus='UNKNOWN'; WorkerStatus='NOT_CHECKED'; ConfigStatus='NOT_CHECKED'; HuntStatus='NOT_RUN'; FindingsCount=0;
        WuaRebootStatus='NOT_CHECKED'; WuaRebootSource=''; LocalWuaCleanup='NOT_REQUESTED'; RebootEvidenceCoverage='UNAVAILABLE';
        CBSRebootPending=$null; WindowsUpdateRebootRequired=$null; PendingFileRenameOperations=$null; CBSPackagesPending=$null;
        SecurityPatchRestartStatus='UNVERIFIED'; GeneralRebootStatus='UNVERIFIED'; WorkerRestartStatus='NOT_CHECKED';
        WindowsPatchInstalledAt=''; DotNetPatchInstalledAt=''; DotNetParentKB=''; DotNetComponentKB=''; InstallEvidenceSource='';
        WindowsPatchTimePrecision='UNKNOWN'; DotNetPatchTimePrecision='UNKNOWN'; WuaHistoryStatus='NOT_CHECKED'; SystemEventStatus='NOT_CHECKED'; OperationalEventStatus='NOT_CHECKED'; CBSInventoryStatus='NOT_CHECKED';
        RestartStatus='UNVERIFIED'; InstallEvidence=''; UpdateAssessment='NOT_RUN'; RebootEvidence=''; UpdateSource=''; WSUS=''; ScanStatus='NOT_RUN'; MissingSecurity=$null;
        MissingSoftware=$null; HiddenSecurity=$null; Overall='REVIEW'; Notes=''; MissingUpdates=@(); Files=@(); Apps=@(); Workers=@(); Findings=@()
    }
    try {
        $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $cim = Get-CimInstance Win32_OperatingSystem
        $r.OS = $cim.Caption; $r.Edition = $os.EditionID
        $b = [int]$os.CurrentBuild; $u = [int]$os.UBR; $isServer = ($cim.ProductType -ne 1); $hasUBR = ($null -ne $os.UBR)
        $r.Build = "$b.$u"; $r.LastBoot = $cim.LastBootUpTime.ToString('o')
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
                $notes.Add("WUA reboot flag: $($r.WuaRebootStatus) (0x80070005); independent evidence retained.")
            } else {$r.WuaRebootStatus='ERROR';$notes.Add("WUA reboot flag: $($_.Exception.Message)")}
        }
        if ($UseLocalWuaCollector) {$r.LocalWuaCleanup='NOT_NEEDED'}
        if ($UseLocalWuaCollector -and $IsRemote -and $r.WuaRebootStatus -notin @('REQUIRED','NOT_REQUIRED')) {
            $probe=Invoke-LocalWuaRebootProbe
            $r.WuaRebootStatus=$probe.Status; $r.WuaRebootSource='LOCAL_SYSTEM_TASK'; $r.LocalWuaCleanup=$probe.Cleanup
            if ($probe.Detail) {$notes.Add("Local WUA collector: $($probe.Detail)")}
            if ($probe.Cleanup -eq 'FAILED') {Add-Finding 'Coverage' 'High' 'Local WUA collector' 'Temporary task cleanup failed; review Notes and remove the named task.'}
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
                    if (-not $mods.Count) { $workers.Add([pscustomobject]@{PID=$proc.Id;Pool=$pools[[int]$proc.Id];Started=$started.ToString('o');Module='NONE_OBSERVED';Path='';FileVersion='';Status='NOT_OBSERVED'}) }
                    foreach ($mod in $mods) {
                        $v=[string]$mod.FileVersionInfo.FileVersion; $state='OBSERVED'
                        # FileVersionInfo describes module backing file, not byte-for-byte in-memory image.
                        if ($mod.ModuleName -match '^System\.Web(\.ni)?\.dll$') {
                            try {$mv=Get-NumericVersion (Get-Item -LiteralPath $mod.FileName -ErrorAction Stop); $floor=if ($mv.Major -eq 2) {$min2} else {$min4}; if ($floor -and $mv -lt $floor) {$state='BELOW_BASELINE'; Add-Finding 'Runtime' 'High' "$($proc.Id)" 'Loaded System.Web module backing file below baseline.'} } catch {$state='UNVERIFIED';$r.WorkerStatus='PARTIAL'}
                        }
                        $workers.Add([pscustomobject]@{PID=$proc.Id;Pool=$pools[[int]$proc.Id];Started=$started.ToString('o');Module=$mod.ModuleName;Path=$mod.FileName;FileVersion=$v;Status=$state})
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
                        if ($parent -match '(?i)\\w3wp\.exe$' -and $image -match '(?i)\\(cmd|powershell|pwsh|wscript|cscript|rundll32|mshta|certutil|whoami|net|net1)\.exe$') {Add-Finding 'ThreatHunt' 'High' "$($log.Name) record $($e.RecordId)" "$($e.TimeCreated.ToString('o')) IIS child process: $([IO.Path]::GetFileName($image)); investigate legitimacy."}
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
                            Add-Finding 'RecentWebFile' 'Review' $fi.FullName "Modified $($fi.LastWriteTime.ToString('o')); compare with approved deployment. Not an IOC by itself."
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
    $r.Notes = $notes -join ' | '; $r.MissingUpdates = @($missing.ToArray()); $r.Files=@($files.ToArray()); $r.Apps=@($apps.ToArray()); $r.Workers=@($workers.ToArray()); $r.Findings=@($findings.ToArray()); $r.FindingsCount=$findings.Count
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
    $fields = @('ComputerName','ScanTimeUtc','BaselineDate','OS','Edition','Build','RequiredBuild','IIS','Framework','Release','DotNetVersion','SystemWeb64','SystemWeb32','WindowsKB','WindowsKBEvidence','WindowsStatus','DotNetKB','DotNetKBEvidence','DotNetStatus','LastBoot','PendingReboot','RestartStatus','SecurityPatchRestartStatus','GeneralRebootStatus','WorkerRestartStatus','WuaRebootStatus','WuaRebootSource','LocalWuaCleanup','RebootEvidenceCoverage','CBSRebootPending','WindowsUpdateRebootRequired','PendingFileRenameOperations','CBSPackagesPending','WindowsPatchInstalledAt','DotNetPatchInstalledAt','DotNetParentKB','DotNetComponentKB','WindowsPatchTimePrecision','DotNetPatchTimePrecision','InstallEvidenceSource','WuaHistoryStatus','SystemEventStatus','OperationalEventStatus','CBSInventoryStatus','InstallEvidence','RebootEvidence','UpdateAssessment','CVE142748','CVE105519','CVE145705','Net35','Net35Status','FileStatus','WorkerStatus','ConfigStatus','HuntStatus','FindingsCount','UpdateSource','WSUS','ScanStatus','MissingSecurity','MissingSoftware','HiddenSecurity','Overall','Notes')
    $rows.Add(($data | Select-Object -Property (@(@{n='Target';e={$target}}) + $fields)))
}
function Save-Reports {
    $rows.ToArray() | Export-Csv -Path (Join-Path $OutputDirectory 'Servers.csv') -NoTypeInformation -Encoding UTF8
    $upPath = Join-Path $OutputDirectory 'MissingUpdates.csv'
    if ($updates.Count) { $updates.ToArray() | Export-Csv -Path $upPath -NoTypeInformation -Encoding UTF8 }
    else { '"Target","ComputerName","KB","Title","Severity","SecurityOrCritical","Hidden","Categories","UpdateId"' | Set-Content -Path $upPath -Encoding UTF8 }
    $headers=@{Files='Target,Path,Version,Family,Minimum,Status';Apps='Target,Site,Application,Pool,CLR,Enable32Bit,TargetFramework,CompilationTarget,Debug,UrlLinePragmas,Authentication,StaticMachineKey,LocalLegacyPath,PhysicalPath,MaxRequestKB,ExecutionTimeout';Workers='Target,PID,Pool,Started,Module,Path,FileVersion,Status';Findings='Target,Kind,Severity,Location,Detail'}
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
ConvertTo-Json -InputObject ($details.ToArray()) -Depth 10 | Set-Content -Path (Join-Path $OutputDirectory 'Details.json') -Encoding UTF8
$columns=@('Target','Overall','IIS','OS','Build','Framework','CVE142748','CVE105519','CVE145705','PendingReboot','RebootEvidence','SecurityPatchRestartStatus','GeneralRebootStatus','WuaRebootStatus','RebootEvidenceCoverage','WorkerRestartStatus','WindowsPatchInstalledAt','DotNetPatchInstalledAt','InstallEvidenceSource','ConfigStatus','WorkerStatus','ScanStatus','UpdateAssessment','MissingSecurity','FindingsCount','Notes')
$main=@($rows | Select-Object $columns | ConvertTo-Html -Fragment) -join "`n"
$stats=@($rows | Group-Object Overall | Select-Object Name,Count | ConvertTo-Html -Fragment) -join "`n"
$head=@'
<meta charset="utf-8"><style>
body{font:14px Segoe UI,Arial,sans-serif;margin:24px;color:#17233a;background:#f5f7fa} h1,h2{color:#18314d} table{border-collapse:collapse;width:100%;background:white;margin:15px 0} th,td{border:1px solid #d6dee7;padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere} th{background:#e8eef5;cursor:pointer} input{padding:10px;width:340px;max-width:95%;border:1px solid #aebacc} .bad{background:#fff0ee}.review{background:#fff9e6}.good{background:#edf8ef} .tablewrap{overflow:auto} small{color:#4b5c6e}
#servers{max-width:100%;border:1px solid #d6dee7;border-radius:6px;max-height:75vh}
#servers table{width:max-content;min-width:100%;margin:0;table-layout:auto}
#servers th{position:sticky;top:0;z-index:2;white-space:nowrap;overflow-wrap:normal}
#servers td{white-space:nowrap;overflow-wrap:normal;vertical-align:top}
#servers td:nth-child(4),#servers td:nth-child(11),#servers td:last-child{white-space:normal;overflow-wrap:break-word;min-width:200px;max-width:400px}
#servers td:nth-child(4){min-width:190px;max-width:230px}
#servers td:first-child,#servers th:first-child{position:sticky;left:0;z-index:1;background:inherit;min-width:230px}
#servers th:first-child{z-index:3;background:#e8eef5}
#servers td:first-child{background:#f5f7fa}
#servers td:nth-child(2){font-weight:600}
#servers td:last-child{min-width:300px;max-width:400px}
#servers details summary{cursor:pointer;color:#285d89;font-weight:600}
#servers details p{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0}
</style>
'@
$script=@'
<script>
const t=document.querySelector('#servers table');const b=t.tBodies[0]||t;const rows=Array.from(t.rows).slice(1);const headers=Array.from(t.rows[0].cells);const idx=headers.findIndex(x=>x.textContent==='Overall');
for(const r of rows){const v=r.cells[idx].textContent;r.className=/UPDATE_REQUIRED|REMOTE_FAILED|AUDIT_ERROR|INVESTIGATE/.test(v)?'bad':/^(BASELINE_PASS_ONLY|PASS_CONFIGURED_SOURCE)$/.test(v)?'good':'review';}
for(const r of rows){const c=r.cells[r.cells.length-1];const note=c.textContent.trim();if(note){const d=document.createElement('details');const sum=document.createElement('summary');sum.textContent='Show notes';const p=document.createElement('p');p.textContent=note;d.append(sum,p);c.textContent='';c.append(d);}}
function filter(){let q=document.getElementById('query').value.toLowerCase();let s=document.getElementById('status').value;for(const r of rows){r.style.display=(!q||r.textContent.toLowerCase().includes(q))&&(!s||r.cells[idx].textContent===s)?'':'none';}}
for(const s of [...new Set(rows.map(r=>r.cells[idx].textContent))].sort()){const o=document.createElement('option');o.textContent=s;document.getElementById('status').append(o);}
headers.forEach((h,i)=>h.onclick=()=>{let asc=h.dataset.asc!=='1';h.dataset.asc=asc?'1':'0';rows.sort((a,b)=>(asc?1:-1)*a.cells[i].textContent.localeCompare(b.cells[i].textContent,undefined,{numeric:true}));for(const r of rows)b.appendChild(r);});
</script>
'@
$body="<h1>IIS Security and Windows Patch Audit v2.2</h1><p>Baseline: 2026-12-16 | Run: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | Targets: $($rows.Count)</p><p>Patch evidence is not proof of no compromise. Unknown CVE baselines remain REVIEW; WUA reflects the configured update source. Blank PendingReboot means incomplete evidence, not False. Exact installation times are UTC; date-only evidence is local. Worker versions describe backing files, not a memory integrity check.</p>$stats<h2>Servers</h2><input id='query' oninput='filter()' placeholder='Search servers, CVEs, notes'><select id='status' onchange='filter()'><option value=''>All statuses</option></select><div id='servers' class='tablewrap'>$main</div><p>Scroll horizontally to view all columns. Expand Show notes for diagnostic details. See Files.csv, Apps.csv, Workers.csv, Findings.csv, MissingUpdates.csv and Details.json for evidence.</p>$script"
ConvertTo-Html -Head $head -Body $body -Title 'IIS Security Audit v2.2' | Set-Content -Path (Join-Path $OutputDirectory 'Report.html') -Encoding UTF8
if ($OpenReport) {Invoke-Item (Join-Path $OutputDirectory 'Report.html')}
