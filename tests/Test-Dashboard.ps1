#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$source=Get-Content -LiteralPath (Join-Path $root 'Audit-IISSecurity.ps1') -Raw
# Check the actual exported summary schema against the help catalog.
$schema=[regex]::Match($source,'(?m)^\s*\$fields = @\((?<fields>[^\r\n]+)\)')
if (-not $schema.Success) {throw 'Summary schema not found'}
$fields=@('Target')+@([regex]::Matches($schema.Groups['fields'].Value,"'([^']+)'") | ForEach-Object {$_.Groups[1].Value})
$catalog=[regex]::Match($source,'(?s)const fields=\{(?<fields>.*?)\r?\n\};')
if (-not $catalog.Success) {throw 'Field help catalog not found'}
$help=@([regex]::Matches($catalog.Groups['fields'].Value,'(?m)^\s*(\w+):\[') | ForEach-Object {$_.Groups[1].Value})
$missing=@($fields | Where-Object {$_ -notin $help})
if ($missing.Count) {throw "Missing column help: $($missing -join ', ')"}
$defaults=[regex]::Match($source,'(?m)^const defaults=\[(?<fields>.*?)\];')
$initial=@([regex]::Matches($defaults.Groups['fields'].Value,'"([^"]+)"') | ForEach-Object {$_.Groups[1].Value})
if ($initial.Count -ne 13 -or @($initial | Where-Object {$_ -notin $fields}).Count) {throw 'Invalid essential column preset'}
$js=[regex]::Match($source,'(?s)\$script=@''\r?\n<script>\r?\n(?<code>.*?)\r?\n</script>\r?\n''@')
if (-not $js.Success) {throw 'Dashboard script not found'}
$faFields=[regex]::Match($source,'(?s)const fieldsFa=(?<json>\{.*?\});\r?\nconst statusHelpFa=')
$faStates=[regex]::Match($source,'(?s)const statusHelpFa=(?<json>\{.*?\});\r?\nconst statusFields=')
if (-not $faFields.Success -or -not $faStates.Success) {throw 'Persian help catalogs missing'}
$translatedFields=ConvertFrom-Json $faFields.Groups['json'].Value
$translatedStates=ConvertFrom-Json $faStates.Groups['json'].Value
$englishStates=[regex]::Match($source,'(?s)const statusHelp=\{(?<fields>.*?)\r?\n\};')
$states=@([regex]::Matches($englishStates.Groups['fields'].Value,'(?m)^\s*(\w+):\[') | ForEach-Object {$_.Groups[1].Value})
foreach ($name in $fields) {
    $p=$translatedFields.PSObject.Properties[$name]
    if (-not $p -or @($p.Value).Count -ne 2 -or @($p.Value | Where-Object {$_ -notmatch '[\u0600-\u06FF]'}).Count) {throw "Missing Persian field explanation/action: $name"}
}
foreach ($name in $states) {
    $p=$translatedStates.PSObject.Properties[$name]
    if (-not $p -or @($p.Value).Count -ne 2 -or @($p.Value | Where-Object {$_ -notmatch '[\u0600-\u06FF]'}).Count) {throw "Missing Persian state explanation/action: $name"}
}
if ('IPAddress' -notin $initial -or 'IPv6Address' -notin $fields -or 'IPInventoryStatus' -notin $fields) {throw 'IP inventory schema or default missing'}
Write-Host "Persian help coverage: $($fields.Count) fields, $($states.Count) states."
if ($js.Groups['code'].Value -match '\.innerHTML\s*=|document\.write\s*\(|\beval\s*\(') {throw 'Unsafe DOM rendering primitive'}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {throw 'Node.js required for dashboard syntax check'}
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('IIS-audit-dashboard-'+[guid]::NewGuid().ToString('N')+'.js')
try {
    [IO.File]::WriteAllText($tmp,$js.Groups['code'].Value,(New-Object Text.UTF8Encoding($false)))
    & node --check $tmp
    if ($LASTEXITCODE -ne 0) {throw 'Dashboard JavaScript syntax check failed'}
} finally {Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
Write-Host "Dashboard checks passed: $($fields.Count) fields, $($initial.Count) defaults, JavaScript syntax."
