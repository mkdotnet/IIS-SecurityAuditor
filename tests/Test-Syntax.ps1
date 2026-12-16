#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$paths = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' })
if (-not $paths.Count) { throw 'No PowerShell files found' }
$failed = $false
foreach ($file in $paths) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        $failed = $true
        foreach ($err in $errors) {
            Write-Host ("{0}:{1}: {2}" -f $file.FullName, $err.Extent.StartLineNumber, $err.Message) -ForegroundColor Red
        }
    } else {
        Write-Host "Syntax OK: $($file.Name)"
    }
}
if ($failed) { exit 1 }
