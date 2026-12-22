#Requires -Version 7.4
# Hides the Node.js that GitHub preinstalls, then runs the acceptance test in
# Windows PowerShell. The runner is discarded afterwards, so nothing is restored.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$SourceCommit,
    [Parameter(Mandatory)][string]$ReportPath,
    [switch]$UnsignedTest
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') { throw 'A GitHub-hosted runner is required' }

function Remove-NodeFolder([string]$Value) {
    @($Value -split ';' | Where-Object {
        $_ -and -not [IO.File]::Exists([IO.Path]::Combine([Environment]::ExpandEnvironmentVariables($_).Trim('"'), 'node.exe'))
    }) -join ';'
}
# Read every PATH before the folder is renamed, or its entries would stay.
$registered = foreach ($key in 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKCU:\Environment') {
    $value = (Get-Item -LiteralPath $key).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if ($value) { @{ Key = $key; Value = Remove-NodeFolder $value } }
}
$env:PATH = Remove-NodeFolder $env:PATH
foreach ($entry in $registered) { Set-ItemProperty -LiteralPath $entry.Key -Name Path -Value $entry.Value -Type ExpandString }
$preinstalled = Join-Path $env:ProgramFiles 'nodejs'
if (Test-Path -LiteralPath $preinstalled) { Rename-Item -LiteralPath $preinstalled -NewName 'nodejs-hidden' }
if (Get-Command node.exe -ErrorAction SilentlyContinue) { throw 'Node.js is still available on PATH' }

$arguments = @(
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', (Join-Path $PSScriptRoot 'windows-bundle-acceptance.ps1'),
    '-CandidateDirectory', $CandidateDirectory, '-Version', $Version, '-SourceCommit', $SourceCommit, '-ReportPath', $ReportPath
)
if ($UnsignedTest) { $arguments += '-UnsignedTest' }
$env:TT_WINDOWS_BUNDLE_DISPOSABLE_HOST = '1'
# Windows PowerShell must not load the modules of PowerShell 7.
$env:PSModulePath = $null
& (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') @arguments
if ($LASTEXITCODE -ne 0) { throw "Acceptance failed with exit code $LASTEXITCODE" }
