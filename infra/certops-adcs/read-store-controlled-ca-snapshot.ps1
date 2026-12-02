<#
Use the lab's existing private CA PowerShell remoting channel. Write only the
single UTF-8 snapshot to the protected member's stdout for private retention.
#>
param(
    [Parameter(Mandatory)][ValidateSet('before', 'after')][string]$Phase,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory)][guid]$ExpectedCaVmId,
    [Parameter(Mandatory)][ValidatePattern('^certops-adcs-(?:[a-f0-9]{10}-[a-z0-9]+|[a-f0-9]{16,32}-store)\.example\.test$')][string]$Subject,
    [Parameter(Mandatory)][long]$ExpiresUnixMs,
    [long]$AfterRecordId
)
$ErrorActionPreference = 'Stop'
if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or -not $env:CERTOPS_ADCS_OFFICER_PASSWORD -or
    (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test') {
    throw 'Controlled CA capture requires the existing isolated qualification remoting context'
}

$credential = [PSCredential]::new('TTQUAL\tt-lab-admin',
    (ConvertTo-SecureString $env:CERTOPS_ADCS_OFFICER_PASSWORD -AsPlainText -Force))
$arguments = @{
    ComputerName = 'tt-ca.lab.certops.test'
    Credential = $credential
    SessionOption = New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 45000
    FilePath = Join-Path $PSScriptRoot 'store-controlled-ca-snapshot.ps1'
    ArgumentList = @($Phase, $ManifestSha256, $ExpectedCaVmId, $Subject, $ExpiresUnixMs, $AfterRecordId)
}
$snapshot = @(Invoke-Command @arguments)
if ($snapshot.Count -ne 1 -or $snapshot[0] -isnot [string]) {
    throw 'Expected one original controlled CA export'
}
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::Out.Write($snapshot[0])
