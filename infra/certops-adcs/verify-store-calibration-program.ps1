param(
    [Parameter(Mandatory)][string]$ProgramPath,
    [Parameter(Mandatory)][string]$ProgramSha256,
    [Parameter(Mandatory)][string]$PublisherLeafSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
$stream = Open-VerifiedStoreCalibrationFile $ProgramPath $ProgramSha256
try { Confirm-StoreCalibrationPublisher $ProgramPath $PublisherLeafSha256 }
finally { $stream.Dispose() }
