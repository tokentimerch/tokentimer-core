#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('scmController','processWitness',IgnoreCase=$false)][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$', Options='None')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$UnsignedBuildRecord,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$UnsignedBuildRecordSha256,
    [Parameter(Mandatory)][string]$UnsignedProgram,
    [Parameter(Mandatory)][string]$SignedProgram,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$SignedProgramSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$PublisherLeafSha256,
    [Parameter(Mandatory)][string]$PublisherProfileEku,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$PublisherIssuerSha256
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../infra/certops-adcs/store-calibration-file-guard.ps1')
. (Join-Path $PSScriptRoot 'windows-authenticode-pe-image.ps1')
Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')

function Read-HeldBytes([IO.FileStream]$Stream) {
    $Stream.Position = 0
    $bytes = [byte[]]::new([int]$Stream.Length)
    $Stream.ReadExactly($bytes, 0, $bytes.Length)
    return ,$bytes
}

$name = if ($Role -ceq 'scmController') { 'store-scm-controller.exe' } else { 'store-process-witness.exe' }
if ([IO.Path]::GetFileName($UnsignedProgram) -cne $name -or [IO.Path]::GetFileName($SignedProgram) -cne $name) {
    throw 'The exact executable filename for this Store helper role is required'
}
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    $recordFile = Open-VerifiedStoreCalibrationFile $UnsignedBuildRecord $UnsignedBuildRecordSha256 16KB
    $held.Add($recordFile)
    $raw = Read-HeldBytes $recordFile.Stream
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($raw)
    $document = [System.Text.Json.JsonDocument]::Parse($text)
    try {
        $allowed = @('schema','role','sourceCommit','platform','sourceArchiveSha256','executable','unsignedPeSha256','producer')
        $keys = @($document.RootElement.EnumerateObject()).Name
        if ($keys.Count -ne $allowed.Count -or (Compare-Object $allowed $keys -CaseSensitive)) {
            throw 'The exact unsigned build record shape is required'
        }
        $record = ConvertFrom-Json -AsHashtable -InputObject $text
        if ($record.schema -cne 'certops-adcs-store-calibration-helper-unsigned-build-v1' -or
            $record.role -cne $Role -or $record.sourceCommit -cne $SourceCommit -or
            $record.platform -cne 'windows/amd64' -or $record.executable -cne $name -or
            $record.sourceArchiveSha256 -cnotmatch '^[a-f0-9]{64}$' -or $record.unsignedPeSha256 -cnotmatch '^[a-f0-9]{64}$' -or
            $record.producer -isnot [Collections.IDictionary]) {
            throw 'The original unsigned build record differs from the reviewed helper role or source'
        }
    } finally {
        $document.Dispose()
    }

    $unsigned = Open-VerifiedStoreCalibrationFile $UnsignedProgram $record.unsignedPeSha256 32MB
    $held.Add($unsigned)
    $signed = Open-VerifiedStoreCalibrationFile $SignedProgram $SignedProgramSha256 32MB
    $held.Add($signed)
    Confirm-StoreCalibrationAmd64Program $unsigned.Stream
    Confirm-StoreCalibrationAmd64Program $signed.Stream
    Confirm-WindowsAuthenticodeImage -Original (Read-HeldBytes $unsigned.Stream) -Signed (Read-HeldBytes $signed.Stream) -OriginalSha256 $record.unsignedPeSha256
    $publisher = @{
        Path = $SignedProgram
        PublisherProfileEku = $PublisherProfileEku
        PublisherIssuerSha256 = $PublisherIssuerSha256
    }
    $authenticode = Confirm-ReleaseAuthenticodeSignature @publisher
    if ($authenticode.sha256 -cne $SignedProgramSha256 -or $authenticode.publisherSha256 -cne $PublisherLeafSha256) {
        throw 'The signed helper readback differs from the independently approved PE or leaf'
    }
    $receipt = [ordered]@{
        schema = 'certops-adcs-store-calibration-helper-build-v1'
        role = $Role
        sourceCommit = $SourceCommit
        platform = 'windows/amd64'
        peSha256 = $SignedProgramSha256
        buildChainId = 'sha256:' + $UnsignedBuildRecordSha256
    }
    [Console]::Write(($receipt | ConvertTo-Json -Compress))
} finally {
    for ($i = $held.Count - 1; $i -ge 0; $i--) { $held[$i].Dispose() }
}
