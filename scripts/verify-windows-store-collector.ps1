#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PublisherLeafSha256
)

$ErrorActionPreference = 'Stop'
$item = Get-Item -LiteralPath $Path
if ($item -isnot [IO.FileInfo] -or $item.Name -cne 'store-collector.exe' -or
    ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected the reviewed Store collector executable in protected staging'
}

# Keep the same file readable and deny replacement while Windows verifies it.
$stream = [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
try {
    $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
    if ($digest -cne $ExpectedSha256) { throw 'Store collector bytes differ from the reviewed digest' }
    Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')
    $record = Confirm-ReleaseAuthenticodeSignature -Path $item.FullName `
        -PublisherProfileEku $env:TT_SIGNING_PROFILE_EKU -PublisherIssuerSha256 $env:TT_SIGNING_ISSUER_SHA256
    if ($record.sha256 -cne $ExpectedSha256 -or $record.publisherSha256 -cne $PublisherLeafSha256) {
        throw 'Store collector Authenticode readback differs from the reviewed binary or leaf'
    }
    $record | ConvertTo-Json -Compress
} finally {
    $stream.Dispose()
}
