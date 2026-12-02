#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('scmController','processWitness')][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$UnsignedPeSha256,
    [Parameter(Mandatory)][string]$Directory,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$SignedPeSha256,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$UnsignedBuildSha256,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$PublisherLeafSha256,
    [string]$ProfileEku,
    [ValidatePattern('^[a-f0-9]{64}$')][string]$IssuerSha256
)
$ErrorActionPreference = 'Stop'
if ($Role -cnotin @('scmController','processWitness')) { throw 'Exact Store helper role required' }
$root = Get-Item -LiteralPath $Directory
if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'An exact Store helper artifact directory is required'
}
$name = if ($Role -ceq 'scmController') { 'store-scm-controller.exe' } else { 'store-process-witness.exe' }
$items = @(Get-ChildItem -LiteralPath $Directory -Force)
if ($items.Count -ne 2 -or ($items | Where-Object { $_ -isnot [IO.FileInfo] -or
    ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -cnotin @($name,'unsigned-build.json') })) {
    throw 'Expected one exact Store helper and its unsigned build receipt'
}
$file = Join-Path $Directory $name
$build = Join-Path $Directory 'unsigned-build.json'
$size = (Get-Item -LiteralPath $build).Length
if ($size -lt 1 -or $size -gt 8192) { throw 'Bounded Store helper build receipt required' }
$unsigned = Get-Content -LiteralPath $build -Raw | ConvertFrom-Json -AsHashtable
$built = (Get-FileHash -LiteralPath $build -Algorithm SHA256).Hash.ToLowerInvariant()
if ($unsigned.schema -cne 'certops-adcs-store-helper-unsigned-build-v1' -or $unsigned.role -cne $Role -or
    $unsigned.sourceCommit -cne $SourceCommit -or $unsigned.platform -cne 'windows/amd64' -or $unsigned.file -cne $name -or
    $unsigned.unsignedPeSha256 -cne $UnsignedPeSha256 -or $unsigned.recipeSha256 -cne
    (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'build-store-calibration-helper.ps1')).Hash.ToLowerInvariant() -or
    !$unsigned.toolchain) { throw 'The original Store helper build receipt differs from the review' }

if (!$SignedPeSha256) {
    if ((Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant() -cne $UnsignedPeSha256 -or
        (Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'NotSigned') { throw 'The Store helper is not the approved unsigned PE' }
    [pscustomobject]@{ path = $file; unsignedBuildSha256 = $built }
    return
}
if ($built -cne $UnsignedBuildSha256 -or !$PublisherLeafSha256 -or !$ProfileEku -or !$IssuerSha256) {
    throw 'The signer must bind the exact Store helper build and publisher'
}
Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')
$signed = Confirm-ReleaseAuthenticodeSignature -Path $file -PublisherProfileEku $ProfileEku -PublisherIssuerSha256 $IssuerSha256
if ($signed.sha256 -cne $SignedPeSha256 -or $signed.publisherSha256 -cne $PublisherLeafSha256) {
    throw 'Independently read Store helper signature differs from the signer output'
}
$receipt = [ordered]@{
    schema = 'certops-adcs-store-calibration-helper-build-v1'
    role = $Role
    sourceCommit = $SourceCommit
    platform = 'windows/amd64'
    peSha256 = $signed.sha256
    buildChainId = "sha256:$built"
}
$output = Join-Path $Directory ([IO.Path]::GetFileNameWithoutExtension($name) + '-build.json')
[IO.File]::WriteAllText($output, ($receipt | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $Directory 'authenticode.json'), ($signed | ConvertTo-Json -Compress -Depth 8), [Text.UTF8Encoding]::new($false))
