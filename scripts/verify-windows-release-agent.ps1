#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][ValidateSet('release', 'windows-material-iis-qualification')][string]$PackageProfile
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

& python (Join-Path $PSScriptRoot 'windows-agent-release-archive.py') extract --archive $Archive `
    --sha256 $env:TT_ARCHIVE_SHA256 --version $Version --stage $Stage
$root = Join-Path $Stage 'package'
$selector = Join-Path $PSScriptRoot 'windows-signing-targets.cjs'
$targets = @(node -e 'for (const file of require(process.argv[1]).collect(process.argv[2], "generic")) console.log(file);' $selector $root)
if (!$targets.Count) { throw 'No Windows signing targets' }

Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')
$signaturePolicy = @{ PublisherProfileEku = $env:TT_SIGNING_PROFILE_EKU; PublisherIssuerSha256 = $env:TT_SIGNING_ISSUER_SHA256 }
$records = foreach ($target in $targets) {
    $entry = [IO.Path]::GetRelativePath($root, $target).Replace('\', '/')
    $architecture = if ($entry -cmatch '-(amd64|arm64)\.exe$') { $Matches[1] }
    try {
        $record = Confirm-ReleaseAuthenticodeSignature -Path $target @signaturePolicy
    } catch {
        throw "Authenticode verification failed for ${entry}: $($_.Exception.Message)"
    }
    $record | Add-Member -NotePropertyMembers @{ path = $entry; architecture = $architecture }
    Write-Host "Verified $entry | $($record.publisher) | $($record.timestamp) | $($record.sha256)"
    $record
}

$receipt = [ordered]@{
    schemaVersion = 1
    status = 'passed'
    sourceSha = $env:GITHUB_SHA
    version = $Version
    runId = $env:GITHUB_RUN_ID
    runAttempt = $env:GITHUB_RUN_ATTEMPT
    signedArtifactId = $env:TT_ARTIFACT_ID
    signedArtifactDigest = $env:TT_ARTIFACT_DIGEST
    archive = [IO.Path]::GetFileName($Archive)
    archiveSha256 = $env:TT_ARCHIVE_SHA256
    architectures = @('amd64', 'arm64')
    profileEku = $env:TT_SIGNING_PROFILE_EKU
    issuerSha256 = $env:TT_SIGNING_ISSUER_SHA256
    fileDigest = 'SHA256'
    timestampProtocol = 'RFC3161'
    timestampDigest = 'SHA256'
    files = @($records)
}
if ($PackageProfile -ceq 'release') {
    $inventory = $Archive -creplace '\.tgz$', '.inventory.json'
    $receipt.inventoryPublisherSha256 = & (Join-Path $PSScriptRoot 'verify-windows-inventory-signature.ps1') `
        -Inventory $inventory -Signature "$inventory.p7" -FilePublisherSha256 $records.publisherSha256 @signaturePolicy
    foreach ($entry in @{ inventory = $inventory; inventorySignature = "$inventory.p7" }.GetEnumerator()) {
        $receipt[$entry.Key] = [ordered]@{
            name = [IO.Path]::GetFileName($entry.Value)
            sha256 = (Get-FileHash -LiteralPath $entry.Value -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    $verifyScript = Confirm-ReleaseAuthenticodeSignature -Path (Join-Path (Split-Path -Parent $Archive) 'verify-agent.ps1') @signaturePolicy
    $receipt.verifyScript = [ordered]@{ name = 'verify-agent.ps1'; sha256 = $verifyScript.sha256; publisherSha256 = $verifyScript.publisherSha256 }
}
$receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path (Split-Path -Parent $Archive) 'windows-authenticode.json')
