#Requires -Version 7.4
# Verifies one signed Windows amd64 agent package with bundled Node.js on a clean
# runner and writes the signature receipt. The candidate files are only read.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Candidate,
    [Parameter(Mandatory)][string]$Stage
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$version = $env:TT_AGENT_VERSION
$name = "tokentimer-agent-$version-windows-amd64"
$assetNames = [ordered]@{
    archive = "$name.tgz"
    checksum = "$name.tgz.sha256"
    sbom = "$name.cdx.json"
    inventory = "$name.inventory.json"
    inventorySignature = "$name.inventory.json.p7"
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

node (Join-Path $PSScriptRoot 'windows-bundle.cjs') check --dir $Candidate --version $version --source-commit $env:GITHUB_SHA
$archive = Join-Path $Candidate $assetNames.archive
python -I (Join-Path $PSScriptRoot 'windows-agent-release-archive.py') extract --archive $archive `
    --sha256 (Get-Sha256 $archive) --version $version --architecture amd64 --stage $Stage
$root = Join-Path $Stage 'package'
$selector = Join-Path $PSScriptRoot 'windows-signing-targets.cjs'
$targets = @(node -e 'for (const file of require(process.argv[1]).collect(process.argv[2], "amd64")) console.log(file);' $selector $root)
if (!$targets.Count) { throw 'No Windows signing targets' }

Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')
$pins = @{ PublisherProfileEku = $env:TT_SIGNING_PROFILE_EKU; PublisherIssuerSha256 = $env:TT_SIGNING_ISSUER_SHA256 }
$files = foreach ($target in $targets) {
    $path = [IO.Path]::GetRelativePath($root, $target).Replace('\', '/')
    try { $record = Confirm-ReleaseAuthenticodeSignature -Path $target @pins }
    catch { throw "Authenticode verification failed for ${path}: $($_.Exception.Message)" }
    Write-Host "Verified $path | $($record.publisher) | $($record.timestamp) | $($record.sha256)"
    [ordered]@{
        path = $path
        sha256 = $record.sha256
        publisher = $record.publisher
        publisherSha256 = $record.publisherSha256
        timestampSignerSha256 = $record.timestampSignerSha256
        timestamp = $record.timestamp
    }
}

# Node.js keeps the signature of its own publisher. Its digest is pinned and was
# checked above against the reviewed release.
$runtime = Join-Path $root 'runtime/amd64/node.exe'
$runtimeSignature = Get-AuthenticodeSignature -LiteralPath $runtime
if ($runtimeSignature.Status -ne 'Valid' -or !$runtimeSignature.TimeStamperCertificate) { throw 'Bundled Node.js signature is invalid' }

$inventory = Join-Path $Candidate $assetNames.inventory
$signature = Join-Path $Candidate $assetNames.inventorySignature
$inventoryDigest = Get-Sha256 $inventory
$verifier = Import-Module (Join-Path $PSScriptRoot 'windows-inventory-cms.psm1') -PassThru
. (Join-Path $PSScriptRoot 'windows-signing-chain-cache.ps1')
$proof = & $verifier {
    param($InventoryPath, $SignaturePath, $Digest)
    Read-WindowsInventoryCms (Read-InventoryVerificationFile $InventoryPath 16MB) (Read-InventoryVerificationFile $SignaturePath 17MB) $Digest
} $inventory $signature $inventoryDigest
# The strict check below reads revocation data from the Windows cache only. Fill
# it first, and only for chains that this machine already trusts.
foreach ($signer in @(
        @{ Certificate = $proof.TimestampSigner; Others = $proof.TimestampCertificates; Usage = '1.3.6.1.5.5.7.3.8' }
        @{ Certificate = $proof.Publisher; Others = $proof.PublisherCertificates; Usage = '1.3.6.1.5.5.7.3.3' })) {
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.ExtraStore.AddRange($signer.Others)
        $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($signer.Usage))
        $chain.ChainPolicy.VerificationTime = $proof.Timestamp.UtcDateTime
        $chain.ChainPolicy.DisableCertificateDownloads = $true
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        if (!$chain.Build($signer.Certificate)) { throw 'The inventory signature chain is not trusted' }
        Assert-WindowsSigningChain -Chain $chain -Certificate $signer.Certificate
    } finally {
        $chain.Dispose()
    }
}
$null = Confirm-WindowsInventoryCms -InventoryPath $inventory -SignaturePath $signature -ExpectedInventorySha256 $inventoryDigest @pins
# Administrators compare the signatures with the publisher ID printed in the guide.
$guide = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../docs/certops/agent/windows/verify-archive.md') -Raw
if (!$guide.Contains("'$($env:TT_SIGNING_PROFILE_EKU)'")) { throw 'The verification guide shows another publisher ID' }
$inventoryPublisher = $proof.Publisher.GetCertHashString('SHA256').ToLowerInvariant()
if (@(@($files.publisherSha256) + $inventoryPublisher | Select-Object -Unique).Count -ne 1) {
    throw 'The files and the inventory must share one publisher certificate'
}

$assets = [ordered]@{}
foreach ($role in $assetNames.Keys) {
    $assets[$role] = [ordered]@{ name = $assetNames[$role]; sha256 = Get-Sha256 (Join-Path $Candidate $assetNames[$role]) }
}
[ordered]@{
    schemaVersion = 1
    kind = 'windows-bundled-agent'
    status = 'passed'
    sourceSha = $env:GITHUB_SHA
    version = $version
    architecture = 'amd64'
    nodeVersion = (Get-Content -LiteralPath (Join-Path $root 'runtime/manifest.json') -Raw | ConvertFrom-Json).version
    runId = $env:GITHUB_RUN_ID
    runAttempt = $env:GITHUB_RUN_ATTEMPT
    profileEku = $env:TT_SIGNING_PROFILE_EKU
    issuerSha256 = $env:TT_SIGNING_ISSUER_SHA256
    fileDigest = 'SHA256'
    timestampProtocol = 'RFC3161'
    timestampDigest = 'SHA256'
    assets = $assets
    files = @($files)
    runtime = [ordered]@{
        path = 'runtime/amd64/node.exe'
        sha256 = Get-Sha256 $runtime
        publisherSha256 = $runtimeSignature.SignerCertificate.GetCertHashString('SHA256').ToLowerInvariant()
    }
    inventoryPublisherSha256 = $inventoryPublisher
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Candidate 'windows-bundle-authenticode.json')
