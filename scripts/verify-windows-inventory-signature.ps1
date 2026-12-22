#Requires -Version 7.4
# Verifies the publisher signature of a Windows agent package inventory. It must use
# the certificate of the packaged files and the publisher ID printed in the guide.
# Returns the SHA-256 of that certificate.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Inventory,
    [Parameter(Mandatory)][string]$Signature,
    [Parameter(Mandatory)][string[]]$FilePublisherSha256,
    [Parameter(Mandatory)][string]$PublisherProfileEku,
    [Parameter(Mandatory)][string]$PublisherIssuerSha256
)

$ErrorActionPreference = 'Stop'
$inventoryDigest = (Get-FileHash -LiteralPath $Inventory -Algorithm SHA256).Hash.ToLowerInvariant()
$verifier = Import-Module (Join-Path $PSScriptRoot 'windows-inventory-cms.psm1') -PassThru
. (Join-Path $PSScriptRoot 'windows-signing-chain-cache.ps1')
$proof = & $verifier {
    param($InventoryPath, $SignaturePath, $Digest)
    Read-WindowsInventoryCms (Read-InventoryVerificationFile $InventoryPath 16MB) (Read-InventoryVerificationFile $SignaturePath 17MB) $Digest
} $Inventory $Signature $inventoryDigest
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
$null = Confirm-WindowsInventoryCms -InventoryPath $Inventory -SignaturePath $Signature -ExpectedInventorySha256 $inventoryDigest `
    -PublisherProfileEku $PublisherProfileEku -PublisherIssuerSha256 $PublisherIssuerSha256
# Administrators compare the signatures with the publisher ID printed in the guide.
$guide = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../docs/certops/agent/windows/verify-archive.md') -Raw
if (!$guide.Contains("'$PublisherProfileEku'")) { throw 'The verification guide shows another publisher ID' }
$inventoryPublisher = $proof.Publisher.GetCertHashString('SHA256').ToLowerInvariant()
if (@($FilePublisherSha256 + $inventoryPublisher | Select-Object -Unique).Count -ne 1) {
    throw 'The files and the inventory must share one publisher certificate'
}
$inventoryPublisher
