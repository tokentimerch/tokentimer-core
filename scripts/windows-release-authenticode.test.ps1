#Requires -Version 7.4
$ErrorActionPreference = 'Stop'

function Assert-Rejected([scriptblock]$Action, [string]$Message) {
    try { & $Action } catch {
        if ($_.Exception.Message -like "*$Message*") { return }
        throw
    }
    throw "Expected refusal: $Message"
}

$module = Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1') -PassThru
# Build an actual three-element X.509 chain in memory using a private test root.
# This exercises the pin selector on a validated chain without changing trust stores.
& $module {
    $rootKey = [Security.Cryptography.RSA]::Create(2048)
    $issuerKey = [Security.Cryptography.RSA]::Create(2048)
    $leafKey = [Security.Cryptography.RSA]::Create(2048)
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    $root = $issuer = $leaf = $null
    try {
        $sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $begin = [DateTimeOffset]::UtcNow.AddMinutes(-5)
        $end = $begin.AddDays(1)
        $rootReq = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Pin Test Root', $rootKey, $sha256, $padding)
        $rootReq.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $root = $rootReq.CreateSelfSigned($begin, $end)
        $issuerReq = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Pin Test Issuer', $issuerKey, $sha256, $padding)
        $issuerReq.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $issuerPublic = $issuerReq.Create($root, $begin, $end, [byte[]](1..16))
        $issuer = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issuerPublic, $issuerKey)
        $issuerPublic.Dispose()
        $leafReq = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Pin Test Leaf', $leafKey, $sha256, $padding)
        $leaf = $leafReq.Create($issuer, $begin, $end, [byte[]](17..32))
        $chain.ChainPolicy.TrustMode = [Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
        $null = $chain.ChainPolicy.CustomTrustStore.Add($root)
        $null = $chain.ChainPolicy.ExtraStore.Add($issuer)
        $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        if (!$chain.Build($leaf) -or $chain.ChainElements.Count -ne 3) { throw 'Synthetic certificate chain did not validate' }
        $leafPin = $leaf.GetCertHashString('SHA256').ToLowerInvariant()
        Assert-AuthenticodeIssuerPin $chain $root.GetCertHashString('SHA256').ToLowerInvariant()
        Assert-AuthenticodeIssuerPin $chain $issuer.GetCertHashString('SHA256').ToLowerInvariant()
        foreach ($pin in @($leafPin, ('4' * 64))) {
            $rejected = $false
            try { Assert-AuthenticodeIssuerPin $chain $pin } catch {
                if ($_.Exception.Message -notlike '*Publisher issuer does not match the independent pin*') { throw }
                $rejected = $true
            }
            if (!$rejected) { throw 'Expected issuer pin refusal' }
        }
    } finally {
        $chain.Dispose()
        foreach ($item in @($root, $issuer, $leaf, $rootKey, $issuerKey, $leafKey)) { if ($item) { $item.Dispose() } }
    }
}
$signed = (Get-Command node.exe).Source
if ((Get-AuthenticodeSignature -LiteralPath $signed).Status -ne 'Valid') { throw 'Signed upstream Node.exe fixture is unavailable' }
$profile = '1.3.6.1.4.1.311.97.123.456.789'
$issuer = '1' * 64
Assert-Rejected {
    Confirm-ReleaseAuthenticodeSignature -Path $signed -PublisherProfileEku $profile -PublisherIssuerSha256 $issuer
} 'Unexpected Authenticode publisher profile'

$temporary = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('tt-signature-test-' + [guid]::NewGuid()))
try {
    $unsigned = Join-Path $temporary.FullName 'unsigned.ps1'
    Set-Content -LiteralPath $unsigned -Value '# Signature test fixture'
    Assert-Rejected {
        Confirm-ReleaseAuthenticodeSignature -Path $unsigned -PublisherProfileEku $profile -PublisherIssuerSha256 $issuer
    } '(NotSigned)'

    $tampered = Join-Path $temporary.FullName 'modified.exe'
    $bytes = [IO.File]::ReadAllBytes($signed)
    $bytes[10] = $bytes[10] -bxor 1
    [IO.File]::WriteAllBytes($tampered, $bytes)
    Assert-Rejected {
        Confirm-ReleaseAuthenticodeSignature -Path $tampered -PublisherProfileEku $profile -PublisherIssuerSha256 $issuer
    } '(HashMismatch)'
} finally {
    if (Test-Path -LiteralPath $unsigned) { Remove-Item -LiteralPath $unsigned }
    if (Test-Path -LiteralPath $tampered) { Remove-Item -LiteralPath $tampered }
    Remove-Item -LiteralPath $temporary.FullName
}

$fixture = Join-Path $PSScriptRoot 'fixtures/windows-rfc3161/untimestamped.p7'
Assert-Rejected {
    & $module {
        param($path)
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode([IO.File]::ReadAllBytes($path))
        Read-AuthenticodeTimestamp $cms.SignerInfos[0]
    } $fixture
} 'Expected exactly one RFC 3161 timestamp'
Write-Host 'Windows signature refusal checks passed.'
