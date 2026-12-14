#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
. (Join-Path $PSScriptRoot 'windows-signing-chain-cache.ps1')

$sha256Oid = '2.16.840.1.101.3.4.2.1'
$codeSigningOid = '1.3.6.1.5.5.7.3.3'
$timestampingOid = '1.3.6.1.5.5.7.3.8'

function Read-AuthenticodeTimestamp([Security.Cryptography.Pkcs.SignerInfo]$Signer) {
    $attributes = @($Signer.UnsignedAttributes | Where-Object { $_.Oid.Value -ceq '1.3.6.1.4.1.311.3.3.1' })
    if ($attributes.Count -ne 1 -or $attributes[0].Values.Count -ne 1 -or $Signer.CounterSignerInfos.Count -ne 0 -or
        @($Signer.UnsignedAttributes | Where-Object { $_.Oid.Value -ceq '1.3.6.1.4.1.311.2.4.1' }).Count) {
        throw 'Expected exactly one RFC 3161 timestamp and no secondary signatures'
    }
    $bytes = $attributes[0].Values[0].RawData
    $token = $null
    $consumed = 0
    $timestampSigner = $null
    if (![Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode(
            [ReadOnlyMemory[byte]]::new($bytes), [ref]$token, [ref]$consumed) -or
        $consumed -ne $bytes.Length -or $token.TokenInfo.HashAlgorithmId.Value -cne $sha256Oid -or
        !$token.VerifySignatureForSignerInfo($Signer, [ref]$timestampSigner, $null) -or
        $token.TokenInfo.Timestamp -gt [DateTimeOffset]::UtcNow) {
        throw 'The SHA-256 RFC 3161 timestamp does not verify against the Authenticode signer'
    }
    $timestampCms = $token.AsSignedCms()
    if ($timestampCms.SignerInfos.Count -ne 1 -or $timestampCms.SignerInfos[0].DigestAlgorithm.Value -cne $sha256Oid) {
        throw 'The RFC 3161 timestamp must have one SHA-256 signer'
    }
    [pscustomobject]@{
        Time = $token.TokenInfo.Timestamp
        Signer = $timestampSigner
        Certificates = $timestampCms.Certificates
    }
}

function Assert-AuthenticodeIssuerPin($Chain, $IssuerPin) {
    if (!$IssuerPin) { return }
    for ($i = 1; $i -lt $Chain.ChainElements.Count; $i++) {
        if ($Chain.ChainElements[$i].Certificate.GetCertHashString('SHA256').ToLowerInvariant() -ceq $IssuerPin) { return }
    }
    $observed = @(
        for ($i = 0; $i -lt $Chain.ChainElements.Count; $i++) {
            $element = $Chain.ChainElements[$i].Certificate
            '{0}:{1}:{2}' -f $i, $element.GetCertHashString('SHA256').ToLowerInvariant(), $element.Subject
        }
    ) -join ' | '
    throw "Publisher issuer does not match the independent pin ($observed)"
}

function Assert-AuthenticodeChain($Certificate, $SupportingCertificates, $Time, $Usage, $IssuerPin) {
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.VerificationTime = $Time.UtcDateTime
        $chain.ChainPolicy.ExtraStore.AddRange($SupportingCertificates)
        $null = $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($Usage))
        Assert-WindowsSigningChain -Chain $chain -Certificate $Certificate
        Assert-AuthenticodeIssuerPin $chain $IssuerPin
    } finally {
        $chain.Dispose()
    }
}

function Confirm-ReleaseAuthenticodeSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$PublisherProfileEku,
        [Parameter(Mandatory)][string]$PublisherIssuerSha256
    )

    if (!$IsWindows) { throw 'Windows Authenticode verification is required' }
    if ($PublisherProfileEku -cnotmatch '^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.){2,}[0-9]+$' -or
        $PublisherProfileEku -cmatch '^1\.3\.6\.1\.4\.1\.311\.97\.1\.(?:0|3\.1|4\.1)(?:\.|$)' -or
        $PublisherIssuerSha256 -cnotmatch '^[a-f0-9]{64}$') {
        throw 'Independent Public Trust profile and issuer pins are required'
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or !$signature.SignerCertificate) {
        throw "Embedded Authenticode signature is invalid ($($signature.Status))"
    }
    $usages = @($signature.SignerCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } |
        ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    if ($usages -cnotcontains $codeSigningOid -or $usages -cnotcontains '1.3.6.1.4.1.311.97.1.0' -or
        $usages -cnotcontains $PublisherProfileEku) {
        throw 'Unexpected Authenticode publisher profile'
    }
    if (!$signature.TimeStamperCertificate) { throw 'Trusted Authenticode timestamp is missing' }

    if (!('WindowsAuthenticodeMessage' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'windows-authenticode-message.cs')
    }
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode([WindowsAuthenticodeMessage]::Read([IO.Path]::GetFullPath($Path)))
    if ($cms.Detached -or $cms.ContentInfo.ContentType.Value -cne '1.3.6.1.4.1.311.2.1.4' -or $cms.SignerInfos.Count -ne 1) {
        throw 'Expected a single embedded Authenticode signer'
    }
    $signer = $cms.SignerInfos[0]
    $publisherHash = $signature.SignerCertificate.GetCertHashString('SHA256')
    if (!$signer.Certificate -or $signer.Certificate.GetCertHashString('SHA256') -cne $publisherHash -or
        $signer.DigestAlgorithm.Value -cne $sha256Oid) { throw 'Authenticode signer or signing digest mismatch' }

    $reader = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[byte]]::new($cms.ContentInfo.Content),
        [System.Formats.Asn1.AsnEncodingRules]::BER)
    $indirectData = $reader.ReadSequence()
    $null = $indirectData.ReadEncodedValue()
    $digestInfo = $indirectData.ReadSequence()
    $algorithm = $digestInfo.ReadSequence()
    if ($algorithm.ReadObjectIdentifier() -cne $sha256Oid -or $digestInfo.ReadOctetString().Length -ne 32) {
        throw 'Authenticode file digest must be SHA-256'
    }
    if ($algorithm.HasData) { $algorithm.ReadNull() }
    $algorithm.ThrowIfNotEmpty()
    $digestInfo.ThrowIfNotEmpty()
    $indirectData.ThrowIfNotEmpty()
    $reader.ThrowIfNotEmpty()

    $stamp = Read-AuthenticodeTimestamp $signer
    $stampHash = $stamp.Signer.GetCertHashString('SHA256')
    if ($stampHash -cne $signature.TimeStamperCertificate.GetCertHashString('SHA256')) {
        throw 'RFC 3161 signer differs from the timestamp trusted by Windows'
    }
    Assert-AuthenticodeChain $signer.Certificate $cms.Certificates $stamp.Time $codeSigningOid $PublisherIssuerSha256
    Assert-AuthenticodeChain $stamp.Signer $stamp.Certificates $stamp.Time $timestampingOid

    [pscustomobject]@{
        sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        publisher = $signer.Certificate.Subject
        publisherSha256 = $publisherHash.ToLowerInvariant()
        timestamp = $stamp.Time.UtcDateTime.ToString('o')
        timestampSignerSha256 = $stampHash.ToLowerInvariant()
    }
}

Export-ModuleMember -Function Confirm-ReleaseAuthenticodeSignature
