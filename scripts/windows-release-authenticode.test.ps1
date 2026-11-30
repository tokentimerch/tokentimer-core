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
