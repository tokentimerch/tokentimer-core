#Requires -Version 7.4
# Trial only. Signs an agent archive with a certificate that exists on one disposable
# GitHub runner. It uses no secret, no cloud signing service and none of the product's
# signing workflows, and nothing that it signs may leave the runner.
#
# -Action sign     creates the certificate, signs the files listed by windows-signing-targets.cjs,
#                  deletes the private key, then rebuilds the archive with the release tool
# -Action cleanup  removes the certificate from the trust stores of the runner
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('sign', 'cleanup')][string]$Action,
    [string]$Archive,
    [ValidateSet('generic', 'amd64')][string]$Architecture = 'generic',
    [string]$Stage
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') { throw 'Only a disposable GitHub-hosted runner may create this certificate' }

$subject = 'CN=Temporary trial signer (not a release)'
# 32473 is the enterprise number reserved for examples (RFC 5612). It stands for the publisher ID.
$publisherId = '1.3.6.1.4.1.32473.1137.1'
$stores = 'My', 'Root', 'TrustedPublisher'

if ($Action -ceq 'cleanup') {
    foreach ($store in $stores) {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Subject -CEQ $subject | ForEach-Object {
            Remove-Item -LiteralPath $_.PSPath
            "removed the temporary certificate from LocalMachine\$store"
        }
        if (Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Subject -CEQ $subject) { throw "The temporary certificate is still in $store" }
    }
    return
}

$archiveFile = Get-Item -LiteralPath $Archive
$version = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../packages/agent/package.json') | ConvertFrom-Json).version
$repackager = Join-Path $PSScriptRoot 'windows-agent-release-archive.py'
$release = @('--archive', $archiveFile.FullName, '--sha256', (Get-FileHash -LiteralPath $archiveFile.FullName).Hash.ToLowerInvariant(),
    '--version', $version, '--architecture', $Architecture, '--stage', (Join-Path $Stage 'files'))
New-Item -ItemType Directory -Path $Stage, (Join-Path $Stage 'signed') | Out-Null
python $repackager extract @release
if ($LASTEXITCODE) { throw 'The archive could not be extracted' }

$package = Join-Path $Stage 'files/package'
$targets = @(node -e 'for (const file of require(process.argv[1]).collect(process.argv[2], process.argv[3])) console.log(file);' (Join-Path $PSScriptRoot 'windows-signing-targets.cjs') (Resolve-Path $package).Path $Architecture)
if ($LASTEXITCODE -or -not $targets.Count) { throw 'No signing targets' }
foreach ($file in $targets) {
    if ((Get-AuthenticodeSignature -LiteralPath $file).Status -cne 'NotSigned') { throw "Already signed: $file" }
}

$certificate = New-SelfSignedCertificate -Subject $subject -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm RSA -KeyLength 3072 `
    -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -KeyUsage DigitalSignature -NotAfter (Get-Date).AddHours(12) `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3,$publisherId")
$exported = Join-Path $Stage 'must-not-exist.pfx'
$refused = $false
try { Export-PfxCertificate -Cert $certificate -FilePath $exported -Password (ConvertTo-SecureString 'unused' -AsPlainText -Force) | Out-Null } catch { $refused = $true }
if (-not $refused -or (Test-Path -LiteralPath $exported)) { throw 'The private key can be exported' }
'the private key cannot be exported'

# The signature is not trusted until this runner trusts the certificate.
$first = Set-AuthenticodeSignature -LiteralPath $targets[0] -Certificate $certificate -HashAlgorithm SHA256
if ($first.Status -ceq 'Valid') { throw 'The signature was already trusted before the certificate' }
"before the runner trusts the certificate: $($first.Status)"
$public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate.RawData)
foreach ($name in 'Root', 'TrustedPublisher') {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($name, 'LocalMachine')
    $store.Open('ReadWrite')
    try { $store.Add($public) } finally { $store.Close() }
}
foreach ($file in $targets) {
    if ($file -cne $targets[0]) { Set-AuthenticodeSignature -LiteralPath $file -Certificate $certificate -HashAlgorithm SHA256 | Out-Null }
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -cne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne $certificate.Thumbprint) { throw "Signing failed for ${file}: $($signature.Status)" }
    "signed $([IO.Path]::GetRelativePath((Resolve-Path $package).Path, $file).Replace('\', '/'))"
}
# Nothing else gets signed on this runner.
Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($certificate.Thumbprint)" -DeleteKey
'the private key is deleted'

# The release tool compares every other file with the unsigned archive, node.exe included.
$signed = Join-Path $Stage "signed/$($archiveFile.Name)"
$digest = python $repackager repack @release --output $signed
if ($LASTEXITCODE -or $digest -cnotmatch '^[a-f0-9]{64}$') { throw 'The signed archive could not be rebuilt' }
"signed archive: $($targets.Count) files signed, sha256 $digest"
if ($env:GITHUB_ENV) {
    "CERTOPS_WINDOWS_SIGNED_ARCHIVE=$((Resolve-Path $signed).Path)",
    "CERTOPS_WINDOWS_PUBLISHER_ID=$publisherId",
    "CERTOPS_WINDOWS_SIGNER_SHA256=$($public.GetCertHashString('SHA256').ToLowerInvariant())" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
}
