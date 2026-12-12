# Exercise the real CA-side public certificate read and receipt guards.
# ARM metadata, registry and the certificate store command are doubled.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path $PSScriptRoot '../infra/certops-adcs/Read-SignedIisCaOrigin.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($declaration in $ast.EndBlock.Statements) {
  if ($declaration -is [Management.Automation.Language.FunctionDefinitionAst]) {
    . ([scriptblock]::Create($declaration.Extent.Text))
  }
}

function New-PublicCertificateFixture([bool]$IsCa) {
  $key = [Security.Cryptography.RSACng]::new(2048)
  try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
      'CN=TTQualificationRoot',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $extensions = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($IsCa,$false,0,$true)
    $request.CertificateExtensions.Add($extensions)
    $certificate = $request.CreateSelfSigned($now.AddHours(-1),$now.AddHours(3))
    try {
      [pscustomobject]@{ der = $certificate.RawData; thumb = $certificate.Thumbprint }
    } finally { $certificate.Dispose() }
  } finally { $key.Dispose() }
}

$now = [DateTimeOffset]::UtcNow
$inputOrigin = @{
  PrepareRunId = '200'
  PrepareAttempt = '1'
  CandidateSha = 'a' * 40
  SubscriptionId = [guid]'10000000-0000-4000-8000-000000000001'
  CaVmId = [guid]'10000000-0000-4000-8000-000000000002'
  LeaseCreatedAt = $now.AddHours(-1).ToString('o')
  LeaseExpiresAt = $now.AddHours(3).ToString('o')
}
$rootFixture = New-PublicCertificateFixture $true
$substitution = New-PublicCertificateFixture $true
$notCa = New-PublicCertificateFixture $false
if ($rootFixture.thumb -ceq $substitution.thumb) { throw 'Expected two distinct same-subject fixture certificates' }
$domainSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-16384-32768-65536')
$memberSid = [Security.Principal.SecurityIdentifier]::new($domainSid.Value + '-1002')
$memberSidSha256 = Get-SignedIisCaSha256 ([Text.Encoding]::ASCII.GetBytes($memberSid.Value))
$configuration = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'

function Reset-CaFixture {
  $script:metadata = @{
    subscriptionId = $inputOrigin.SubscriptionId.ToString('D')
    resourceGroupName = 'tt-certops-200-1'
    name = 'domain-ca'
    vmId = $inputOrigin.CaVmId.ToString('D')
    tagsList = @(
      [pscustomobject]@{ name = 'purpose'; value = 'certops-adcs-qualification' }
      [pscustomobject]@{ name = 'candidateSha'; value = $inputOrigin.CandidateSha }
      [pscustomobject]@{ name = 'expiresAt'; value = $inputOrigin.LeaseExpiresAt }
    )
  }
  $script:machine = [pscustomobject]@{ Name = 'tt-ca'; PartOfDomain = $true; Domain = 'lab.certops.test' }
  $script:sid = 'S-1-5-18'
  $script:serviceState = 'Running'
  $script:active = 'TTQualificationRoot'
  $script:hashes = @($rootFixture.thumb)
  $script:storedDer = $rootFixture.der
  $script:adComputer = [pscustomobject]@{ Enabled = $true; DNSHostName = 'tt-agent.lab.certops.test'; SamAccountName = 'TT-AGENT$'; SID = $memberSid }
  $script:storeReads = 0
  $script:metadataReads = 0
  $script:afterRead = {}
}
function Invoke-RestMethod {
  param([switch]$UseBasicParsing,[int]$TimeoutSec,[int]$MaximumRedirection,[hashtable]$Headers,[uri]$Uri)
  $field = $Uri.Segments[-1]
  $format = if ($field -ceq 'tagsList') { 'json' } else { 'text' }
  if ($Uri.Scheme -cne 'http' -or $Uri.Host -cne '169.254.169.254' -or $Uri.Port -ne 80 -or
      $Uri.AbsolutePath -cne "/metadata/instance/compute/$field" -or
      $Uri.Query -cne "?api-version=2021-02-01&format=$format" -or
      $Headers.Count -ne 1 -or $Headers.Metadata -cne 'true' -or $TimeoutSec -ne 5 -or $MaximumRedirection -ne 0 -or
      -not $UseBasicParsing -or -not $script:metadata.ContainsKey($field)) { throw 'Unexpected IMDS read' }
  $script:metadataReads++
  if ($field -ceq 'tagsList') { ,$script:metadata[$field] } else { $script:metadata[$field] }
}
function Import-Module {
  [CmdletBinding()]param([string]$Name)
  if ($Name -cne 'ActiveDirectory') { throw 'Unexpected AD module' }
}
function Get-ADDomain {
  [CmdletBinding()]param([string]$Server)
  if ($Server -cne 'tt-ca.lab.certops.test') { throw 'Unexpected AD server' }
  [pscustomobject]@{ DNSRoot = 'lab.certops.test'; DomainSID = $domainSid }
}
function Get-ADComputer {
  [CmdletBinding()]param([string]$Identity,[string]$Server,[string[]]$Properties)
  if ($Identity -cne 'TT-AGENT' -or $Server -cne 'tt-ca.lab.certops.test' -or
      ($Properties -join ',') -cne 'DNSHostName,Enabled') { throw 'Unexpected AD account query' }
  $script:adComputer
}
function Get-SignedIisCaLocalSid { $script:sid }
function Get-CimInstance([string]$ClassName) {
  if ($ClassName -cne 'Win32_ComputerSystem') { throw 'Unexpected CIM read' }
  $script:machine
}
function Get-Service([string]$Name) {
  if ($Name -cne 'CertSvc') { throw 'Unexpected service read' }
  [pscustomobject]@{ Status = $script:serviceState }
}
function Get-ItemPropertyValue([string]$LiteralPath,[string]$Name) {
  if ($LiteralPath -ceq $configuration -and $Name -ceq 'Active') { return $script:active }
  if ($LiteralPath -ceq "$configuration\TTQualificationRoot" -and $Name -ceq 'CACertHash') { return $script:hashes }
  throw 'Unexpected CA registry read'
}
function Get-Item([string]$LiteralPath) {
  if ($LiteralPath -cne ('Cert:\LocalMachine\My\' + (ConvertTo-SignedIisCaThumbprint $script:hashes))) {
    throw 'Unexpected certificate store read'
  }
  $script:storeReads++
  . $script:afterRead
  [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$script:storedDer)
}
function Assert-CaOriginRefused([hashtable]$Expected,[string]$Message,[int]$ExpectedStoreReads) {
  try {
    $null = Read-SignedIisCaOrigin $Expected
    throw 'Expected refusal before producing any CA origin receipt'
  } catch { if ($_.Exception.Message -cne $Message) { throw } }
  if ($script:storeReads -ne $ExpectedStoreReads) { throw 'Unexpected public CA store read count' }
}

Reset-CaFixture
$proof = Read-SignedIisCaOrigin $inputOrigin
$hasher = [Security.Cryptography.SHA256]::Create()
try { $expectedDigest = [BitConverter]::ToString($hasher.ComputeHash($rootFixture.der)).Replace('-','').ToLowerInvariant() }
finally { $hasher.Dispose() }
$rawGroupId = '/subscriptions/' + $inputOrigin.SubscriptionId.ToString('D') + '/resourceGroups/tt-certops-200-1'
if ($proof.scope -cne 'signed-iis-ca-origin-readback' -or $proof.prepareRunId -cne '200' -or $proof.prepareAttempt -cne '1' -or
    $proof.candidateSha -cne $inputOrigin.CandidateSha -or $proof.leaseCreatedAt -cne $inputOrigin.LeaseCreatedAt -or
    $proof.leaseExpiresAt -cne $inputOrigin.LeaseExpiresAt -or $proof.certSvcState -cne 'Running' -or
    $proof.rootCaCertificateSha256 -cne $expectedDigest -or $proof.memberMachineSidSha256 -cne $memberSidSha256 -or
    $proof.resourceGroupSha256 -cne (Get-SignedIisCaSha256 ([Text.Encoding]::UTF8.GetBytes($rawGroupId))) -or
    $proof.caVmIdSha256 -cne (Get-SignedIisCaSha256 ([Text.Encoding]::ASCII.GetBytes($inputOrigin.CaVmId.ToString('D')))) -or
    $script:metadataReads -ne 10 -or $script:storeReads -ne 1) { throw 'Unexpected CA origin receipt scope' }
$json = $proof | ConvertTo-Json -Compress
if ($json.Contains($inputOrigin.SubscriptionId.ToString('D')) -or $json.Contains($inputOrigin.CaVmId.ToString('D')) -or
    $json.Contains('tt-certops-200-1') -or $json.Contains($rootFixture.thumb) -or $json.Contains($memberSid.Value) -or
    $json.Contains([Convert]::ToBase64String($rootFixture.der))) { throw 'CA origin receipt exposed raw identifiers or DER' }

Reset-CaFixture
$script:adComputer.Enabled = $false
Assert-CaOriginRefused $inputOrigin 'Original IIS enabled member AD account differs' 1
Reset-CaFixture
$script:adComputer.SID = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1002')
Assert-CaOriginRefused $inputOrigin 'Original IIS enabled member AD account differs' 1

Reset-CaFixture
$expired = $inputOrigin.Clone()
$expired.LeaseCreatedAt = $now.AddHours(-5).ToString('o')
$expired.LeaseExpiresAt = $now.AddHours(-1).ToString('o')
Assert-CaOriginRefused $expired 'Original IIS root CA lease is inactive' 0
if ($script:metadataReads -ne 0) { throw 'Expired lease reached metadata' }
Reset-CaFixture
$script:metadata.tagsList[2].value = $now.AddHours(4).ToString('o')
Assert-CaOriginRefused $inputOrigin 'Original IIS root CA purpose, candidate or lease tag differs' 0
Reset-CaFixture
$script:metadata.vmId = '10000000-0000-4000-8000-000000000003'
Assert-CaOriginRefused $inputOrigin 'Original IIS root CA VM identity differs' 0
Reset-CaFixture
$script:afterRead = { $script:metadata.vmId = '10000000-0000-4000-8000-000000000003' }
Assert-CaOriginRefused $inputOrigin 'Original IIS root CA VM identity differs' 1
Reset-CaFixture
$script:sid = 'S-1-5-19'
Assert-CaOriginRefused $inputOrigin 'Expected the protected IIS root CA command under LocalSystem' 0
Reset-CaFixture
$script:machine.Name = 'tt-ca-switch'
Assert-CaOriginRefused $inputOrigin 'Expected the isolated original IIS root CA host' 0
foreach ($state in @('Stopped','StartPending','StopPending','Paused')) {
  Reset-CaFixture
  $script:serviceState = $state
  Assert-CaOriginRefused $inputOrigin 'Original IIS root CertSvc is not running' 0
}
Reset-CaFixture
$script:afterRead = { $script:serviceState = 'Stopped' }
Assert-CaOriginRefused $inputOrigin 'Original IIS root CertSvc is not running' 1
Reset-CaFixture
$script:active = 'TTQualificationDestination'
Assert-CaOriginRefused $inputOrigin 'Original IIS root CA configuration differs' 0
Reset-CaFixture
$script:hashes += $substitution.thumb
Assert-CaOriginRefused $inputOrigin 'Expected one original IIS root CA certificate generation' 0
Reset-CaFixture
# AD CS may return one generation as spaced hex pairs instead of contiguous thumbprint text.
$script:hashes = @((($rootFixture.thumb -split '(.{2})' | Where-Object { $_ }) -join ' ').ToLowerInvariant())
$proofSpaced = Read-SignedIisCaOrigin $inputOrigin
if ($proofSpaced.rootCaCertificateSha256 -cne $expectedDigest) { throw 'Spaced CACertHash thumbprint was not normalized' }
Reset-CaFixture
$script:afterRead = { $script:hashes = @($substitution.thumb) }
Assert-CaOriginRefused $inputOrigin 'Active IIS root CA certificate generation changed during readback' 1
Reset-CaFixture
$script:storedDer = $substitution.der
Assert-CaOriginRefused $inputOrigin 'Public IIS root CA certificate differs from the active store selection' 1
Reset-CaFixture
$script:hashes = @($notCa.thumb)
$script:storedDer = $notCa.der
Assert-CaOriginRefused $inputOrigin 'IIS root CA certificate is inactive or lacks CA authority' 1
Write-Output 'IIS CA origin fixture: public DER and AD account digests, spaced CACertHash normalization, and fail-closed cases'
