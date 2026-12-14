<#
Read the active public root certificate on the directly addressed original CA.
The protected preparation caller must independently verify the ARM target and
lease before invoking this script on domain-ca as SYSTEM.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareRunId,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareAttempt,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$', Options='None')][string]$CandidateSha,
  [Parameter(Mandatory)][guid]$SubscriptionId,
  [Parameter(Mandatory)][guid]$CaVmId,
  [Parameter(Mandatory)][string]$LeaseCreatedAt,
  [Parameter(Mandatory)][string]$LeaseExpiresAt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-SignedIisCaSha256([byte[]]$Bytes) {
  $hash = [Security.Cryptography.SHA256]::Create()
  try { [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
  finally { $hash.Dispose() }
}

function Get-SignedIisCaLocalSid {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $identity.User.Value } finally { $identity.Dispose() }
}

function Read-SignedIisCaImds([ValidateSet('subscriptionId','resourceGroupName','name','vmId','tagsList')][string]$Field) {
  $format = if ($Field -ceq 'tagsList') { 'json' } else { 'text' }
  try {
    Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 0 -Headers @{Metadata='true'} `
      -Uri "http://169.254.169.254/metadata/instance/compute/${Field}?api-version=2021-02-01&format=$format"
  } catch {
    throw 'Original IIS root CA VM metadata is unavailable'
  }
}

function Assert-SignedIisOriginalCaVm([System.Collections.IDictionary]$Expected, [string]$Group) {
  if ($Expected.SubscriptionId -eq [guid]::Empty -or $Expected.CaVmId -eq [guid]::Empty -or
      (Read-SignedIisCaImds subscriptionId) -ine $Expected.SubscriptionId.ToString('D') -or
      (Read-SignedIisCaImds resourceGroupName) -ine $Group -or (Read-SignedIisCaImds name) -cne 'domain-ca' -or
      (Read-SignedIisCaImds vmId) -ine $Expected.CaVmId.ToString('D')) {
    throw 'Original IIS root CA VM identity differs'
  }
  $expectedTags = [ordered]@{
    purpose = 'certops-adcs-qualification'
    candidateSha = $Expected.CandidateSha
    expiresAt = $Expected.LeaseExpiresAt
  }
  $tags = Read-SignedIisCaImds tagsList
  foreach ($name in $expectedTags.Keys) {
    $tag = @($tags | Where-Object { $_.name -ceq $name })
    if ($tag.Count -ne 1 -or $tag[0].value -cne $expectedTags[$name]) {
      throw 'Original IIS root CA purpose, candidate or lease tag differs'
    }
  }
}

function ConvertTo-SignedIisCaThumbprint([object]$Value) {
  # AD CS may store one REG_MULTI_SZ generation as contiguous hex or as spaced pairs.
  $entries = @($Value)
  if ($entries.Count -eq 20 -and (@($entries | Where-Object { [string]$_ -cnotmatch '^[a-fA-F0-9]{2}$' }).Count -eq 0)) {
    return (-join $entries).ToUpperInvariant()
  }
  if ($entries.Count -ne 1) { throw 'Expected one original IIS root CA certificate generation' }
  if ($entries[0] -is [byte[]] -and $entries[0].Length -eq 20) {
    return ([BitConverter]::ToString($entries[0]) -replace '-','').ToUpperInvariant()
  }
  $thumb = ([string]$entries[0] -replace '[^a-fA-F0-9]','').ToUpperInvariant()
  if ($thumb -cnotmatch '^[A-F0-9]{40}$') { throw 'Expected one original IIS root CA certificate generation' }
  $thumb
}

function Read-SignedIisActiveCaThumbprint {
  if ([string](Get-Service -Name 'CertSvc').Status -cne 'Running') { throw 'Original IIS root CertSvc is not running' }
  $config = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
  $active = @(Get-ItemPropertyValue -LiteralPath $config -Name 'Active')
  if ($active.Count -ne 1 -or [string]$active[0] -cne 'TTQualificationRoot') { throw 'Original IIS root CA configuration differs' }
  ConvertTo-SignedIisCaThumbprint (Get-ItemPropertyValue -LiteralPath (Join-Path $config 'TTQualificationRoot') -Name 'CACertHash')
}

function Read-SignedIisPublicCaCertificate([string]$Thumbprint) {
  $installed = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $Thumbprint)
  try { ,([byte[]]$installed.RawData) } finally { $installed.Dispose() }
}

function Get-SignedIisPublicCaFingerprint([byte[]]$Der, [string]$Thumbprint) {
  if ($null -eq $Der -or $Der.Length -lt 100 -or $Der.Length -gt 65536) { throw 'Expected a bounded public IIS root CA certificate' }
  $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
  try {
    if ($certificate.Thumbprint -cne $Thumbprint -or $certificate.RawData.Length -ne $Der.Length) {
      throw 'Public IIS root CA certificate differs from the active store selection'
    }
    $constraints = @($certificate.Extensions | Where-Object { $_.Oid.Value -ceq '2.5.29.19' })
    if ($certificate.Subject -cne $certificate.Issuer -or
        $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'TTQualificationRoot' -or
        $constraints.Count -ne 1) {
      throw 'Expected the public certificate of the original IIS root CA'
    }
    $basic = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($constraints[0],$constraints[0].Critical)
    $now = [DateTime]::UtcNow
    if (-not $basic.CertificateAuthority -or $certificate.NotBefore.ToUniversalTime() -gt $now -or
        $certificate.NotAfter.ToUniversalTime() -le $now) {
      throw 'IIS root CA certificate is inactive or lacks CA authority'
    }
    Get-SignedIisCaSha256 $certificate.RawData
  } finally { $certificate.Dispose() }
}

function Read-SignedIisCaMemberSidSha256 {
  Import-Module ActiveDirectory -ErrorAction Stop
  $server = 'tt-ca.lab.certops.test'
  $domain = Get-ADDomain -Server $server -ErrorAction Stop
  if ($domain.DNSRoot -ine 'lab.certops.test') { throw 'Original IIS laboratory AD domain differs' }
  $member = Get-ADComputer -Identity 'TT-AGENT' -Server $server -Properties DNSHostName,Enabled -ErrorAction Stop
  if (!$member.Enabled -or $member.SamAccountName -ine 'TT-AGENT$' -or $member.DNSHostName -ine 'tt-agent.lab.certops.test' -or
      !$member.SID.IsAccountSid() -or $member.SID.AccountDomainSid.Value -cne $domain.DomainSID.Value) {
    throw 'Original IIS enabled member AD account differs'
  }
  Get-SignedIisCaSha256 ([Text.Encoding]::ASCII.GetBytes($member.SID.Value))
}

function Read-SignedIisCaOrigin([System.Collections.IDictionary]$Expected) {
  $invariant = [Globalization.CultureInfo]::InvariantCulture
  $created = [DateTimeOffset]::ParseExact($Expected.LeaseCreatedAt,'o',$invariant)
  $expires = [DateTimeOffset]::ParseExact($Expected.LeaseExpiresAt,'o',$invariant)
  if ($created.ToString('o',$invariant) -cne $Expected.LeaseCreatedAt -or $expires.ToString('o',$invariant) -cne $Expected.LeaseExpiresAt -or
      $created.Offset -ne [TimeSpan]::Zero -or $expires.Offset -ne [TimeSpan]::Zero -or
      ($expires - $created).TotalHours -notin @(4,8)) { throw 'Expected the original bounded UTC IIS root CA lease' }
  $now = [DateTimeOffset]::UtcNow
  if ($now -lt $created -or $now -ge $expires) { throw 'Original IIS root CA lease is inactive' }
  if ((Get-SignedIisCaLocalSid) -cne 'S-1-5-18') { throw 'Expected the protected IIS root CA command under LocalSystem' }

  $group = 'tt-certops-' + $Expected.PrepareRunId + '-' + $Expected.PrepareAttempt
  Assert-SignedIisOriginalCaVm $Expected $group
  $machine = Get-CimInstance Win32_ComputerSystem
  if ($machine.Name -ine 'tt-ca' -or -not $machine.PartOfDomain -or $machine.Domain -ine 'lab.certops.test') {
    throw 'Expected the isolated original IIS root CA host'
  }
  $before = Read-SignedIisActiveCaThumbprint
  $der = Read-SignedIisPublicCaCertificate $before
  $publicSha256 = Get-SignedIisPublicCaFingerprint $der $before
  $memberMachineSidSha256 = Read-SignedIisCaMemberSidSha256
  if ((Read-SignedIisActiveCaThumbprint) -cne $before) { throw 'Active IIS root CA certificate generation changed during readback' }
  Assert-SignedIisOriginalCaVm $Expected $group
  $observed = [DateTimeOffset]::UtcNow
  if ($observed -lt $created -or $observed -ge $expires) { throw 'Original IIS root CA lease is inactive' }

  $groupId = '/subscriptions/' + $Expected.SubscriptionId.ToString('D') + '/resourceGroups/' + $group
  [ordered]@{
    scope = 'signed-iis-ca-origin-readback'
    prepareRunId = $Expected.PrepareRunId
    prepareAttempt = $Expected.PrepareAttempt
    resourceGroupSha256 = Get-SignedIisCaSha256 ([Text.Encoding]::UTF8.GetBytes($groupId))
    caVmIdSha256 = Get-SignedIisCaSha256 ([Text.Encoding]::ASCII.GetBytes($Expected.CaVmId.ToString('D')))
    candidateSha = $Expected.CandidateSha
    leaseCreatedAt = $Expected.LeaseCreatedAt
    leaseExpiresAt = $Expected.LeaseExpiresAt
    observedAt = $observed.ToString('o')
    certSvcState = 'Running'
    rootCaCertificateSha256 = $publicSha256
    memberMachineSidSha256 = $memberMachineSidSha256
  }
}

$proof = Read-SignedIisCaOrigin $PSBoundParameters | ConvertTo-Json -Compress
Write-Output ('CERTOPS_SIGNED_IIS_CA_ORIGIN=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($proof)))
