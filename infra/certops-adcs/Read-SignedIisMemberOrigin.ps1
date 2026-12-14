<#
Read the original IIS member before any agent installation. The protected
caller provides the exact preparation lease and independently read root CA
certificate digest. The guest receipt is one input to admission.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareRunId,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareAttempt,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$', Options='None')][string]$CandidateSha,
  [Parameter(Mandatory)][guid]$SubscriptionId,
  [Parameter(Mandatory)][guid]$MemberVmId,
  [Parameter(Mandatory)][string]$LeaseCreatedAt,
  [Parameter(Mandatory)][string]$LeaseExpiresAt,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$RootCaCertificateSha256,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$MemberMachineSidSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-SignedIisSha256([byte[]]$Bytes) {
  $hash = [Security.Cryptography.SHA256]::Create()
  try { [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
  finally { $hash.Dispose() }
}

function Read-SignedIisLeaseTime([string]$Value) {
  $parsed = [DateTimeOffset]::MinValue
  $invariant = [Globalization.CultureInfo]::InvariantCulture
  if (-not [DateTimeOffset]::TryParseExact($Value,'o',$invariant,[Globalization.DateTimeStyles]::None,[ref]$parsed) -or
      $parsed.Offset -ne [TimeSpan]::Zero -or $parsed.ToString('o',$invariant) -cne $Value) {
    throw 'Expected the original UTC IIS qualification lease timestamp'
  }
  $parsed
}

function Assert-SignedIisLease([DateTimeOffset]$Created, [DateTimeOffset]$Expires) {
  $now = [DateTimeOffset]::UtcNow
  if ($now -lt $Created -or $now -ge $Expires) { throw 'Original IIS qualification lease is inactive' }
  $now
}

function Read-SignedIisImds([ValidateSet('subscriptionId','resourceGroupName','name','vmId','tagsList')][string]$Field) {
  $format = if ($Field -ceq 'tagsList') { 'json' } else { 'text' }
  try {
    Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 0 -Headers @{Metadata='true'} `
      -Uri "http://169.254.169.254/metadata/instance/compute/${Field}?api-version=2021-02-01&format=$format"
  } catch {
    throw 'Original IIS VM metadata is unavailable'
  }
}

function Assert-SignedIisOriginalVm([System.Collections.IDictionary]$Expected, [string]$Group) {
  if ($Expected.SubscriptionId -eq [guid]::Empty -or $Expected.MemberVmId -eq [guid]::Empty -or
      (Read-SignedIisImds subscriptionId) -ine $Expected.SubscriptionId.ToString('D') -or
      (Read-SignedIisImds resourceGroupName) -ine $Group -or (Read-SignedIisImds name) -cne 'windows-agent' -or
      (Read-SignedIisImds vmId) -ine $Expected.MemberVmId.ToString('D')) {
    throw 'Original IIS member VM identity differs'
  }
  $expectedTags = [ordered]@{
    purpose = 'certops-adcs-qualification'
    candidateSha = $Expected.CandidateSha
    expiresAt = $Expected.LeaseExpiresAt
  }
  $tags = Read-SignedIisImds tagsList
  foreach ($name in $expectedTags.Keys) {
    $tag = @($tags | Where-Object { $_.name -ceq $name })
    if ($tag.Count -ne 1 -or $tag[0].value -cne $expectedTags[$name]) {
      throw 'Original IIS member purpose, candidate or lease tag differs'
    }
  }
}

function Get-SignedIisLocalSid {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  try { $identity.User.Value } finally { $identity.Dispose() }
}

function Read-SignedIisRootCaSha256 {
  $config = 'tt-ca.lab.certops.test\TTQualificationRoot'
  $certutil = Join-Path $env:SystemRoot 'System32\certutil.exe'
  $null = & $certutil -config $config -ping 2>&1
  if ($LASTEXITCODE -ne 0) { throw 'IIS member could not reach the original AD CS root' }

  $directory = Join-Path ([IO.Path]::GetTempPath()) ('tt-iis-origin-' + [guid]::NewGuid().ToString('N'))
  $null = New-Item -ItemType Directory -Path $directory
  $file = Join-Path $directory 'root.cer'
  try {
    $null = & $certutil -config $config '-ca.cert' $file 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'IIS member could not read the active AD CS root certificate' }
    $item = Get-Item -LiteralPath $file
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -lt 1 -or $item.Length -gt 65536) { throw 'Expected a bounded public root certificate' }
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($item.FullName)
    try {
      $constraints = @($certificate.Extensions | Where-Object { $_.Oid.Value -ceq '2.5.29.19' })
      if ($certificate.Subject -cne $certificate.Issuer -or
          $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'TTQualificationRoot' -or
          $constraints.Count -ne 1) {
        throw 'IIS member observed a different AD CS root type'
      }
      $basic = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($constraints[0],$constraints[0].Critical)
      if (-not $basic.CertificateAuthority) { throw 'IIS member observed a certificate without CA authority' }
      Get-SignedIisSha256 $certificate.RawData
    } finally { $certificate.Dispose() }
  } finally {
    [IO.File]::Delete($file)
    [IO.Directory]::Delete($directory)
  }
}

function Read-SignedIisWindowsBuild {
  $machine = Get-CimInstance Win32_ComputerSystem
  $os = Get-CimInstance Win32_OperatingSystem
  if (-not $machine.PartOfDomain -or $machine.Domain -ine 'lab.certops.test' -or -not (Test-ComputerSecureChannel) -or
      $os.ProductType -ne 3 -or [string]$os.BuildNumber -cnotmatch '^[0-9]{5}$' -or $machine.SystemType -cne 'x64-based PC') {
    throw 'Expected the original x64 Windows Server domain member'
  }
  $feature = Get-WindowsFeature -Name Web-Server -ErrorAction Stop
  if ($null -eq $feature -or -not $feature.Installed) { throw 'Web-Server must be installed on the original IIS member' }
  if ($null -ne (Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'")) {
    throw 'Expected the IIS member before any agent service installation'
  }
  [string]$os.BuildNumber
}

function Read-SignedIisMemberMachineSidSha256 {
  if ($env:COMPUTERNAME -ine 'tt-agent') { throw 'Original IIS member computer name differs' }
  $account = [Security.Principal.NTAccount]::new('TTQUAL','TT-AGENT$')
  $sid = $account.Translate([Security.Principal.SecurityIdentifier])
  if (!$sid.IsAccountSid() -or $sid.Value -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') {
    throw 'Original IIS member AD account SID is unavailable'
  }
  Get-SignedIisSha256 ([Text.Encoding]::ASCII.GetBytes($sid.Value))
}

function Read-SignedIisMemberOrigin([System.Collections.IDictionary]$Expected) {
  $created = Read-SignedIisLeaseTime $Expected.LeaseCreatedAt
  $expires = Read-SignedIisLeaseTime $Expected.LeaseExpiresAt
  if (($expires - $created).TotalHours -notin @(4,8)) { throw 'Unsupported IIS qualification lease duration' }
  $null = Assert-SignedIisLease $created $expires
  if ((Get-SignedIisLocalSid) -cne 'S-1-5-18') { throw 'Expected the protected IIS command under LocalSystem' }

  $group = 'tt-certops-' + $Expected.PrepareRunId + '-' + $Expected.PrepareAttempt
  Assert-SignedIisOriginalVm $Expected $group
  $windowsBuild = Read-SignedIisWindowsBuild
  $memberMachineSidSha256 = Read-SignedIisMemberMachineSidSha256
  if ($memberMachineSidSha256 -cne $Expected.MemberMachineSidSha256) { throw 'IIS member AD account differs from the original CA readback' }
  $caDigest = Read-SignedIisRootCaSha256
  if ($caDigest -cne $Expected.RootCaCertificateSha256) { throw 'IIS member root CA differs from the independently pinned certificate' }

  Assert-SignedIisOriginalVm $Expected $group
  if ((Read-SignedIisWindowsBuild) -cne $windowsBuild) {
    throw 'Windows build differs after the IIS origin readback'
  }
  if ((Read-SignedIisMemberMachineSidSha256) -cne $memberMachineSidSha256) { throw 'IIS member AD account changed during readback' }
  $observed = Assert-SignedIisLease $created $expires
  $groupId = '/subscriptions/' + $Expected.SubscriptionId.ToString('D') + '/resourceGroups/' + $group
  [ordered]@{
    scope = 'signed-iis-member-origin-readback'
    prepareRunId = $Expected.PrepareRunId
    prepareAttempt = $Expected.PrepareAttempt
    resourceGroupSha256 = Get-SignedIisSha256 ([Text.Encoding]::UTF8.GetBytes($groupId))
    memberVmIdSha256 = Get-SignedIisSha256 ([Text.Encoding]::ASCII.GetBytes($Expected.MemberVmId.ToString('D')))
    candidateSha = $Expected.CandidateSha
    leaseCreatedAt = $Expected.LeaseCreatedAt
    leaseExpiresAt = $Expected.LeaseExpiresAt
    observedAt = $observed.ToString('o')
    windowsBuild = $windowsBuild
    localSystem = $true
    ownedDomain = $true
    webServerInstalled = $true
    agentServiceAbsent = $true
    observedRootCaCertificateSha256 = $caDigest
    memberMachineSidSha256 = $memberMachineSidSha256
  }
}

$proof = Read-SignedIisMemberOrigin $PSBoundParameters | ConvertTo-Json -Compress
Write-Output ('CERTOPS_SIGNED_IIS_ORIGIN=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($proof)))
