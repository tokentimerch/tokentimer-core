<#
Dot-source alongside arm-operation.ps1 from the protected provisioner. Use its
exact preparation run, lease and ARM-read VM IDs. This file defines an explicit
operation and does not invoke it on load.
#>

function Get-CertOpsIisOriginSha256([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Read-CertOpsIisOriginUtc([string]$Text) {
  $culture = [Globalization.CultureInfo]::InvariantCulture
  $stamp = [DateTimeOffset]::MinValue
  if (-not [DateTimeOffset]::TryParseExact($Text,'o',$culture,[Globalization.DateTimeStyles]::None,[ref]$stamp) -or
      $stamp.Offset -ne [TimeSpan]::Zero -or $stamp.ToString('o',$culture) -cne $Text) {
    throw 'Expected an exact UTC IIS origin timestamp'
  }
  $stamp
}

function Get-CertOpsIisOriginTimeout([DateTimeOffset]$Expires) {
  $seconds = [int][Math]::Min(3600,[Math]::Floor(($Expires - [DateTimeOffset]::UtcNow).TotalSeconds))
  if ($seconds -lt 60) { throw 'Original IIS lease cannot accommodate the stock ARM timeout' }
  $seconds
}

function Read-CertOpsIisOriginReceipt {
  param(
    [Parameter(Mandatory)][pscustomobject]$Result,
    [Parameter(Mandatory)][string]$Marker,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Expected,
    [Parameter(Mandatory)][string[]]$AdditionalField,
    [Parameter(Mandatory)][DateTimeOffset]$Created,
    [Parameter(Mandatory)][DateTimeOffset]$Expires
  )
  foreach ($field in @('status','provisioningState')) {
    $property = $Result.PSObject.Properties[$field]
    if ($property -and $property.Value -ine 'Succeeded') { throw 'IIS origin ARM did not succeed' }
  }
  $resultValue = $Result.PSObject.Properties['value']
  if (-not $resultValue -or $resultValue.Value -isnot [array] -or $resultValue.Value.Count -eq 0) {
    throw 'Expected the terminal IIS origin guest result'
  }
  $messages = foreach ($entry in $resultValue.Value) {
    $message = $entry.PSObject.Properties['message']
    if ($message -and $null -ne $message.Value) {
      if ($message.Value -isnot [string]) { throw 'Unexpected IIS origin guest message' }
      $message.Value
    }
  }
  $text = $messages -join "`n"
  if ($text.Length -gt 4096) { throw 'IIS origin guest result exceeds its output bound' }
  $lines = @($text -split '\r?\n' | Where-Object { $_ -cmatch '^[\t ]*CERTOPS_SIGNED_IIS(?:_CA)?_ORIGIN=' })
  if ($lines.Count -ne 1) { throw 'Expected one exact IIS origin receipt marker' }
  $prefix = '\A' + [regex]::Escape($Marker) + '=([A-Za-z0-9+/=]{20,2048})\z'
  $match = [regex]::Match($lines[0],$prefix)
  if (-not $match.Success) { throw 'Expected one exact IIS origin receipt marker' }
  $encoded = $match.Groups[1].Value
  try {
    $bytes = [Convert]::FromBase64String($encoded)
    if ([Convert]::ToBase64String($bytes) -cne $encoded) { throw 'Receipt base64 is not canonical' }
    $json = [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
    $document = [Text.Json.JsonDocument]::Parse($json)
  } catch { throw 'IIS origin receipt bytes could not be verified' }

  $schema = @($Expected.Keys) + @('observedAt') + $AdditionalField
  $receipt = [ordered]@{}
  try {
    if ([string]$document.RootElement.ValueKind -cne 'Object') { throw 'Unexpected IIS origin receipt schema' }
    foreach ($property in $document.RootElement.EnumerateObject()) {
      if ($property.Name -cnotin $schema -or $receipt.Contains($property.Name)) { throw 'Unexpected IIS origin receipt schema' }
      switch -CaseSensitive ([string]$property.Value.ValueKind) {
        'String' { $receipt[$property.Name] = $property.Value.GetString() }
        'True' { $receipt[$property.Name] = $true }
        default { throw 'Unexpected IIS origin receipt field type' }
      }
    }
  } finally { $document.Dispose() }
  if ($receipt.Count -ne $schema.Count) {
    throw 'Unexpected IIS origin receipt schema'
  }
  foreach ($key in $Expected.Keys) {
    if ($receipt[$key].GetType() -ne $Expected[$key].GetType() -or $receipt[$key] -cne $Expected[$key]) {
      throw ('IIS origin receipt differs from the provisioner binding for ' + $key)
    }
  }
  $observed = Read-CertOpsIisOriginUtc $receipt.observedAt
  $now = [DateTimeOffset]::UtcNow
  if ($observed -lt $Created -or $observed -gt $now -or $now -ge $Expires) {
    throw 'IIS origin receipt is outside the original lease'
  }
  [pscustomobject]@{ proof = $receipt; bytes = $bytes; sha256 = Get-CertOpsIisOriginSha256 $bytes }
}

function Invoke-CertOpsSignedIisOrigin {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareRunId,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]*$', Options='None')][string]$PrepareAttempt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$', Options='None')][string]$CandidateSha,
    [Parameter(Mandatory)][guid]$CaVmId,
    [Parameter(Mandatory)][guid]$MemberVmId,
    [Parameter(Mandatory)][string]$LeaseCreatedAt,
    [Parameter(Mandatory)][string]$LeaseExpiresAt,
    [Parameter(Mandatory)][scriptblock]$RefreshAuthentication
  )
  $ErrorActionPreference = 'Stop'
  $subscription = $SubscriptionId.ToString('D')
  if ($env:GITHUB_ACTIONS -cne 'true' -or $env:GITHUB_REPOSITORY -cne 'tokentimerch/tokentimer-core' -or
      $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_SHA -cne $CandidateSha -or
      $env:GITHUB_RUN_ID -cne $PrepareRunId -or $env:GITHUB_RUN_ATTEMPT -cne $PrepareAttempt -or
      $env:AZURE_SUBSCRIPTION_ID -ine $subscription -or $ResourceGroup -cne "tt-certops-$PrepareRunId-$PrepareAttempt" -or
      $SubscriptionId -eq [guid]::Empty -or $CaVmId -eq [guid]::Empty -or $MemberVmId -eq [guid]::Empty -or $CaVmId -eq $MemberVmId) {
    throw 'Expected the original protected IIS provisioner and its two immutable VM IDs'
  }
  $created = Read-CertOpsIisOriginUtc $LeaseCreatedAt
  $expires = Read-CertOpsIisOriginUtc $LeaseExpiresAt
  if ($created -gt [DateTimeOffset]::UtcNow -or ($expires - $created).TotalHours -notin @(4,8)) {
    throw 'Expected the active original IIS provisioner lease'
  }

  $caScript = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Read-SignedIisCaOrigin.ps1'))
  $memberScript = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Read-SignedIisMemberOrigin.ps1'))
  $arm = @{ SubscriptionId = $subscription; ResourceGroup = $ResourceGroup; RefreshAuthentication = $RefreshAuthentication }
  $common = @("PrepareRunId=$PrepareRunId","PrepareAttempt=$PrepareAttempt","CandidateSha=$CandidateSha",
    "SubscriptionId=$subscription","LeaseCreatedAt=$LeaseCreatedAt","LeaseExpiresAt=$LeaseExpiresAt")
  $groupId = "/subscriptions/$subscription/resourceGroups/$ResourceGroup"
  $shared = @{
    prepareRunId = $PrepareRunId
    prepareAttempt = $PrepareAttempt
    candidateSha = $CandidateSha
    resourceGroupSha256 = Get-CertOpsIisOriginSha256 ([Text.Encoding]::UTF8.GetBytes($groupId))
    leaseCreatedAt = $LeaseCreatedAt
    leaseExpiresAt = $LeaseExpiresAt
  }

  $caExpected = $shared + @{
    scope = 'signed-iis-ca-origin-readback'
    caVmIdSha256 = Get-CertOpsIisOriginSha256 ([Text.Encoding]::ASCII.GetBytes($CaVmId.ToString('D')))
    certSvcState = 'Running'
  }
  $caResult = Invoke-CertOpsVmRunCommand @arm -Machine domain-ca -Script $caScript `
    -Parameters ($common + "CaVmId=$($CaVmId.ToString('D'))") -TimeoutSeconds (Get-CertOpsIisOriginTimeout $expires)
  $ca = Read-CertOpsIisOriginReceipt -Result $caResult -Marker CERTOPS_SIGNED_IIS_CA_ORIGIN -Expected $caExpected `
    -AdditionalField @('rootCaCertificateSha256','memberMachineSidSha256') -Created $created -Expires $expires
  $rootSha = $ca.proof.rootCaCertificateSha256
  if ($rootSha -isnot [string] -or $rootSha -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid original IIS root CA digest' }

  $memberMachineSidSha256 = $ca.proof.memberMachineSidSha256
  if ($memberMachineSidSha256 -isnot [string] -or $memberMachineSidSha256 -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Invalid original IIS member AD account digest'
  }

  $memberExpected = $shared + @{
    scope = 'signed-iis-member-origin-readback'
    memberVmIdSha256 = Get-CertOpsIisOriginSha256 ([Text.Encoding]::ASCII.GetBytes($MemberVmId.ToString('D')))
    observedRootCaCertificateSha256 = $rootSha
    memberMachineSidSha256 = $memberMachineSidSha256
    localSystem = $true
    ownedDomain = $true
    webServerInstalled = $true
    agentServiceAbsent = $true
  }
  $memberResult = Invoke-CertOpsVmRunCommand @arm -Machine windows-agent -Script $memberScript `
    -Parameters ($common + @("MemberVmId=$($MemberVmId.ToString('D'))","RootCaCertificateSha256=$rootSha",
      "MemberMachineSidSha256=$memberMachineSidSha256")) `
    -TimeoutSeconds (Get-CertOpsIisOriginTimeout $expires)
  $member = Read-CertOpsIisOriginReceipt -Result $memberResult -Marker CERTOPS_SIGNED_IIS_ORIGIN -Expected $memberExpected `
    -AdditionalField windowsBuild -Created $created -Expires $expires
  if ($member.proof.windowsBuild -isnot [string] -or $member.proof.windowsBuild -cnotmatch '^[0-9]{5}$') {
    throw 'Invalid original IIS member Windows build'
  }
  [pscustomobject]@{
    caReceipt = $ca.proof
    caReceiptBytes = $ca.bytes
    caReceiptSha256 = $ca.sha256
    memberReceipt = $member.proof
    memberReceiptBytes = $member.bytes
    memberReceiptSha256 = $member.sha256
  }
}
