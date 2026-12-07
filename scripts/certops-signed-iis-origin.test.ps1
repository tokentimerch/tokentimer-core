# Run the stock ARM polling and guest envelope against deterministic local responses.
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../infra/certops-adcs')).Path
. (Join-Path $source 'arm-operation.ps1')
. (Join-Path $source 'Invoke-SignedIisOrigin.ps1')

$now = [DateTimeOffset]::UtcNow
$inputOrigin = @{
  SubscriptionId = [guid]'10000000-0000-4000-8000-000000000001'
  ResourceGroup = 'tt-certops-300-2'
  PrepareRunId = '300'
  PrepareAttempt = '2'
  CandidateSha = 'a' * 40
  CaVmId = [guid]'10000000-0000-4000-8000-000000000002'
  MemberVmId = [guid]'10000000-0000-4000-8000-000000000003'
  LeaseCreatedAt = $now.AddHours(-1).ToString('o')
  LeaseExpiresAt = $now.AddHours(3).ToString('o')
  RefreshAuthentication = { throw 'Fixture must never refresh credentials' }
}
$env:GITHUB_ACTIONS = 'true'
$env:GITHUB_REPOSITORY = 'tokentimerch/tokentimer-core'
$env:GITHUB_REF = 'refs/heads/main'
$env:GITHUB_SHA = $inputOrigin.CandidateSha
$env:GITHUB_RUN_ID = $inputOrigin.PrepareRunId
$env:GITHUB_RUN_ATTEMPT = $inputOrigin.PrepareAttempt
$env:AZURE_SUBSCRIPTION_ID = $inputOrigin.SubscriptionId.ToString('D')
$groupId = "/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$($inputOrigin.ResourceGroup)"
$rootDigest = 'b' * 64
$memberAccountDigest = 'd' * 64
$readerFiles = @{
  'domain-ca' = 'Read-SignedIisCaOrigin.ps1'
  'windows-agent' = 'Read-SignedIisMemberOrigin.ps1'
}

function Test-Digest([byte[]]$Bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
  finally { $sha.Dispose() }
}

function Initialize-ArmFixture {
  $shared = @{
    prepareRunId = $inputOrigin.PrepareRunId
    prepareAttempt = $inputOrigin.PrepareAttempt
    resourceGroupSha256 = Test-Digest ([Text.Encoding]::UTF8.GetBytes($groupId))
    candidateSha = $inputOrigin.CandidateSha
    leaseCreatedAt = $inputOrigin.LeaseCreatedAt
    leaseExpiresAt = $inputOrigin.LeaseExpiresAt
    observedAt = $now.ToString('o')
    memberMachineSidSha256 = $memberAccountDigest
  }
  $script:receipts = @{
    'domain-ca' = $shared + @{
      scope = 'signed-iis-ca-origin-readback'
      caVmIdSha256 = Test-Digest ([Text.Encoding]::ASCII.GetBytes($inputOrigin.CaVmId.ToString('D')))
      certSvcState = 'Running'
      rootCaCertificateSha256 = $rootDigest
    }
    'windows-agent' = $shared + @{
      scope = 'signed-iis-member-origin-readback'
      memberVmIdSha256 = Test-Digest ([Text.Encoding]::ASCII.GetBytes($inputOrigin.MemberVmId.ToString('D')))
      observedRootCaCertificateSha256 = $rootDigest
      localSystem = $true
      ownedDomain = $true
      webServerInstalled = $true
      agentServiceAbsent = $true
      windowsBuild = '20348'
    }
  }
  $script:posts = @()
  $script:polls = @{'domain-ca'=0;'windows-agent'=0}
  $script:results = @()
  $script:receiptBytes = @{}
  $script:duplicate = $false
  $script:duplicateKey = $false
  $script:failCa = $false
  $script:immediateNonterminal = $false
}

function Start-Sleep([int]$Seconds) { }

function New-GuestMessage([string]$Machine) {
  $marker = if ($Machine -ceq 'domain-ca') { 'CERTOPS_SIGNED_IIS_CA_ORIGIN' } else { 'CERTOPS_SIGNED_IIS_ORIGIN' }
  $json = $script:receipts[$Machine] | ConvertTo-Json -Compress
  if ($script:duplicateKey) {
    $json = $json.Substring(0,$json.Length-1) + ',"candidateSha":"' + $inputOrigin.CandidateSha + '"}'
  }
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  $script:receiptBytes[$Machine] = $bytes
  $marker + '=' + [Convert]::ToBase64String($bytes)
}

function Invoke-CertOpsArmRequest {
  param([uri]$Uri,[string]$Method,[string]$Body,[string]$SubscriptionId,[scriptblock]$RefreshAuthentication)
  if ($SubscriptionId -cne $env:AZURE_SUBSCRIPTION_ID -or $Uri.Host -cne 'management.azure.com') {
    throw 'Fixture detected an out-of-scope ARM call'
  }
  $base = "https://management.azure.com$groupId/providers/Microsoft.Compute"
  if ($Method -ceq 'POST' -and $Uri.AbsoluteUri -cmatch '/virtualMachines/(domain-ca|windows-agent)/runCommand\?api-version=2024-07-01$') {
    $name = $Matches[1]
    if ($Uri.AbsoluteUri -cne "$base/virtualMachines/$name/runCommand?api-version=2024-07-01") { throw 'Unexpected ARM command target' }
    $script:posts += $name
    if ($name -ceq 'windows-agent' -and ($script:results -join ',') -cne 'domain-ca') { throw 'Member ran before terminal CA result' }
    $request = $Body | ConvertFrom-Json -AsHashtable
    if ($request.commandId -cne 'RunPowerShellScript' -or $request.parameters.Count -ne 0 -or $request.script.Count -ne 1) {
      throw 'Unexpected stock Windows command envelope'
    }
    $container = [regex]::Match($request.script[0], '(?m)^\$certopsGuestEnvelope=''([A-Za-z0-9+/=]+)''\r?$')
    if (-not $container.Success) { throw 'Missing stock encoded guest envelope' }
    $bytes = [Convert]::FromBase64String($container.Groups[1].Value)
    $digest = [regex]::Match($request.script[0], '(?m)^\$certopsGuestDigest=''([a-f0-9]{64})''\r?$')
    if (-not $digest.Success -or $digest.Groups[1].Value -cne (Test-Digest $bytes)) { throw 'Guest envelope digest differs' }
    $guest = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable
    if ($guest.script -cne [IO.File]::ReadAllText((Join-Path $source $readerFiles[$name]))) { throw 'Unexpected guest source' }
    $bindings = @{}
    foreach ($entry in $guest.parameters) {
      $bindings[$entry.name] = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($entry.valueBase64))
    }
    foreach ($field in @('PrepareRunId','PrepareAttempt','CandidateSha','SubscriptionId','LeaseCreatedAt','LeaseExpiresAt')) {
      if ($bindings[$field] -cne [string]$inputOrigin[$field]) { throw 'Provisioner input changed before the guest' }
    }
    if ($name -ceq 'domain-ca' -and ($bindings.Count -ne 7 -or $bindings.CaVmId -cne $inputOrigin.CaVmId.ToString('D'))) {
      throw 'The CA did not receive its original VM identity'
    }
    if ($name -ceq 'windows-agent' -and ($bindings.Count -ne 9 -or $bindings.MemberVmId -cne $inputOrigin.MemberVmId.ToString('D') -or
        $bindings.RootCaCertificateSha256 -cne $rootDigest -or $bindings.MemberMachineSidSha256 -cne $memberAccountDigest)) { throw 'The member did not receive the validated CA pin' }
    if ($script:immediateNonterminal) {
      $value = @{status='Running';value=@(@{message=(New-GuestMessage $name)})} | ConvertTo-Json -Depth 5 -Compress
      return [pscustomobject]@{StatusCode=200;Headers=@{};Content=$value}
    }
    return [pscustomobject]@{
      StatusCode = 202
      Headers = @{ 'Azure-AsyncOperation' = "$base/operations/$name/status"; Location = "$base/operations/$name/result" }
      Content = ''
    }
  }
  $coordinate = [regex]::Match($Uri.AbsoluteUri,'/operations/(domain-ca|windows-agent)/(status|result)$')
  if ($Method -cne 'GET' -or -not $coordinate.Success) {
    throw 'Unexpected ARM poll'
  }
  $name = $coordinate.Groups[1].Value
  $part = $coordinate.Groups[2].Value
  if ($Uri.AbsoluteUri -cne "$base/operations/$name/$part") { throw 'Unexpected ARM result coordinates' }
  if ($part -ceq 'status') {
    $script:polls[$name]++
    $status = if ($script:failCa) { 'Failed' } elseif ($script:polls[$name] -eq 1) { 'InProgress' } else { 'Succeeded' }
    return [pscustomobject]@{StatusCode=200;Headers=@{};Content=(@{status=$status} | ConvertTo-Json -Compress)}
  }
  if ($script:polls[$name] -ne 2) { throw 'ARM result was consumed before terminal status' }
  $script:results += $name
  $marker = New-GuestMessage $name
  $values = @(@{message=("reader stdout" + [Environment]::NewLine + $marker + [Environment]::NewLine)})
  if ($script:duplicate) { $values += @{message=$marker} }
  [pscustomobject]@{StatusCode=200;Headers=@{};Content=(@{value=$values} | ConvertTo-Json -Depth 5 -Compress)}
}

function Assert-OriginRefused([hashtable]$Expected,[string]$Message,[string]$ExpectedActions) {
  try {
    $null = Invoke-CertOpsSignedIisOrigin @Expected
    throw 'Expected a refused IIS origin'
  } catch { if ($_.Exception.Message -cne $Message) { throw } }
  if (($script:posts -join ',') -cne $ExpectedActions) { throw 'IIS ownership failure executed an unexpected action' }
}

Initialize-ArmFixture
$joined = Invoke-CertOpsSignedIisOrigin @inputOrigin
if (($script:posts -join ',') -cne 'domain-ca,windows-agent' -or ($script:results -join ',') -cne 'domain-ca,windows-agent' -or
    $joined.caReceipt.rootCaCertificateSha256 -cne $rootDigest -or $joined.memberReceipt.observedRootCaCertificateSha256 -cne $rootDigest -or
    $joined.caReceipt.memberMachineSidSha256 -cne $memberAccountDigest -or $joined.memberReceipt.memberMachineSidSha256 -cne $memberAccountDigest -or
    [Convert]::ToBase64String($joined.caReceiptBytes) -cne [Convert]::ToBase64String($script:receiptBytes['domain-ca']) -or
    [Convert]::ToBase64String($joined.memberReceiptBytes) -cne [Convert]::ToBase64String($script:receiptBytes['windows-agent']) -or
    $joined.caReceiptSha256 -cne (Test-Digest $script:receiptBytes['domain-ca']) -or
    $joined.memberReceiptSha256 -cne (Test-Digest $script:receiptBytes['windows-agent'])) { throw 'Wrong IIS origin output' }

Initialize-ArmFixture
$script:receipts['domain-ca'].candidateSha = 'c' * 40
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for candidateSha' 'domain-ca'
Initialize-ArmFixture
$script:receipts['domain-ca'].caVmIdSha256 = 'c' * 64
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for caVmIdSha256' 'domain-ca'
Initialize-ArmFixture
$script:receipts['domain-ca'].rootCaCertificateSha256 = 'invalid'
Assert-OriginRefused $inputOrigin 'Invalid original IIS root CA digest' 'domain-ca'
Initialize-ArmFixture
$script:receipts['windows-agent'].memberVmIdSha256 = Test-Digest ([Text.Encoding]::ASCII.GetBytes('10000000-0000-4000-8000-000000000004'))
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for memberVmIdSha256' 'domain-ca,windows-agent'
Initialize-ArmFixture
$script:receipts['windows-agent'].memberMachineSidSha256 = 'e' * 64
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for memberMachineSidSha256' 'domain-ca,windows-agent'
Initialize-ArmFixture
$script:receipts['windows-agent'].observedRootCaCertificateSha256 = 'c' * 64
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for observedRootCaCertificateSha256' 'domain-ca,windows-agent'
Initialize-ArmFixture
$script:receipts['windows-agent'].leaseExpiresAt = $now.AddHours(4).ToString('o')
Assert-OriginRefused $inputOrigin 'IIS origin receipt differs from the provisioner binding for leaseExpiresAt' 'domain-ca,windows-agent'
Initialize-ArmFixture
$script:duplicate = $true
Assert-OriginRefused $inputOrigin 'Expected one exact IIS origin receipt marker' 'domain-ca'
Initialize-ArmFixture
$script:duplicateKey = $true
Assert-OriginRefused $inputOrigin 'Unexpected IIS origin receipt schema' 'domain-ca'
Initialize-ArmFixture
$script:receipts['domain-ca'].observedAt = 'fixture-private-sentinel'
Assert-OriginRefused $inputOrigin 'Expected an exact UTC IIS origin timestamp' 'domain-ca'
Initialize-ArmFixture
$script:failCa = $true
Assert-OriginRefused $inputOrigin 'Lab ARM operation failed; private response withheld' 'domain-ca'
Initialize-ArmFixture
$script:immediateNonterminal = $true
Assert-OriginRefused $inputOrigin 'IIS origin ARM did not succeed' 'domain-ca'
Initialize-ArmFixture
$invalidIdentity = $inputOrigin.Clone()
$invalidIdentity.CaVmId = [guid]::Empty
Assert-OriginRefused $invalidIdentity 'Expected the original protected IIS provisioner and its two immutable VM IDs' ''
Write-Output 'IIS origin caller: terminal CA/member receipts and 13 fail-closed cases'
