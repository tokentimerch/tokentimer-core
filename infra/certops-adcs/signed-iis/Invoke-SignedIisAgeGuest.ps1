#Requires -Version 7.5

function Read-CertOpsIisPinnedBytes([string]$Path,[string]$Expected,[int]$MaxBytes) {
  if ($Expected -cnotmatch '^[a-f0-9]{64}$') { throw 'Required IIS toolkit or receipt digest is absent' }
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 1 -or
      $item.Length -gt $MaxBytes) { throw 'Unexpected IIS toolkit or receipt file' }
  $bytes = [IO.File]::ReadAllBytes($item.FullName)
  if ($bytes.Length -ne $item.Length -or (Get-CertOpsIisAgeDigest $bytes) -cne $Expected) {
    throw 'IIS toolkit or receipt bytes differ from review'
  }
  return ,$bytes
}

function Get-CertOpsIisAgeDigest([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Invoke-CertOpsSignedIisAgeGuest {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][ValidateSet('Bootstrap','Bind',IgnoreCase=$false)][string]$Action,
    [Parameter(Mandatory)][string]$CoreRoot,
    [Parameter(Mandatory)][string]$ReceiverReadbackPath,
    [Parameter(Mandatory)][string]$ReceiverReadbackSha256,
    [Parameter(Mandatory)][string]$ToolkitPath,
    [Parameter(Mandatory)][string]$ToolkitSha256,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][scriptblock]$RefreshAuthentication,
    [string]$BindingPath,[string]$BindingSha256
  )
  $ErrorActionPreference = 'Stop'
  $utf8 = [Text.UTF8Encoding]::new($false,$true)
  $receiverBytes = Read-CertOpsIisPinnedBytes $ReceiverReadbackPath $ReceiverReadbackSha256 4096
  $toolkitBytes = Read-CertOpsIisPinnedBytes $ToolkitPath $ToolkitSha256 4096
  $receiver = $utf8.GetString($receiverBytes) | ConvertFrom-Json -AsHashtable -DateKind String
  $toolkit = $utf8.GetString($toolkitBytes) | ConvertFrom-Json -AsHashtable -DateKind String
  if ($receiver.scope -cne 'signed-iis-receiver-bootstrap-readback-v1' -or $receiver.reviewer -cne 'tokentimerch' -or
      $receiver.attempt -cne '1' -or $receiver.runId -cnotmatch '^[1-9][0-9]{0,15}$' -or
      $receiver.prepareRunId -cnotmatch '^[1-9][0-9]{0,15}$' -or $receiver.prepareAttempt -cnotmatch '^[1-9][0-9]{0,15}$' -or
      $SubscriptionId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
      $receiver.workflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $receiver.prepareWorkflowCommit -cnotmatch '^[a-f0-9]{40}$' -or
      $receiver.manifestSha256 -cnotmatch '^[a-f0-9]{64}$' -or $receiver.originReceiptSha256 -cnotmatch '^[a-f0-9]{64}$' -or
      $receiver.memberVmIdSha256 -cnotmatch '^[a-f0-9]{64}$' -or $receiver.caVmIdSha256 -cnotmatch '^[a-f0-9]{64}$' -or
      $receiver.memberVmIdSha256 -ceq $receiver.caVmIdSha256 -or
      $toolkit.Count -ne 9 -or $toolkit.scope -cne 'signed-iis-age-guest-toolkit-v1' -or
      $toolkit.receiverWorkflowCommit -cne $receiver.workflowCommit -or
      $toolkit.pwshArchiveSha256 -cne 'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d' -or
      $toolkit.pwshExeSha256 -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Original IIS workflow, receiver and reviewed AGE toolkit required'
  }
  $expiry = [DateTimeOffset]::ParseExact($receiver.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
  $minimum = if ($Action -ceq 'Bootstrap') { 20 } else { 5 }
  $remaining = $expiry - [DateTimeOffset]::UtcNow
  $group = "tt-certops-$($receiver.prepareRunId)-$($receiver.prepareAttempt)"
  $groupId = "/subscriptions/$SubscriptionId/resourceGroups/$group"
  if ($expiry.Offset -ne [TimeSpan]::Zero -or $remaining.TotalMinutes -le $minimum -or $remaining.TotalHours -gt 8 -or
      (Get-CertOpsIisAgeDigest ($utf8.GetBytes($groupId))) -cne $receiver.resourceGroupSha256) {
    throw 'Original IIS guest lease or subscription differs'
  }
  $infra = Join-Path (Resolve-Path -LiteralPath $CoreRoot).Path 'infra/certops-adcs'
  $transport = Read-CertOpsIisPinnedBytes (Join-Path $infra 'arm-operation.ps1') $toolkit.transportSha256 65536
  $guest = Read-CertOpsIisPinnedBytes (Join-Path $infra 'signed-iis/Run-SignedIisAgeOnOriginalMember.ps1') $toolkit.guestSha256 65536
  $bootstrap = Read-CertOpsIisPinnedBytes (Join-Path $infra 'signed-iis/Initialize-SignedIisAge.ps1') $toolkit.bootstrapSha256 32768
  $binder = Read-CertOpsIisPinnedBytes (Join-Path $infra 'signed-iis/Bind-SignedIisAgeRecipient.ps1') $toolkit.binderSha256 32768
  $guard = Read-CertOpsIisPinnedBytes (Join-Path $infra 'store-calibration-file-guard.ps1') $toolkit.fileGuardSha256 32768

  $binding = $null
  $payload = $bootstrap
  $payloadSha = $toolkit.bootstrapSha256
  $inputBytes = $receiverBytes
  $inputSha = $ReceiverReadbackSha256
  if ($Action -ceq 'Bind') {
    $inputBytes = Read-CertOpsIisPinnedBytes $BindingPath $BindingSha256 4096
    $inputSha = $BindingSha256
    $binding = $utf8.GetString($inputBytes) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($binding.scope -cne 'signed-iis-member-recipient-binding-v1' -or $binding.subscriptionId -cne $SubscriptionId -or
        $binding.receiverReadbackSha256 -cne $ReceiverReadbackSha256 -or $binding.receiverWorkflowCommit -cne $receiver.workflowCommit -or
        $binding.receiverRunId -cne $receiver.runId -or $binding.receiverAttempt -cne $receiver.attempt -or
        $binding.prepareRunId -cne $receiver.prepareRunId -or $binding.prepareAttempt -cne $receiver.prepareAttempt -or
        $binding.manifestSha256 -cne $receiver.manifestSha256 -or $binding.preparationSha256 -cne $receiver.originReceiptSha256 -or
        $binding.resourceGroupSha256 -cne $receiver.resourceGroupSha256 -or $binding.memberVmIdSha256 -cne $receiver.memberVmIdSha256 -or
        $binding.expiresAt -cne $receiver.expiresAt -or $binding.fileGuardSha256 -cne $toolkit.fileGuardSha256 -or
        $binding.recipientSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'IIS AGE binding names a different original receiver' }
    $payload = $binder
    $payloadSha = $toolkit.binderSha256
  } elseif ($BindingPath -or $BindingSha256) { throw 'Unexpected binding in the IIS bootstrap action' }

  . ([scriptblock]::Create($utf8.GetString($transport)))
  function Read-IisOriginalArm([string]$Resource) {
    $response = Invoke-CertOpsArmRequest ([uri]("https://management.azure.com" + $Resource)) 'GET' '' $SubscriptionId $RefreshAuthentication
    if ($response.StatusCode -ne 200) { throw 'Original IIS ARM target is unavailable' }
    $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
  }
  $groupRead = Read-IisOriginalArm "${groupId}?api-version=2021-04-01"
  if ($groupRead.id -ine $groupId -or $groupRead.properties.provisioningState -cne 'Succeeded' -or
      $groupRead.tags.purpose -cne 'certops-adcs-qualification' -or $groupRead.tags.candidateSha -cne $receiver.prepareWorkflowCommit -or
      $groupRead.tags.expiresAt -cne $receiver.expiresAt) { throw 'Original IIS guest resource group changed' }
  foreach ($name in @('domain-ca','windows-agent')) {
    $vmResource = "$groupId/providers/Microsoft.Compute/virtualMachines/$name"
    $vm = Read-IisOriginalArm "${vmResource}?api-version=2024-07-01"
    $vmId = ([string]$vm.properties.vmId).ToLowerInvariant()
    $expectedVm = if ($name -ceq 'domain-ca') { $receiver.caVmIdSha256 } else { $receiver.memberVmIdSha256 }
    if ($vm.id -ine $vmResource -or $vm.name -cne $name -or $vm.properties.provisioningState -cne 'Succeeded' -or
        $vmId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
        (Get-CertOpsIisAgeDigest ($utf8.GetBytes($vmId))) -cne $expectedVm -or
        $vm.tags.purpose -cne 'certops-adcs-qualification' -or $vm.tags.candidateSha -cne $receiver.prepareWorkflowCommit -or
        $vm.tags.expiresAt -cne $receiver.expiresAt) { throw 'Original IIS CA or member changed before guest submission' }
  }
  $remaining = $expiry - [DateTimeOffset]::UtcNow
  if ($remaining.TotalMinutes -le $minimum) { throw 'Original IIS lease elapsed before guest submission' }
  $guestArguments = @("Action=$Action","SubscriptionId=$SubscriptionId","ResourceGroup=$group",
    "MemberVmIdSha256=$($receiver.memberVmIdSha256)","ExpiresAt=$($receiver.expiresAt)",
    "ReceiverReadbackSha256=$ReceiverReadbackSha256","ToolkitSha256=$ToolkitSha256","ToolkitBase64=$([Convert]::ToBase64String($toolkitBytes))",
    "InputBase64=$([Convert]::ToBase64String($inputBytes))","InputSha256=$inputSha",
    "PayloadBase64=$([Convert]::ToBase64String($payload))","PayloadSha256=$payloadSha",
    "FileGuardBase64=$([Convert]::ToBase64String($guard))")
  $timeout = [int][Math]::Min(600,[Math]::Floor($remaining.TotalSeconds))
  $result = Invoke-CertOpsVmRunCommand -SubscriptionId $SubscriptionId -ResourceGroup $group -Machine windows-agent `
    -Script ($utf8.GetString($guest)) -Parameters $guestArguments -RefreshAuthentication $RefreshAuthentication -TimeoutSeconds $timeout
  foreach ($field in @('status','provisioningState')) {
    $state = $result.PSObject.Properties[$field]
    if ($state -and $state.Value -cne 'Succeeded') { throw 'Original IIS guest action failed' }
  }
  if (@($result.value | Where-Object {
      $_.code -match '/failed$' -or ($_.code -match '/StdErr/' -and -not [string]::IsNullOrWhiteSpace($_.message))
    }).Count) { throw 'Original IIS guest action reported an error' }
  $lines = @($result.value | ForEach-Object { [string]$_.message -split '\r?\n' } | Where-Object { $_ -match '^CERTOPS_SIGNED_IIS_AGE=' })
  if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^CERTOPS_SIGNED_IIS_AGE=([A-Za-z0-9+/=]{20,3600})$') {
    throw 'Expected one bounded receipt from the original IIS member'
  }
  $encoded = $Matches[1]
  $receiptBytes = [Convert]::FromBase64String($encoded)
  if ([Convert]::ToBase64String($receiptBytes) -cne $encoded) { throw 'Invalid IIS guest receipt encoding' }
  $receipt = $utf8.GetString($receiptBytes) | ConvertFrom-Json -AsHashtable -DateKind String
  $expectedScope = if ($Action -ceq 'Bootstrap') { 'signed-iis-age-bootstrap-public-v1' } else { 'signed-iis-member-recipient-readback-v1' }
  if ($receipt.scope -cne $expectedScope -or [DateTimeOffset]::UtcNow -ge $expiry) { throw 'IIS guest result lost its original scope or lease' }
  if ($Action -ceq 'Bootstrap' -and ($receipt.receiverReadbackSha256 -cne $ReceiverReadbackSha256 -or
      $receipt.memberVmIdSha256 -cne $receiver.memberVmIdSha256 -or $receipt.receiverRunId -cne $receiver.runId -or
      $receipt.receiverAttempt -cne $receiver.attempt -or $receipt.manifestSha256 -cne $receiver.manifestSha256 -or
      $receipt.preparationSha256 -cne $receiver.originReceiptSha256)) { throw 'IIS AGE receipt names another bootstrap' }
  if ($Action -ceq 'Bind') {
    $descriptorBytes = [Convert]::FromBase64String($receipt.descriptorBase64)
    if ([Convert]::ToBase64String($descriptorBytes) -cne $receipt.descriptorBase64 -or
        (Get-CertOpsIisAgeDigest $descriptorBytes) -cne $receipt.descriptorSha256) { throw 'IIS AGE descriptor digest changed' }
    $descriptor = $utf8.GetString($descriptorBytes) | ConvertFrom-Json -AsHashtable -DateKind String
    if ($descriptor.scope -cne 'signed-iis-member-recipient-v1' -or $descriptor.bindingSha256 -cne $BindingSha256 -or
        $descriptor.memberVmIdSha256 -cne $receiver.memberVmIdSha256 -or $descriptor.receiverRunId -cne $receiver.runId -or
        $descriptor.receiverAttempt -cne $receiver.attempt -or $descriptor.manifestSha256 -cne $receiver.manifestSha256 -or
        $descriptor.recipientSha256 -cne $binding.recipientSha256) { throw 'IIS AGE descriptor names another binding' }
  }
  [pscustomobject]@{ bytes=$receiptBytes; sha256=(Get-CertOpsIisAgeDigest $receiptBytes); toolkitSha256=$ToolkitSha256 }
}
