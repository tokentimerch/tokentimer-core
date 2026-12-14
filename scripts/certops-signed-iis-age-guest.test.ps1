$ErrorActionPreference = 'Stop'
$core = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$infra = Join-Path $core 'infra/certops-adcs'
. (Join-Path $infra 'signed-iis/Invoke-SignedIisAgeGuest.ps1')
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$subscription = '10000000-0000-4000-8000-000000000001'
$group = 'tt-certops-420-1'
$groupId = "/subscriptions/$subscription/resourceGroups/$group"
$caVm = '10000000-0000-4000-8000-000000000003'
$memberVm = '10000000-0000-4000-8000-000000000004'
$workflow = 'a' * 40
$expires = [DateTimeOffset]::UtcNow.AddHours(2).ToString('o')
function Sha([string]$Value) { Get-CertOpsIisAgeDigest ($utf8.GetBytes($Value)) }
function FileSha([string]$Name) { (Get-FileHash -LiteralPath (Join-Path $infra $Name)).Hash.ToLowerInvariant() }
$receiver = [ordered]@{scope='signed-iis-receiver-bootstrap-readback-v1';reviewer='tokentimerch';runId='777';attempt='1';
  prepareRunId='420';prepareAttempt='1';workflowCommit=$workflow;prepareWorkflowCommit=('b' * 40);
  manifestSha256=(Sha 'manifest');originReceiptSha256=(Sha 'origin');resourceGroupSha256=(Sha $groupId);
  memberVmIdSha256=(Sha $memberVm);caVmIdSha256=(Sha $caVm);expiresAt=$expires}
$tags = @{purpose='certops-adcs-qualification';candidateSha=$receiver.prepareWorkflowCommit;expiresAt=$expires}
$toolkit = [ordered]@{
  scope='signed-iis-age-guest-toolkit-v1';receiverWorkflowCommit=$workflow;transportSha256=(FileSha 'arm-operation.ps1');
  guestSha256=(FileSha 'signed-iis/Run-SignedIisAgeOnOriginalMember.ps1');
  bootstrapSha256=(FileSha 'signed-iis/Initialize-SignedIisAge.ps1');
  binderSha256=(FileSha 'signed-iis/Bind-SignedIisAgeRecipient.ps1');
  fileGuardSha256=(FileSha 'store-calibration-file-guard.ps1');
  pwshArchiveSha256='ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d';
  pwshExeSha256=(Sha 'fixture PowerShell image')
}
$receiverJson = $receiver | ConvertTo-Json -Compress
$toolkitJson = $toolkit | ConvertTo-Json -Compress
$receiverSha = Sha $receiverJson
$toolkitSha = Sha $toolkitJson
$binding = [ordered]@{scope='signed-iis-member-recipient-binding-v1';subscriptionId=$subscription;
  receiverReadbackSha256=$receiverSha;receiverWorkflowCommit=$workflow;receiverRunId=$receiver.runId;receiverAttempt=$receiver.attempt;
  prepareRunId=$receiver.prepareRunId;prepareAttempt=$receiver.prepareAttempt;manifestSha256=$receiver.manifestSha256;
  preparationSha256=$receiver.originReceiptSha256;resourceGroupSha256=$receiver.resourceGroupSha256;
  memberVmIdSha256=$receiver.memberVmIdSha256;expiresAt=$expires;fileGuardSha256=$toolkit.fileGuardSha256;
  recipientSha256=(Sha 'fixture public recipient')}
$bindingJson = $binding | ConvertTo-Json -Compress
$bindingSha = Sha $bindingJson
$script:posts = 0
$script:gets = 0
$script:mode = 'correct'
function az {
  if (($args[0..1] -join ' ') -cne 'account get-access-token') { throw 'Unexpected fixture Azure CLI operation' }
  $global:LASTEXITCODE = 0
  'fixture-only-authorization'
}
function Invoke-WebRequest($Uri,$Method,$Headers,$TimeoutSec,$MaximumRedirection,$ErrorAction,$UseBasicParsing,$Body,$ContentType) {
  if ($Uri.Host -cne 'management.azure.com' -or $Headers.Authorization -cne 'Bearer fixture-only-authorization' -or $MaximumRedirection -ne 0) {
    throw 'Unexpected fixture ARM operation'
  }
  if ($Method -ceq 'GET') {
    $script:gets++
    if ($Uri.AbsolutePath -ceq $groupId) {
      $value = @{id=$groupId;properties=@{provisioningState='Succeeded'};tags=$tags}
    } elseif ($Uri.AbsolutePath -ceq "$groupId/providers/Microsoft.Compute/virtualMachines/domain-ca") {
      $value = @{id=$Uri.AbsolutePath;name='domain-ca';properties=@{vmId=$caVm;provisioningState='Succeeded'};tags=$tags}
    } elseif ($Uri.AbsolutePath -ceq "$groupId/providers/Microsoft.Compute/virtualMachines/windows-agent") {
      $id = if ($script:mode -ceq 'substituted-member') { $caVm } else { $memberVm }
      $value = @{id=$Uri.AbsolutePath;name='windows-agent';properties=@{vmId=$id;provisioningState='Succeeded'};tags=$tags}
    } else { throw 'Unexpected fixture ARM read target' }
    return [pscustomobject]@{StatusCode=200;Headers=@{};Content=($value | ConvertTo-Json -Depth 6 -Compress)}
  }
  if ($Method -cne 'POST' -or $Uri.AbsolutePath -cne "$groupId/providers/Microsoft.Compute/virtualMachines/windows-agent/runCommand") {
    throw 'Unexpected fixture ARM submission target'
  }
  $script:posts++
  $submission = $Body | ConvertFrom-Json -AsHashtable
  if ($submission.commandId -cne 'RunPowerShellScript' -or $submission.parameters.Count -ne 0 -or $submission.script.Count -ne 1) {
    throw 'Expected the stock Windows private command envelope'
  }
  $encoded = [regex]::Match($submission.script[0],'(?m)^\$certopsGuestEnvelope=''([A-Za-z0-9+/=]+)''\r?$')
  if (!$encoded.Success) { throw 'The stock Windows envelope is absent' }
  $wire = $utf8.GetString([Convert]::FromBase64String($encoded.Groups[1].Value)) | ConvertFrom-Json -AsHashtable
  if ((Sha $wire.script) -cne $toolkit.guestSha256) { throw 'Wrong guest wrapper bytes in the transport envelope' }
  $arguments = @{}
  foreach ($param in $wire.parameters) {
    $arguments[$param.name] = $utf8.GetString([Convert]::FromBase64String($param.valueBase64))
  }
  if ($arguments.ToolkitSha256 -cne $toolkitSha -or $arguments.ReceiverReadbackSha256 -cne $receiverSha -or
      $arguments.MemberVmIdSha256 -cne (Sha $memberVm) -or $arguments.SubscriptionId -cne $subscription -or
      $arguments.ResourceGroup -cne $group -or (Sha ($utf8.GetString([Convert]::FromBase64String($arguments.ToolkitBase64)))) -cne $toolkitSha -or
      (Sha ($utf8.GetString([Convert]::FromBase64String($arguments.FileGuardBase64)))) -cne $toolkit.fileGuardSha256 -or
      (Sha ($utf8.GetString([Convert]::FromBase64String($arguments.PayloadBase64)))) -cne $arguments.PayloadSha256 -or
      (Sha ($utf8.GetString([Convert]::FromBase64String($arguments.InputBase64)))) -cne $arguments.InputSha256) {
    throw 'Original member, kit or guest input changed at its transport boundary'
  }
  if ($arguments.Action -ceq 'Bootstrap' -and $arguments.PayloadSha256 -ceq $toolkit.bootstrapSha256 -and
      $arguments.InputSha256 -ceq $receiverSha) {
    $receipt = @{scope='signed-iis-age-bootstrap-public-v1';receiverReadbackSha256=$receiverSha;memberVmIdSha256=(Sha $memberVm);
      receiverRunId=$receiver.runId;receiverAttempt=$receiver.attempt;manifestSha256=$receiver.manifestSha256;
      preparationSha256=$receiver.originReceiptSha256}
    if ($script:mode -ceq 'wrong-receipt') { $receipt.memberVmIdSha256 = Sha $caVm }
  } elseif ($arguments.Action -ceq 'Bind' -and $arguments.PayloadSha256 -ceq $toolkit.binderSha256 -and
      $arguments.InputSha256 -ceq $bindingSha) {
    $descriptor = @{scope='signed-iis-member-recipient-v1';bindingSha256=$bindingSha;memberVmIdSha256=(Sha $memberVm);
      receiverRunId=$receiver.runId;receiverAttempt=$receiver.attempt;manifestSha256=$receiver.manifestSha256;recipientSha256=$binding.recipientSha256} |
      ConvertTo-Json -Compress
    if ($script:mode -ceq 'wrong-binding-receipt') {
      $value = $descriptor | ConvertFrom-Json -AsHashtable
      $value.bindingSha256 = Sha 'other binding'
      $descriptor = $value | ConvertTo-Json -Compress
    }
    $receipt = @{scope='signed-iis-member-recipient-readback-v1';descriptorSha256=(Sha $descriptor);
      descriptorBase64=[Convert]::ToBase64String($utf8.GetBytes($descriptor))}
  } else { throw 'Unexpected fixture IIS action payload' }
  $line = 'CERTOPS_SIGNED_IIS_AGE=' + [Convert]::ToBase64String($utf8.GetBytes(($receipt | ConvertTo-Json -Compress)))
  if ($script:mode -ceq 'duplicate') { $line += "`n$line" }
  $status = if ($script:mode -ceq 'nonterminal') { 'Running' } else { 'Succeeded' }
  $result = @{status=$status;value=@(@{code='ComponentStatus/StdOut/succeeded';message=$line})}
  [pscustomobject]@{StatusCode=200;Headers=@{};Content=($result | ConvertTo-Json -Depth 6 -Compress)}
}
function Assert-IisRefused([scriptblock]$Run,[string]$Message) {
  try { & $Run; throw 'Expected IIS guest refusal' }
  catch { if ($_.Exception.Message -cne $Message) { throw } }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('tt-iis-age-transport-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $root -ItemType Directory
try {
  $receiverPath = Join-Path $root 'receiver.json'
  $toolkitPath = Join-Path $root 'toolkit.json'
  $bindingPath = Join-Path $root 'binding.json'
  [IO.File]::WriteAllText($receiverPath,$receiverJson)
  [IO.File]::WriteAllText($toolkitPath,$toolkitJson)
  [IO.File]::WriteAllText($bindingPath,$bindingJson)
  $common = @{CoreRoot=$core;ReceiverReadbackPath=$receiverPath;ReceiverReadbackSha256=$receiverSha;
    ToolkitPath=$toolkitPath;ToolkitSha256=$toolkitSha;SubscriptionId=$subscription;RefreshAuthentication={}}
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap -BindingPath $bindingPath } 'Unexpected binding in the IIS bootstrap action'
  $wrongBinding = $bindingJson.Replace($binding.manifestSha256,(Sha 'other manifest'))
  [IO.File]::WriteAllText($bindingPath,$wrongBinding)
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bind -BindingPath $bindingPath -BindingSha256 (Sha $wrongBinding) } 'IIS AGE binding names a different original receiver'
  [IO.File]::WriteAllText($bindingPath,$bindingJson)
  $expired = $receiverJson.Replace($expires,[DateTimeOffset]::UtcNow.AddMinutes(-1).ToString('o'))
  [IO.File]::WriteAllText($receiverPath,$expired)
  $common.ReceiverReadbackSha256 = Sha $expired
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap } 'Original IIS guest lease or subscription differs'
  [IO.File]::WriteAllText($receiverPath,$receiverJson)
  $common.ReceiverReadbackSha256 = $receiverSha
  if ($script:gets -or $script:posts) { throw 'A malformed request reached ARM' }
  $good = Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap
  if ($good.toolkitSha256 -cne $toolkitSha -or $script:gets -ne 3 -or $script:posts -ne 1) { throw 'Bootstrap was not scoped to one original submission' }
  $bound = Invoke-CertOpsSignedIisAgeGuest @common -Action Bind -BindingPath $bindingPath -BindingSha256 $bindingSha
  if ($bound.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $script:gets -ne 6 -or $script:posts -ne 2) { throw 'Separate binder was not scoped to one original submission' }
  $script:mode = 'substituted-member'
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap } 'Original IIS CA or member changed before guest submission'
  if ($script:posts -ne 2) { throw 'Substituted original member reached a submission' }
  $script:mode = 'correct'
  $corrupt = $toolkitJson.Replace($toolkit.guestSha256, (Sha 'unreviewed remote script'))
  [IO.File]::WriteAllText($toolkitPath,$corrupt)
  $common.ToolkitSha256 = Sha $corrupt
  $reads = $script:gets
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap } 'IIS toolkit or receipt bytes differ from review'
  if ($script:gets -ne $reads -or $script:posts -ne 2) { throw 'Substituted toolkit reached ARM' }
  [IO.File]::WriteAllText($toolkitPath,$toolkitJson)
  $common.ToolkitSha256 = $toolkitSha
  foreach ($failure in @(
    @('duplicate','Expected one bounded receipt from the original IIS member'),
    @('nonterminal','Original IIS guest action failed'),
    @('wrong-receipt','IIS AGE receipt names another bootstrap')
  )) {
    $script:mode = $failure[0]
    Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bootstrap } $failure[1]
  }
  $script:mode = 'wrong-binding-receipt'
  Assert-IisRefused { Invoke-CertOpsSignedIisAgeGuest @common -Action Bind -BindingPath $bindingPath -BindingSha256 $bindingSha } 'IIS AGE descriptor names another binding'
  if ($script:posts -ne 6) { throw 'An ambiguous or rejected result was submitted again' }
  'IIS AGE guest transport fixture passed, with original ARM envelope, no replay and closed negative cases'
} finally {
  foreach ($file in @($receiverPath,$toolkitPath,$bindingPath)) {
    if ($file -and (Split-Path -Parent $file) -ceq $root -and (Test-Path -LiteralPath $file -PathType Leaf)) {
      [IO.File]::Delete($file)
    }
  }
  [IO.Directory]::Delete($root)
}
