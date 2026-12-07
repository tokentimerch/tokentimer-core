$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'store-noiis-prepare-guard.ps1')
. (Join-Path $PSScriptRoot 'arm-operation.ps1')
. (Join-Path $PSScriptRoot 'store-acme-receiver-runtime.ps1')
. (Join-Path $PSScriptRoot 'store-acme-retention-arm-readback.ps1')

if ((git rev-parse HEAD) -cne $env:GITHUB_SHA) { throw 'Exact reviewed ACME receiver checkout required' }
git diff --quiet HEAD --
if ($LASTEXITCODE -ne 0) { throw 'Reviewed ACME receiver checkout changed' }
$proof = @(node (Join-Path $PSScriptRoot 'store-acme-receiver-preflight.cjs') --runtime-binding)
if ($LASTEXITCODE -ne 0 -or $proof.Count -ne 1) { throw 'Verified original ACME receiver input required' }
$binding = $proof[0] | ConvertFrom-Json -AsHashtable -DateKind String
$registration = $binding.registration
$prepared = $binding.prepared
$useRetention = $null -ne $binding.request.retention
if (!$useRetention) { throw 'The protected ACME campaign requires original private bootstrap retention' }
if ($useRetention -and ($prepared.controller.sourceCommit -cne $prepared.mediaSource -or
    $prepared.controller.apiContainerId -cnotmatch '^[a-f0-9]{64}$' -or
    $prepared.controller.apiImageId -cnotmatch '^sha256:[a-f0-9]{64}$' -or
    $prepared.controllerTlsCertificateSha256 -cnotmatch '^[a-f0-9]{64}$')) {
  throw 'Original ACME controller worker and TLS certificate must be measured in the approved preparation'
}
$expiry = [DateTimeOffset]::Parse($registration.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original ACME lease expired' }
$runName = 'run-' + [Guid]::NewGuid().ToString('N')
$guest = Get-StoreAcmeRuntimeGuestScript
$source = Join-Path $env:RUNNER_TEMP ("store-acme-source-$runName.zip")
$retentionStop = $null
$retentionStartAttempted = $false
$bootstrapCompleted = $false
try {
  Invoke-WebRequest -Uri "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$($binding.workflowCommit)" `
    -MaximumRedirection 0 -TimeoutSec 90 -OutFile $source
  $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
  $null = New-StoreAcmeRuntimeCommand $binding $sourceHash $prepared.memberVmId $runName ([DateTimeOffset]::UtcNow)
  function Refresh-StoreAcmeRuntimeLogin { & (Join-Path $PSScriptRoot 'login-oidc.ps1') }
  Refresh-StoreAcmeRuntimeLogin
  $subscription = $env:AZURE_SUBSCRIPTION_ID
  $group = $registration.resourceGroup
  $observedGroup = az group show --subscription $subscription --name $group --only-show-errors -o json
  if ($LASTEXITCODE -ne 0) { throw 'Original registered ACME group unavailable' }
  Assert-CertOpsStoreGroupIdentity -Registration $registration -Group ($observedGroup | ConvertFrom-Json -DateKind String)
  $observed = Read-CertOpsStoreMemberVmId -Registration $registration
  $command = New-StoreAcmeRuntimeCommand $binding $sourceHash $observed $runName ([DateTimeOffset]::UtcNow)
  if ($useRetention) {
    $command['RetentionAdmissionBase64'] = Invoke-AcmeRetentionArmReadbacks $binding $subscription $observed `
      ${function:Refresh-StoreAcmeRuntimeLogin}
    $admission = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($command.RetentionAdmissionBase64)) |
      ConvertFrom-Json -AsHashtable -DateKind String
    if ($admission.controller.serverLeafSha256 -cne $prepared.controllerTlsCertificateSha256) {
      throw 'Original ACME controller certificate differs from the approved preparation'
    }
    $controllerScript = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'store-calibration-controller-role.sh'))
    $controllerResource = "/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/control-plane"
    $controllerBinding = @("identity=$controllerResource","manifest=$($binding.approval.manifestSha256)","nonce=$($admission.nonce)")
    $start = @('operation=acme-retention-start') + $controllerBinding + @("source=$($binding.workflowCommit)",
      "archive=$sourceHash","api=$($prepared.controller.apiContainerId)","image=$($prepared.controller.apiImageId)",
      "media=$($prepared.mediaSource)","admission=$($command.RetentionAdmissionBase64)")
    $limit = [int][Math]::Min(150,[Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds))
    if ($limit -le 0) { throw 'Original ACME lease expired before controller start' }
    $retentionStartAttempted = $true
    $worker = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
      -Script $controllerScript -Parameters $start -TimeoutSeconds $limit -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
    $stdout = @($worker.value | Where-Object { $_.code -ceq 'ComponentStatus/StdOut/succeeded' })
    $ready = if ($stdout.Count -eq 1) {
      [regex]::Matches([string]$stdout[0].message,'(?m)^CERTOPS_ACME_RETENTION_SOURCE=([a-f0-9]{64})\r?$')
    } else { @() }
    if ($ready.Count -ne 1) {
      throw 'Original ACME retention worker did not report a ready listener'
    }
    $retentionStop = @('operation=acme-retention-stop') + $controllerBinding + @("id=$($ready[0].Groups[1].Value)")
  }
  $timeout = [int][Math]::Min(900,[Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds))
  if ($timeout -le 0) { throw 'Original ACME lease expired before dispatch' }
  $parameters = @($command.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
  $result = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine windows-agent `
    -Script $guest -Parameters $parameters -TimeoutSeconds $timeout -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
  if ((Read-CertOpsStoreMemberVmId -Registration $registration) -cne $observed) { throw 'Original ACME member changed after bootstrap' }
  $readback = Read-StoreAcmeRuntimeReadback $result $command $binding.request.runtime ([DateTimeOffset]::UtcNow)
  $evidence = @{recipient=$readback.recipient;binding=$binding} | ConvertTo-Json -Depth 9 -Compress
  $verified = @($evidence | node (Join-Path $PSScriptRoot 'store-acme-receiver-recipient.cjs') --verify-readback)
  if ($LASTEXITCODE -ne 0 -or $verified.Count -ne 1 -or $verified[0] -cne 'ACME_RECIPIENT_READBACK_VERIFIED') {
    throw 'Original ACME AGE recipient and ACL evidence could not be reread'
  }
  $bootstrapCompleted = $true
  [ordered]@{scope='acme-store-member-bootstrap-public-v1';verdict='bootstrap-readback-verified'
    bootstrapSha256=$readback.bootstrapSha256;recipientSha256=$readback.recipient.recipientSha256
    receiverRunId=$command.ReceiverRunId;receiverAttempt=$binding.approval.attempt} | ConvertTo-Json -Compress
} finally {
  try {
    if ($retentionStartAttempted -and -not $bootstrapCompleted) {
      if ($null -eq $retentionStop) { throw 'Original ACME retention worker ID unavailable; cleanup could not be verified' }
      $stopped = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
        -Script $controllerScript -Parameters $retentionStop -TimeoutSeconds 90 -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
      if (($stopped.value.message -join "`n") -cnotmatch '(?m)^CERTOPS_ACME_RETENTION_SOURCE_RELEASED\r?$') {
        throw 'Original ACME retention worker cleanup could not be verified'
      }
    }
  } finally {
    [IO.File]::Delete($source)
  }
}
