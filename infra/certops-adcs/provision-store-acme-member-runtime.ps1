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
$controllerStartMayBeRunning = $false
$memberMayBeRunning = $false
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
    $retentionLaunch = [Guid]::NewGuid().ToString('N')
    $start = @('operation=acme-retention-start') + $controllerBinding + @("launch=$retentionLaunch","source=$($binding.workflowCommit)",
      "archive=$sourceHash","api=$($prepared.controller.apiContainerId)","image=$($prepared.controller.apiImageId)",
      "media=$($prepared.mediaSource)","admission=$($command.RetentionAdmissionBase64)")
    $limit = [int][Math]::Min(150,[Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds - 360))
    if ($limit -lt 60) { throw 'Original ACME lease lacks the controller cleanup reserve' }
    $retentionStop = @('operation=acme-retention-stop') + $controllerBinding + @("launch=$retentionLaunch",'id=unknown')
    $retentionStartAttempted = $true
    $controllerStartMayBeRunning = $true
    $workDeadline = $expiry.AddSeconds(-360)
    try {
      $worker = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
        -Script $controllerScript -Parameters $start -TimeoutSeconds $limit -SubmissionDeadline $workDeadline `
        -ObservationDeadline $workDeadline -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
    } catch {
      if ($_.Exception.Data['CertOpsArmNotSubmitted']) { $retentionStartAttempted = $false }
      throw
    }
    $stdout = Read-AcmeRetentionCommandStdout $worker $true
    $controllerStartMayBeRunning = $false
    $ready = [regex]::Matches($stdout,'(?m)^CERTOPS_ACME_RETENTION_SOURCE=([a-f0-9]{64})\r?$')
    if ($ready.Count -ne 1) {
      throw 'Original ACME retention worker did not report a ready listener'
    }
    $retentionStop[-1] = "id=$($ready[0].Groups[1].Value)"
  }
  $timeout = [int][Math]::Min(900,[Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds - 360))
  if ($timeout -lt 60) { throw 'Original ACME lease lacks the member cleanup reserve' }
  $parameters = @($command.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
  $workDeadline = $expiry.AddSeconds(-360)
  $memberMayBeRunning = $true
  try {
    $result = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine windows-agent `
      -Script $guest -Parameters $parameters -TimeoutSeconds $timeout -SubmissionDeadline $workDeadline `
      -ObservationDeadline $workDeadline -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
  } catch {
    if ($_.Exception.Data['CertOpsArmNotSubmitted']) { $memberMayBeRunning = $false }
    throw
  }
  if ((Read-CertOpsStoreMemberVmId -Registration $registration) -cne $observed) { throw 'Original ACME member changed after bootstrap' }
  $readback = Read-StoreAcmeRuntimeReadback $result $command $binding.request.runtime ([DateTimeOffset]::UtcNow)
  $memberMayBeRunning = $false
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
      if ($controllerStartMayBeRunning) { throw 'Original ACME controller start may still be running; retention worker cleanup was not attempted' }
      # An unverified member command may still be using the worker.
      if ($memberMayBeRunning) { throw 'Original ACME member operation may still be running; retention worker cleanup was not attempted' }
      $cleanupNow = [DateTimeOffset]::UtcNow
      $submissionDeadline = $expiry.AddSeconds(-60)
      if ($cleanupNow -ge $submissionDeadline) { throw 'Original ACME retention cleanup could not be verified before lease expiry' }
      $cleanupTimeout = [int][Math]::Min(360,[Math]::Floor(($expiry - $cleanupNow).TotalSeconds - 1))
      if ($cleanupTimeout -lt 60) { throw 'Original ACME retention cleanup could not be verified before lease expiry' }
      $pollReserveDeadline = $cleanupNow.AddSeconds($cleanupTimeout - 90)
      $cleanupAttempts = 13
      # A short remaining lease permits one best-effort stop, without busy retries.
      if ($pollReserveDeadline -le $cleanupNow.AddSeconds(5)) {
        $cleanupAttempts = 1
      } elseif ($pollReserveDeadline -lt $submissionDeadline) {
        $submissionDeadline = $pollReserveDeadline
      }
      try {
        $stopped = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
          -Script $controllerScript -Parameters $retentionStop -TimeoutSeconds $cleanupTimeout -SubmissionDeadline $submissionDeadline `
          -ObservationDeadline ($expiry.AddSeconds(-1)) -MaxSubmissionAttempts $cleanupAttempts `
          -RefreshAuthentication ${function:Refresh-StoreAcmeRuntimeLogin}
        $stopStdout = Read-AcmeRetentionCommandStdout $stopped $true
        if ([regex]::Matches($stopStdout,'(?m)^CERTOPS_ACME_RETENTION_SOURCE_RELEASED\r?$').Count -ne 1) {
          throw 'Missing unique release receipt'
        }
      } catch {
        throw [InvalidOperationException]::new('Original ACME retention worker cleanup could not be verified', $_.Exception)
      }
    }
  } finally {
    [IO.File]::Delete($source)
  }
}
