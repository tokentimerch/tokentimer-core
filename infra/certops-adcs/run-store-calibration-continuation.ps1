$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'store-noiis-prepare-guard.ps1')
. (Join-Path $PSScriptRoot 'arm-operation.ps1')
. (Join-Path $PSScriptRoot 'managed-campaign.ps1')
. (Join-Path $PSScriptRoot 'store-calibration-receipt-refs.ps1')

$stage = 'receiver-verification'
$receipt = [ordered]@{scope='store-calibration-continuation-v1';qualificationPassed=$false;cleanupVerified=$false}
$sourceArchive = $null
$controllerId = $null
try {
  if ((git rev-parse HEAD) -cne $env:GITHUB_SHA -or $env:STORE_HANDOFF_CIPHERTEXT_SHA256 -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Exact reviewed continuation checkout and sealed handoff digest required'
  }
  $proof = node (Join-Path $PSScriptRoot 'store-noiis-qualification-inputs.cjs') --calibration-continuation
  if ($LASTEXITCODE -or -not $proof) { throw 'Completed receiver and live preparation required' }
  $binding = $proof | ConvertFrom-Json -AsHashtable -DateKind String
  $registration = $binding.registration
  $prepared = $binding.prepared
  $receiver = $binding.receiver
  $expiry = [DateTimeOffset]::Parse($registration.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
  $receipt.receiverRunId = $binding.calibrationApproval.runId
  $receipt.manifestSha256 = $binding.calibrationApproval.manifestSha256
  $receipt.memberVmId = $prepared.memberVmId
  $receipt.workflowCommit = $env:GITHUB_SHA
  $receipt.handoffCiphertextSha256 = $env:STORE_HANDOFF_CIPHERTEXT_SHA256
  if ($registration.subscriptionSha256 -cne (Get-CertOpsStoreHash $env:AZURE_SUBSCRIPTION_ID) -or
      $registration.provisionClientSha256 -cne (Get-CertOpsStoreHash $env:AZURE_CLIENT_ID)) {
    throw 'Original isolated subscription and provisioning identity required'
  }

  $stage = 'source-bootstrap'
  if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'store-calibration-runtime.cjs') -PathType Leaf)) {
    throw 'The reviewed native runtime must be wired before scheduling a guest command'
  }
  $sourceArchive = Join-Path $env:RUNNER_TEMP ('store-calibration-source-' + [Guid]::NewGuid().ToString('N') + '.zip')
  Invoke-WebRequest -Uri "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$env:GITHUB_SHA" `
    -MaximumRedirection 0 -TimeoutSec 90 -OutFile $sourceArchive
  $sourceSha = (Get-FileHash -LiteralPath $sourceArchive -Algorithm SHA256).Hash.ToLowerInvariant()

  $stage = 'original-member'
  function Refresh-StoreCalibrationLogin { & (Join-Path $PSScriptRoot 'login-oidc.ps1') }
  Refresh-StoreCalibrationLogin
  $subscription = $env:AZURE_SUBSCRIPTION_ID
  $group = $registration.resourceGroup
  $scope = @('--subscription',$subscription,'--only-show-errors')
  $groupJson = az group show @scope --name $group -o json
  if ($LASTEXITCODE) { throw 'Original registered Store group unavailable' }
  Assert-CertOpsStoreGroupIdentity -Registration $registration -Group ($groupJson | ConvertFrom-Json -DateKind String)
  if ((Read-CertOpsStoreMemberVmId -Registration $registration) -cne $prepared.memberVmId) { throw 'Original Windows member changed' }
  $principal = az vm show @scope --resource-group $group --name windows-agent --query identity.principalId -o tsv
  if ($LASTEXITCODE -or $principal -cnotmatch '^[a-f0-9-]{36}$' -or
      (Get-CertOpsStoreHash $principal) -cne $receiver.memberPrincipalSha256) { throw 'Original receiver identity changed' }
  $caId = az vm show @scope --resource-group $group --name domain-ca --query vmId -o tsv
  if ($LASTEXITCODE -or $caId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') {
    throw 'Original registered dedicated CA is unavailable'
  }

  $stage = 'private-intake'
  $account = $receiver.blobHostname.Split('.')[0]
  $storageId = "/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Storage/storageAccounts/$account"
  $container = "$storageId/blobServices/default/containers/store-media"
  $storageJson = az storage account show @scope --ids $storageId --query `
    '{network:publicNetworkAccess,anonymous:allowBlobPublicAccess,sharedKey:allowSharedKeyAccess,tls:minimumTlsVersion}' -o json
  if ($LASTEXITCODE) { throw 'Original receiver policy unavailable' }
  $storage = $storageJson | ConvertFrom-Json
  if ($storage.network -cne 'Disabled' -or $storage.anonymous -ne $false -or $storage.sharedKey -ne $false -or $storage.tls -cne 'TLS1_2') {
    throw 'Original private receiver policy changed'
  }
  $roleJson = az role assignment list @scope --assignee-object-id $principal --scope $container --include-inherited --fill-principal-name false -o json
  if ($LASTEXITCODE) { throw 'Original private reader grant could not be verified' }
  $roles = $roleJson | ConvertFrom-Json -NoEnumerate
  if ($roles.Count -ne 1 -or $roles[0].scope -ine $container -or $roles[0].principalId -ine $principal -or
      $roles[0].principalType -cne 'ServicePrincipal' -or $roles[0].roleDefinitionId -inotmatch '/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1$') {
    throw 'The original member requires its container-scoped reader grant'
  }

  $remaining = [int][Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds)
  if ($remaining -lt 900) { throw 'The original lease no longer has time for bounded execution and evidence recovery' }
  $guestTimeout = [Math]::Min(1200, $remaining - 180)
  if ((Read-CertOpsStoreMemberVmId -Registration $registration) -cne $prepared.memberVmId) { throw 'Original Windows member changed before launch' }
  $stage = 'controller-issuance'
  $controllerResource = "/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/control-plane"
  $controllerSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'store-calibration-controller-role.sh'))
  $controllerArgs = @(
    'operation=start',"identity=$controllerResource","manifest=$($receipt.manifestSha256)","source=$env:GITHUB_SHA",
    "archive=$sourceSha","api=$($prepared.controller.apiContainerId)","image=$($prepared.controller.apiImageId)","media=$($prepared.mediaSource)"
  )
  $controllerResult = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
    -Script $controllerSource -Parameters $controllerArgs -TimeoutSeconds 150 -RefreshAuthentication ${function:Refresh-StoreCalibrationLogin}
  $ready = [regex]::Matches(($controllerResult.value.message -join "`n"),'(?m)^CERTOPS_STORE_ISSUANCE_SOURCE=([a-f0-9]{64})\r?$')
  if ($ready.Count -ne 1) { throw 'Original controller did not report the exact read-only issuance source' }
  $controllerId = $ready[0].Groups[1].Value
  if ([DateTimeOffset]::UtcNow.AddSeconds($guestTimeout + 120) -ge $expiry -or
      (Read-CertOpsStoreMemberVmId -Registration $registration) -cne $prepared.memberVmId) { throw 'Original member or execution window changed' }
  $stage = 'windows-execution'
  $payload = [ordered]@{
    prepared=$prepared;receiver=$receiver;workflowCommit=$env:GITHUB_SHA;sourceArchiveSha256=$sourceSha
    manifest=$env:STORE_CALIBRATION_TRANSFER_BUNDLE;approval=$binding.calibrationApproval
    collectorPublicKey=$env:STORE_COLLECTOR_REVIEW_PUBLIC_KEY;nativePublicKey=$env:STORE_NATIVE_REVIEW_PUBLIC_KEY
    ciphertextSha256=$env:STORE_HANDOFF_CIPHERTEXT_SHA256
    caVmId=$caId
    memberResourceId="/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/windows-agent"
  } | ConvertTo-Json -Depth 12 -Compress
  $payloadBytes = [Text.Encoding]::UTF8.GetBytes($payload)
  $compressed = [IO.MemoryStream]::new()
  try {
    $writer = [IO.Compression.GZipStream]::new($compressed,[IO.Compression.CompressionLevel]::Optimal,$true)
    try { $writer.Write($payloadBytes,0,$payloadBytes.Length) } finally { $writer.Dispose() }
    $encoded = [Convert]::ToBase64String($compressed.ToArray())
  } finally { $compressed.Dispose() }
  if ($encoded.Length -gt 16000) { throw 'The bounded managed command payload exceeds its Windows argument budget' }
  $guest = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'stage-store-calibration-member.ps1'))
  $terminal = Invoke-CertOpsManagedCampaign -SubscriptionId $subscription -ResourceGroup $group -Location $registration.location `
    -CommandName store-calibration -GuestTimeoutSeconds $guestTimeout -ReturnTerminalStatus `
    -Script $guest -Parameters @("ContinuationBase64=$encoded") -RefreshAuthentication ${function:Refresh-StoreCalibrationLogin}
  $receipt.executionState = $terminal.state
  $matches = [regex]::Matches($terminal.output,'(?m)^CERTOPS_STORE_CALIBRATION_RESULT=([a-zA-Z0-9+/=]{20,3240})\r?$')
  if ($matches.Count -eq 1) {
    $json = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($matches[0].Groups[1].Value))
    $guestResult = $json | ConvertFrom-Json -AsHashtable
    if ($guestResult.manifestSha256 -cne $receipt.manifestSha256 -or $guestResult.memberVmId -cne $receipt.memberVmId -or
        $guestResult.stage -cnotmatch '^(identity|bootstrap|private-intake|staged-media|native-runtime|calibration|complete)$') {
      throw 'Invalid exact member result'
    }
    $receipt.memberStage = $guestResult.stage
    $receipt.cleanupVerified = $guestResult.cleanupVerified -ceq $true
    if ($guestResult.ContainsKey('commandLineAuditRestored')) {
      if ($guestResult.commandLineAuditRestored -isnot [bool]) { throw 'Invalid process audit policy restoration result' }
      $receipt.commandLineAuditRestored = $guestResult.commandLineAuditRestored
    }
    if ($guestResult.ContainsKey('nativeFailurePhase')) {
      $phase = $guestResult.nativeFailurePhase
      if ($guestResult.stage -cne 'native-runtime' -or $terminal.state -ceq 'Succeeded' -or $phase -isnot [string] -or
          $phase -cnotmatch '\A(?:pre-admission|github-receiver|controller-tls|media|issuance|ca-reader|audit-readers|etw|checkpoint-relay|installation|drainage|cleanup|unavailable)\z') {
        throw 'Invalid bounded member failure phase'
      }
      $receipt.nativeFailurePhase = $phase
    }
    if ($guestResult.ContainsKey('nativeAuditFailureStep')) {
      $step = $guestResult.nativeAuditFailureStep
      if ($receipt['nativeFailurePhase'] -cne 'audit-readers' -or $step -isnot [string] -or
          $step -cnotmatch '\A(?:cng|security):(?:role-key|probe-ready|role-launch|reader-ready|cng-stimulus|marker-stimulus|startup-evidence|receipt-flush|receipt-readback|receipt-flush-no-response|receipt-flush-http-status|receipt-flush-response-format|receipt-flush-response-proof|receipt-flush-write-reply|receipt-flush-window|startup-child-error|startup-child-exit|startup-child-stderr|startup-child-stderr-before-delivery|startup-child-stderr-delivery-pending|startup-child-stderr-ack-written|startup-peer-broker|startup-peer-reader|startup-peer-input-unavailable|startup-peer-input-wire|startup-peer-event-signal|startup-peer-evt-next|startup-peer-evt-next-stale|startup-peer-evt-next-invalid-position|startup-peer-evt-next-access-denied|startup-peer-evt-next-invalid-handle|startup-peer-evt-next-invalid-parameter|startup-peer-evt-next-incomplete-result|startup-peer-event-render|startup-peer-event-validation|startup-peer-audit-transition|startup-peer-cursor|startup-peer-output-wire|startup-peer-deadline|startup-child-close|startup-framing|startup-catchup-timeout|startup-ending-ack|startup-create|startup-open|startup-publication|startup-cursor)\z') {
        throw 'Invalid bounded member audit failure step'
      }
      $receipt.nativeAuditFailureStep = $step
    }
    if ($guestResult.ContainsKey('nativeEtwFailureStep')) {
      $step = $guestResult.nativeEtwFailureStep
      if ($receipt['nativeFailurePhase'] -cne 'etw' -or $step -isnot [string] -or
          $step -cnotmatch '\A(?:role-config|file-guard|actor-spawn|actor-config|actor-ready|actor-pipes|bind-loss|bind-loss-wire|bind-loss-identity|bind-loss-pid|bind-loss-filetime|bind-loss-image|bind-loss-sid|bind-loss-broker|bind-loss-ancestry|bind-loss-trace|bind-loss-actor|bind-loss-timeout|bind-loss-ack|bind-loss-reader-ended|bind-loss-reader-deadline|bind-loss-reader-owner-ended|bind-loss-reader-broker-error|bind-loss-reader-broker-exit|bind-loss-reader-broker-close|bind-loss-reader-pipe-error|bind-loss-reader-protocol|bind-loss-reader-command-write|bind-loss-reader-ack-write|bind-loss-reader-receipt-flush|bind-loss-reader-receipt-readback|bind-loss-reader-stderr-ack-pending|bind-loss-reader-stderr-ack-written|bind-loss-reader-peer-broker|bind-loss-reader-peer-reader|bind-loss-reader-peer-input-unavailable|bind-loss-reader-peer-input-wire|bind-loss-reader-peer-event-signal|bind-loss-reader-peer-evt-next|bind-loss-reader-peer-evt-next-stale|bind-loss-reader-peer-evt-next-invalid-position|bind-loss-reader-peer-evt-next-access-denied|bind-loss-reader-peer-evt-next-invalid-handle|bind-loss-reader-peer-evt-next-invalid-parameter|bind-loss-reader-peer-evt-next-incomplete-result|bind-loss-reader-peer-event-render|bind-loss-reader-peer-event-validation|bind-loss-reader-peer-audit-transition|bind-loss-reader-peer-cursor|bind-loss-reader-peer-output-wire|bind-loss-reader-peer-deadline|process-trace-ready|process-trace-binding)\z') {
        throw 'Invalid bounded member ETW failure step'
      }
      $receipt.nativeEtwFailureStep = $step
    }
    if ($guestResult.ContainsKey('nativeInstallationFailureStep')) {
      $step = $guestResult.nativeInstallationFailureStep
      if ($receipt['nativeFailurePhase'] -cne 'installation' -or $step -isnot [string] -or
          $terminal.state -ceq 'Succeeded' -or $guestResult.stage -cne 'native-runtime' -or
          $step -cnotmatch '\A(?:guard-held|scm-before|invoke|prepared|publication)\z') {
        throw 'Unexpected bounded native Store installation failure step'
      }
      $receipt.nativeInstallationFailureStep = $step
    }
    if ($guestResult.ContainsKey('nativeInstallationRollbackFailureStep')) {
      $step = $guestResult.nativeInstallationRollbackFailureStep
      if ($receipt['nativeInstallationFailureStep'] -cnotmatch '\A(?:invoke|prepared|publication)\z' -or
          $step -isnot [string] -or $step -cnotmatch '\A(?:drain|read-after)\z') {
        throw 'Unexpected bounded native Store installation rollback failure step'
      }
      $receipt.nativeInstallationRollbackFailureStep = $step
    }
    if ($terminal.state -ceq 'Succeeded' -and $terminal.exitCode -eq 0 -and $guestResult.stage -ceq 'complete' -and
        $receipt.cleanupVerified -and $receipt.commandLineAuditRestored -ceq $true -and
        $guestResult.evidenceSha256 -cmatch '^[a-f0-9]{64}$' -and
        $guestResult.evidenceReceiptId -cmatch '^[a-f0-9]{64}$') {
      $nativeReceiptRefs = Read-StoreNativeReceiptRefs $guestResult.nativeReceiptRefs $guestResult.evidenceReceiptId $guestResult.evidenceSha256
      if ($guestResult.ContainsKey('nativeObservationReadback')) {
        $observed = Read-StoreNativeObservationReadback $guestResult.nativeObservationReadback $nativeReceiptRefs $guestResult.evidenceReceiptId $guestResult.evidenceSha256
        $verifiedAt = [DateTimeOffset]::FromUnixTimeMilliseconds($observed.drainageVerifiedUnixMs)
        $receipt.nativeObservationReadback = [ordered]@{
          etwStartup=$observed.etwStartup
          drainageVerifiedAt=$verifiedAt.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
        }
      }
      $receipt.nativeReceiptRefs = $nativeReceiptRefs
      $receipt.evidenceSha256 = $guestResult.evidenceSha256
      $receipt.evidenceReceiptId = $guestResult.evidenceReceiptId
      $receipt.qualificationPassed = $true
    }
  }
  if (-not $receipt.qualificationPassed) { throw 'Original member calibration failed or evidence and cleanup are unverified' }
} catch {
  throw "Store calibration stopped at $stage. See the sanitized continuation receipt."
} finally {
  $receipt.stage = $stage
  $requireEvidenceReopen = $receipt.qualificationPassed
  if ($controllerId) {
    try {
      $stopped = Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup $group -Machine control-plane `
        -Script $controllerSource -Parameters @('operation=stop',"identity=$controllerResource","manifest=$($receipt.manifestSha256)","id=$controllerId",
          "evidence_id=$($receipt['evidenceReceiptId'])","evidence_sha=$($receipt['evidenceSha256'])") `
        -TimeoutSeconds 90 -RefreshAuthentication ${function:Refresh-StoreCalibrationLogin}
      $log = $stopped.value.message -join "`n"
      $receipt.controllerCleanupVerified = $log -cmatch '(?m)^CERTOPS_STORE_ISSUANCE_SOURCE_RELEASED\r?$'
      $receipt.controllerEvidenceReopened = $log -cmatch '(?m)^CERTOPS_STORE_TERMINAL_REOPENED\r?$'
    } catch { $receipt.controllerCleanupVerified = $false; $receipt.controllerEvidenceReopened = $false }
    if (-not $receipt.controllerCleanupVerified) {
      $receipt.cleanupVerified = $false
      $receipt.qualificationPassed = $false
    }
    if ($requireEvidenceReopen -and -not $receipt.controllerEvidenceReopened) { $receipt.qualificationPassed = $false }
  }
  if ($sourceArchive -and (Test-Path -LiteralPath $sourceArchive -PathType Leaf)) { Remove-Item -LiteralPath $sourceArchive -Force }
  if (-not $receipt.qualificationPassed) { $receipt.Remove('nativeReceiptRefs'); $receipt.Remove('nativeObservationReadback') }
  New-Item -ItemType Directory -Force qualification-results | Out-Null
  $receipt | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath 'qualification-results/store-calibration-continuation.json'
  if ($controllerId -and -not $receipt.controllerCleanupVerified) { throw 'Original controller cleanup could not be verified' }
  if ($requireEvidenceReopen -and -not $receipt.controllerEvidenceReopened) { throw 'Retained native proof could not be reopened on the original controller' }
}
