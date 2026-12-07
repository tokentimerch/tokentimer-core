function New-StoreAcmeRuntimeCommand($Binding, [string]$SourceHash, [string]$ObservedVmId,
    [string]$RunName, [DateTimeOffset]$Now) {
  $approval = $Binding.approval
  $registration = $Binding.registration
  $prepared = $Binding.prepared
  $request = $Binding.request
  if ($null -eq $approval -or $approval.reviewer -cne 'tokentimerch' -or $approval.attempt -cne '1' -or
      $approval.runId -cnotmatch '^[1-9][0-9]{0,15}$' -or $approval.runId -cne $env:GITHUB_RUN_ID -or
      $approval.manifestSha256 -cnotmatch '^[a-f0-9]{64}$' -or $approval.manifestSha256 -cne $env:STORE_CALIBRATION_MANIFEST_SHA256) {
    throw 'Original protected ACME approval is required'
  }
  if ($Binding.workflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $Binding.workflowCommit -cne $env:GITHUB_SHA -or
      $Binding.workflowCommit -cne $env:STORE_REVIEWED_WORKFLOW_SHA -or $SourceHash -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Original reviewed ACME source archive is required'
  }
  if ($Binding.requestBase64 -cnotmatch '^[A-Za-z0-9+/=]{4,43692}$') { throw 'Original bounded ACME request bytes required' }
  $requestBytes = [Convert]::FromBase64String($Binding.requestBase64)
  $requestDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($requestBytes)).ToLowerInvariant()
  if ($requestBytes.Length -gt 32768 -or [Convert]::ToBase64String($requestBytes) -cne $Binding.requestBase64 -or
      $requestDigest -cne $approval.manifestSha256) { throw 'Original approved ACME request bytes changed' }
  $sha = '^[a-f0-9]{64}$'
  $uuid = '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
  $subscription = $env:AZURE_SUBSCRIPTION_ID
  if ($subscription -cnotmatch $uuid -or $env:AZURE_CLIENT_ID -cnotmatch $uuid -or
      $prepared.scope -cne 'store-preparation-inputs-only' -or $prepared.prepareRunId -cnotmatch '^[1-9][0-9]{0,15}$' -or
      $prepared.prepareAttempt -cne '1' -or $prepared.prepareRunId -ceq $approval.runId -or
      $registration.runId -cne $prepared.prepareRunId -or $registration.runAttempt -cne '1' -or
      $registration.resourceGroup -cne "tt-certops-$($prepared.prepareRunId)-1" -or
      $registration.resourceGroup -cne $prepared.resourceGroup -or
      $registration.subscriptionSha256 -cne (Get-CertOpsStoreHash $subscription) -or
      $registration.provisionClientSha256 -cne (Get-CertOpsStoreHash $env:AZURE_CLIENT_ID) -or
      $registration.cleanupClientSha256 -cnotmatch $sha -or $registration.cleanupClientSha256 -ceq $registration.provisionClientSha256) {
    throw 'Original registered ACME provisioning identity and scope are required'
  }
  if ($prepared.memberVmId -cnotmatch $uuid -or $ObservedVmId -cne $prepared.memberVmId -or
      $request.member.memberVmId -cne $prepared.memberVmId -or $prepared.preparationDigest -cnotmatch $sha -or
      $prepared.mediaSource -cnotmatch '^[a-f0-9]{40}$' -or $prepared.custodyDigest -cnotmatch $sha -or
      $request.member.preparationSha256 -cne $prepared.preparationDigest -or $RunName -cnotmatch '^run-[a-f0-9]{32}$') {
    throw 'Original ACME Windows member and preparation are required'
  }
  $expiry = [DateTimeOffset]::Parse($registration.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
  if ($expiry -le $Now -or $registration.expiresAt -cne $prepared.expiresAt -or
      $registration.expiresAt -cne $request.member.expiresAt) { throw 'Original ACME lease expired or changed' }
  $nodeArchive = 'e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f'
  $nodeExe = '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'
  $python = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'store-acme-python-runtime.json') | ConvertFrom-Json
  if ($request.runtime.node.archiveSha256 -cne $nodeArchive -or $request.runtime.node.executableSha256 -cne $nodeExe -or
      $request.runtime.python.archiveSha256 -cne $python.archiveSha256 -or
      $request.runtime.python.executableSha256 -cne $python.executableSha256) { throw 'Original approved ACME runtime pins differ' }
  $group = $registration.resourceGroup
  return [ordered]@{ SourceCommit = $Binding.workflowCommit; SourceArchiveSha256 = $SourceHash
    RequestSha256 = $approval.manifestSha256; RequestBase64 = $Binding.requestBase64
    PreparationSha256 = $prepared.preparationDigest; MediaSource = $prepared.mediaSource; CustodySha256 = $prepared.custodyDigest
    ReceiverRunId = $approval.runId; MemberVmId = $prepared.memberVmId
    MemberResourceId = "/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/windows-agent"
    ExpiresAt = $registration.expiresAt; RunName = $RunName }
}

function Get-StoreAcmeRuntimeGuestScript {
  $tokens = $null
  $errors = $null
  $stock = Join-Path $PSScriptRoot 'stage-store-calibration-member.ps1'
  $source = [Management.Automation.Language.Parser]::ParseFile($stock,[ref]$tokens,[ref]$errors)
  if ($errors.Count) { throw 'Reviewed Store bootstrap source cannot be parsed' }
  $names = @('Read-StoreInstance','Assert-StoreHash','Assert-StoreLease','Get-StoreBootstrapArchive')
  $definitions = @($source.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -cin $names
  },$false))
  if ($definitions.Count -ne $names.Count -or (Compare-Object $names @($definitions.Name) -CaseSensitive)) {
    throw 'Reviewed Store bootstrap functions differ'
  }
  $guest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'stage-store-acme-member-runtime.ps1')
  $marker = '# CERTOPS_REVIEWED_STORE_BOOTSTRAP_FUNCTIONS'
  if ([regex]::Matches($guest,[regex]::Escape($marker)).Count -ne 1) { throw 'Reviewed ACME bootstrap entry marker differs' }
  return $guest.Replace($marker, ($definitions.Extent.Text -join "`n"))
}

function Read-StoreAcmeRuntimeReadback($Response, $Command, $Runtime, [DateTimeOffset]$Now) {
  $stdout = @($Response.value | Where-Object { $_.code -ceq 'ComponentStatus/StdOut/succeeded' })
  if ($stdout.Count -ne 1 -or @($Response.value | Where-Object {
    $_.code -cne 'ComponentStatus/StdOut/succeeded' -and
    ($_.code -cne 'ComponentStatus/StdErr/succeeded' -or -not [string]::IsNullOrWhiteSpace($_.message))
  }).Count) { throw 'Successful original ACME member Run Command result required' }
  $messages = [string]$stdout[0].message
  $found = [regex]::Matches($messages,'(?m)^CERTOPS_STORE_ACME_RUNTIME=([a-zA-Z0-9+/=]{20,3320})\r?$')
  if ($found.Count -ne 1) { throw 'Original ACME member runtime attestation required' }
  $bytes = [Convert]::FromBase64String($found[0].Groups[1].Value)
  if ([Convert]::ToBase64String($bytes) -cne $found[0].Groups[1].Value) { throw 'ACME runtime attestation encoding differs' }
  $record = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
  $run = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration\' + $Command.RunName
  $expected = [ordered]@{ scope = 'store-acme-member-runtime-readback-v1'; sourceCommit = $Command.SourceCommit
    sourceArchiveSha256 = $Command.SourceArchiveSha256; requestSha256 = $Command.RequestSha256
    receiverRunId = $Command.ReceiverRunId; memberVmId = $Command.MemberVmId; memberResourceId = $Command.MemberResourceId
    expiresAt = $Command.ExpiresAt; runDirectory = $run }
  $detailNames = @('runtime','recipient')
  if ($Command['RetentionAdmissionBase64']) {
    $detailNames += 'bootstrapSha256'
    if ($record['bootstrapSha256'] -cnotmatch '^[a-f0-9]{64}$') { throw 'Original retained ACME bootstrap digest required' }
  }
  if ((Compare-Object @($expected.Keys) ($record.Keys | Where-Object { $_ -cnotin $detailNames }) -CaseSensitive) -or
      $Now -ge [DateTimeOffset]::Parse($Command.ExpiresAt,[Globalization.CultureInfo]::InvariantCulture)) {
    throw 'ACME member runtime attestation scope or lease differs'
  }
  foreach ($name in $expected.Keys) {
    if ($record[$name] -cne $expected[$name]) { throw "ACME member runtime attestation differs for $name" }
  }
  if ($record.runtime -isnot [Collections.IDictionary] -or (Compare-Object @('node','python') @($record.runtime.Keys) -CaseSensitive)) {
    throw 'Original ACME runtime readback required'
  }
  $paths = @{ node = "$run\tools\node-v24.22.3-win-x64\node.exe"; python = "$run\tools\python\python.exe" }
  foreach ($name in $paths.Keys) {
    $seen = $record.runtime[$name]
    if ($seen -isnot [Collections.IDictionary] -or
        (Compare-Object @('archiveSha256','executableSha256','path') @($seen.Keys) -CaseSensitive) -or
        $seen.path -cne $paths[$name] -or $seen.archiveSha256 -cne $Runtime[$name].archiveSha256 -or
        $seen.executableSha256 -cne $Runtime[$name].executableSha256) { throw 'Original ACME runtime bytes or path differ' }
  }
  $recipient = $record['recipient']
  if ($recipient -isnot [Collections.IDictionary] -or $recipient['possessionVerified'] -cne $true -or
      $recipient['roleAclSha256'] -cnotmatch '^[a-f0-9]{64}$' -or $recipient['identityAclSha256'] -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Original ACME AGE possession and ACL attestation required'
  }
  return $record
}
