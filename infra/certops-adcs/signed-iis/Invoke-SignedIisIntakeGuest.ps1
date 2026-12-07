#Requires -Version 7.5
. (Join-Path $PSScriptRoot 'Invoke-SignedIisAgeGuest.ps1')

function Get-CertOpsSignedIisIntakeFiles([string]$CoreRoot) {
  $root=(Resolve-Path -LiteralPath $CoreRoot).Path
  $infra=Join-Path $root 'infra/certops-adcs'
  return [ordered]@{
    guest=(Join-Path $infra 'signed-iis/Run-SignedIisIntakeOnOriginalMember.ps1')
    transport=(Join-Path $infra 'arm-operation.ps1')
    payload=(Join-Path $infra 'signed-iis/Receive-SignedIisPrivateMedia.ps1')
    stage=(Join-Path $infra 'signed-iis/Stage-SignedIisZip.ps1')
    zipGuard=(Join-Path $infra 'signed-iis/Assert-SignedIisZipEntries.ps1')
    fileGuard=(Join-Path $infra 'store-calibration-file-guard.ps1')
    installedLifetime=(Join-Path $root 'scripts/signed-iis-installed-lifetime.cjs')
    rehearsal=(Join-Path $root 'scripts/rehearse-windows-boundaries.js')
    mediaPreflight=(Join-Path $root 'scripts/certops-adcs-store-media-preflight.js')
    controllerPins=(Join-Path $infra 'store-noiis-controller-pins.json')
  }
}

function Measure-CertOpsSignedIisIntakeToolkit([string]$CoreRoot,[string]$ReceiverWorkflowCommit) {
  $head=git -C $CoreRoot rev-parse HEAD
  if ($LASTEXITCODE -ne 0 -or $ReceiverWorkflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $head -cne $ReceiverWorkflowCommit) {
    throw 'Expected the reviewed IIS receiver workflow checkout'
  }
  $paths=Get-CertOpsSignedIisIntakeFiles $CoreRoot
  $record=[ordered]@{scope='signed-iis-private-intake-toolkit-v1';receiverWorkflowCommit=$ReceiverWorkflowCommit}
  foreach ($name in $paths.Keys) {
    $absolute=$paths[$name]
    $file=Get-Item -LiteralPath $absolute -Force
    $relative=[IO.Path]::GetRelativePath((Resolve-Path -LiteralPath $CoreRoot).Path,$absolute).Replace('\','/')
    $delta=git -C $CoreRoot diff --name-only HEAD -- $relative
    $exists=git -C $CoreRoot cat-file -t ("HEAD:" + $relative)
    if ($LASTEXITCODE -ne 0 -or $exists -cne 'blob' -or $delta -or $file.PSIsContainer -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -lt 2 -or $file.Length -gt 65536) {
      throw 'Reviewed IIS intake toolkit file differs'
    }
    $record[$name + 'Sha256']=(Get-FileHash -LiteralPath $absolute -Algorithm SHA256).Hash.ToLowerInvariant()
  }
  $record.pwshArchiveSha256='ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d'
  $record.pwshExeSha256='2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
  $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes(($record|ConvertTo-Json -Compress))
  return [pscustomobject]@{bytes=$bytes;sha256=(Get-CertOpsIisAgeDigest $bytes)}
}

function Invoke-CertOpsSignedIisIntakeGuest {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$CoreRoot,
    [Parameter(Mandatory)][string]$PlanPath,[Parameter(Mandatory)][string]$PlanSha256,
    [Parameter(Mandatory)][string]$ToolkitPath,[Parameter(Mandatory)][string]$ToolkitSha256,
    [Parameter(Mandatory)][scriptblock]$RefreshAuthentication
  )
  $ErrorActionPreference='Stop'
  $utf8=[Text.UTF8Encoding]::new($false,$true)
  $raw=Read-CertOpsIisPinnedBytes $PlanPath $PlanSha256 8192
  $kitBytes=Read-CertOpsIisPinnedBytes $ToolkitPath $ToolkitSha256 4096
  $plan=$utf8.GetString($raw) | ConvertFrom-Json -AsHashtable -DateKind String
  $kit=$utf8.GetString($kitBytes) | ConvertFrom-Json -AsHashtable -DateKind String
  $subscription=$plan.subscriptionId
  if ($kit.scope -cne 'signed-iis-private-intake-toolkit-v1' -or $plan.scope -cne 'signed-iis-private-intake-plan-v1' -or
      $plan.intakeToolkitSha256 -cne $ToolkitSha256 -or $kit.receiverWorkflowCommit -cne $plan.receiverWorkflowCommit -or
      $subscription -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
      $plan.resourceGroupId -cnotmatch ('^/subscriptions/' + $subscription + '/resourceGroups/tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$')) {
    throw 'The approved IIS intake plan and toolkit differ'
  }
  $expiry=[DateTimeOffset]::ParseExact($plan.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
  if ($expiry.Offset -ne [TimeSpan]::Zero -or $expiry -le [DateTimeOffset]::UtcNow.AddMinutes(4)) { throw 'The original IIS intake lease is too short' }
  $paths=Get-CertOpsSignedIisIntakeFiles $CoreRoot
  $files=@{}
  foreach ($name in @('payload','stage','zipGuard','fileGuard')) {
    $files[$name]=[Convert]::ToBase64String((Read-CertOpsIisPinnedBytes $paths[$name] $kit[$name+'Sha256'] 65536))
  }
  $guest=Read-CertOpsIisPinnedBytes $paths.guest $kit.guestSha256 65536
  $transport=Read-CertOpsIisPinnedBytes $paths.transport $kit.transportSha256 65536
  . ([scriptblock]::Create($utf8.GetString($transport)))

  $groupId=$plan.resourceGroupId
  $vmResource="$groupId/providers/Microsoft.Compute/virtualMachines/windows-agent"
  $group=(Invoke-CertOpsArmRequest ([uri]("https://management.azure.com"+$groupId+'?api-version=2021-04-01')) 'GET' '' $subscription $RefreshAuthentication).Content |
    ConvertFrom-Json -AsHashtable -DateKind String
  $vm=(Invoke-CertOpsArmRequest ([uri]("https://management.azure.com"+$vmResource+'?api-version=2024-07-01')) 'GET' '' $subscription $RefreshAuthentication).Content |
    ConvertFrom-Json -AsHashtable -DateKind String
  foreach ($resource in @($group,$vm)) {
    if ($resource.properties.provisioningState -cne 'Succeeded' -or $resource.tags.purpose -cne 'certops-adcs-qualification' -or
        $resource.tags.candidateSha -cne $plan.prepareWorkflowCommit -or $resource.tags.expiresAt -cne $plan.expiresAt) {
      throw 'The original owned IIS intake resources differ'
    }
  }
  if ($group.id -ine $groupId -or $vm.id -ine $vmResource -or $vm.identity.type -cne 'SystemAssigned' -or
      (Get-CertOpsIisAgeDigest ($utf8.GetBytes(([string]$vm.properties.vmId).ToLowerInvariant()))) -cne $plan.memberVmIdSha256 -or
      (Get-CertOpsIisAgeDigest ($utf8.GetBytes(([string]$vm.identity.principalId).ToLowerInvariant()))) -cne $plan.memberPrincipalSha256) {
    throw 'The original IIS member identity was not independently read back'
  }
  $seconds=[int][Math]::Min(600,[Math]::Floor(($expiry-[DateTimeOffset]::UtcNow).TotalSeconds))
  if ($seconds -lt 240) { throw 'The original IIS intake lease is too short before submission' }
  $payload=[Convert]::ToBase64String($utf8.GetBytes(($files|ConvertTo-Json -Compress)))
  $arguments=@("PlanBase64=$([Convert]::ToBase64String($raw))","PlanSha256=$PlanSha256",
    "ToolkitBase64=$([Convert]::ToBase64String($kitBytes))","ToolkitSha256=$ToolkitSha256","FilesBase64=$payload")
  $result=Invoke-CertOpsVmRunCommand -SubscriptionId $subscription -ResourceGroup ($groupId.Split('/')[-1]) -Machine windows-agent -Script ($utf8.GetString($guest)) -Parameters $arguments -RefreshAuthentication $RefreshAuthentication -TimeoutSeconds $seconds
  foreach ($field in @('status','provisioningState')) {
    $state=$result.PSObject.Properties[$field]
    if ($state -and $state.Value -cne 'Succeeded') { throw 'The original IIS guest intake did not complete' }
  }
  if (@($result.value | Where-Object {
      $_.code -match '/failed$' -or ($_.code -match '/StdErr/' -and ![string]::IsNullOrWhiteSpace($_.message))
    }).Count) { throw 'The original IIS guest intake reported an error' }
  $lines=@($result.value | ForEach-Object { [string]$_.message -split '\r?\n' } |
    Where-Object { $_ -cmatch '^CERTOPS_SIGNED_IIS_INTAKE=' })
  if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^CERTOPS_SIGNED_IIS_INTAKE=([A-Za-z0-9+/=]{20,2732})$') {
    throw 'Expected one bounded IIS guest intake receipt'
  }
  $bytes=[Convert]::FromBase64String($Matches[1])
  $receipt=$utf8.GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
  if ($receipt.scope -cne 'signed-iis-member-intake-readback-v1' -or $receipt.planSha256 -cne $PlanSha256 -or
      $receipt.receiverRunId -cne $plan.receiverRunId -or $receipt.manifestSha256 -cne $plan.manifestSha256 -or
      $receipt.ciphertextSha256 -cne $plan.ciphertextSha256 -or $receipt.qualificationPassed -ne $false -or
      $receipt.status -cnotin @('passed','failed') -or
      ($receipt.status -ceq 'passed' -and ($receipt.mediaVerified -ne $true -or $receipt.cleanupVerified -ne $true -or
        $receipt.serviceAbsentBefore -ne $true -or $receipt.serviceAbsentAfter -ne $true -or [DateTimeOffset]::UtcNow -ge $expiry -or
        $receipt.Contains('memberMachineSidSha256') -ne $plan.Contains('memberMachineSidSha256') -or
        ($plan.Contains('memberMachineSidSha256') -and ($receipt['memberMachineSidSha256'] -isnot [string] -or
          $receipt['memberMachineSidSha256'] -cne $plan['memberMachineSidSha256'])) -or
        ($plan.Contains('acceptanceRuntimeSha256') -and $receipt.acceptanceRuntimeSha256 -cne $plan.acceptanceRuntimeSha256)))) {
    throw 'The IIS intake receipt does not match the protected plan'
  }
  if ($plan.Contains('custodyReceiptBase64') -and $receipt.status -ceq 'passed') {
    $encoded=$receipt.liveStagedReadbackBase64
    if ($encoded -cnotmatch '^[A-Za-z0-9+/=]{4,1800}$' -or $receipt.liveStagedReadbackSha256 -cnotmatch '^[a-f0-9]{64}$') {
      throw 'Expected one bounded live IIS staged readback'
    }
    $readback=[Convert]::FromBase64String($encoded)
    if ([Convert]::ToBase64String($readback) -cne $encoded -or
        (Get-CertOpsIisAgeDigest $readback) -cne $receipt.liveStagedReadbackSha256) { throw 'Live IIS staged readback bytes differ' }
    $proof=$utf8.GetString($readback)|ConvertFrom-Json -AsHashtable
    if ($proof.scope -cne 'signed-iis-live-intake-staged-readback-v1' -or $proof.planSha256 -cne $PlanSha256 -or
        $proof.manifestSha256 -cne $plan.manifestSha256 -or $proof.memberVmIdSha256 -cne $plan.memberVmIdSha256 -or
        $proof['observerCollectorSha256'] -cne $plan['observerCollectorSha256'] -or
        $proof['observerCollectorPeSha256'] -cne $plan['observerCollectorPeSha256'] -or
        $proof.qualificationPassed -cne $false) { throw 'Live IIS staged readback binding differs' }
  }
  [pscustomobject]@{bytes=$bytes;sha256=(Get-CertOpsIisAgeDigest $bytes);status=$receipt.status}
}
