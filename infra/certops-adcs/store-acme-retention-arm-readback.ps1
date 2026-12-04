function Read-AcmeRetentionArmPeer($Response) {
  $stdout = @($Response.value | Where-Object { $_.code -ceq 'ComponentStatus/StdOut/succeeded' })
  if ($stdout.Count -ne 1 -or @($Response.value | Where-Object {
    $_.code -cne 'ComponentStatus/StdOut/succeeded' -and
    ($_.code -cne 'ComponentStatus/StdErr/succeeded' -or -not [string]::IsNullOrWhiteSpace($_.message))
  }).Count) { throw 'Original ACME retention peer Run Command did not succeed' }
  $matches = [regex]::Matches([string]$stdout[0].message,'(?m)^CERTOPS_ACME_RETENTION_PEER=([a-zA-Z0-9+/=]{20,2048})\r?$')
  if ($matches.Count -ne 1) { throw 'Original ACME retention peer ARM readback required' }
  $encoded = $matches[0].Groups[1].Value
  $bytes = [Convert]::FromBase64String($encoded)
  if ([Convert]::ToBase64String($bytes) -cne $encoded) { throw 'Original ACME retention peer encoding differs' }
  return [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
}

function Invoke-AcmeRetentionArmReadbacks($Binding, [string]$Subscription, [string]$ObservedMember, [scriptblock]$RefreshAuthentication) {
  $registration = $Binding.registration
  $group = $registration.resourceGroup
  $controllerId = Read-CertOpsOwnedLabVmId -Machine control-plane -ResourceGroup $group `
    -CandidateSha $registration.workflowCommit -ExpiresAt $registration.expiresAt
  $tool = Join-Path $PSScriptRoot 'store-acme-retention-arm-readback.cjs'
  $planInputs = [ordered]@{preflight=$Binding;subscriptionId=$Subscription;observedMemberVmId=$ObservedMember;observedControllerVmId=$controllerId}
  $result = @(($planInputs | ConvertTo-Json -Depth 10 -Compress) | node $tool --plan)
  if ($LASTEXITCODE -ne 0 -or $result.Count -ne 1) { throw 'Original same-lease ACME custody ARM plan required' }
  $plan = $result[0] | ConvertFrom-Json -AsHashtable
  if ($plan.nonce -cnotmatch '^[a-f0-9]{64}$' -or $plan.bindingBase64 -cnotmatch '^[A-Za-z0-9+/=]{4,4096}$') {
    throw 'Original bounded ACME custody challenge required'
  }
  $parameters = @("binding=$($plan.bindingBase64)","nonce=$($plan.nonce)")
  $roles = [ordered]@{'control-plane'='read-store-acme-retention-controller.sh';'windows-agent'='read-store-acme-retention-member.ps1'}
  $readbacks = @{}
  foreach ($name in $roles.Keys) {
    try {
      $script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot $roles[$name]))
      $response = Invoke-CertOpsVmRunCommand -SubscriptionId $Subscription -ResourceGroup $group -Machine $name `
        -Script $script -Parameters $parameters -TimeoutSeconds 60 -RefreshAuthentication $RefreshAuthentication
    } catch {
      if ($_.Exception.Data['CertOpsArmHttpStatus'] -eq 403) {
        throw "The original provisioner was refused Microsoft.Compute/virtualMachines/runCommand/action on $name"
      }
      throw
    }
    $readbacks[$name] = Read-AcmeRetentionArmPeer $response
  }
  if ((Read-CertOpsStoreMemberVmId -Registration $registration) -cne $ObservedMember -or
      (Read-CertOpsOwnedLabVmId -Machine control-plane -ResourceGroup $group -CandidateSha $registration.workflowCommit `
        -ExpiresAt $registration.expiresAt) -cne $controllerId) { throw 'An original ACME custody VM changed after readback' }
  $admission = [ordered]@{preflight=$Binding;subscriptionId=$Subscription;controller=$readbacks['control-plane']
    member=$readbacks['windows-agent'];nonce=$plan.nonce;expectedOrigin=$plan.expectedOrigin}
  $json = $admission | ConvertTo-Json -Depth 10 -Compress
  $verified = @($json | node $tool --verify)
  if ($LASTEXITCODE -ne 0 -or $verified.Count -ne 1 -or $verified[0] -cne 'ACME_RETENTION_ARM_PEERS_VERIFIED') {
    throw 'Original ACME retention ARM peers did not verify'
  }
  return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}
