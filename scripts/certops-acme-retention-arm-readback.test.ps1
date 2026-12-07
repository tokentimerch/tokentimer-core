$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../infra/certops-adcs/store-acme-retention-arm-readback.ps1')
$test = [Console]::In.ReadToEnd() | ConvertFrom-Json -AsHashtable -DateKind String
$script:calls = [Collections.Generic.List[string]]::new()

function Read-CertOpsOwnedLabVmId([string]$Machine,[string]$ResourceGroup,[string]$CandidateSha,[string]$ExpiresAt) {
  if ($Machine -cne 'control-plane' -or $ResourceGroup -cne $test.binding.registration.resourceGroup -or
      $CandidateSha -cne $test.binding.registration.workflowCommit -or $ExpiresAt -cne $test.binding.registration.expiresAt) {
    throw 'Control-plane lookup escaped the stock protected scope'
  }
  return $test.controller.vmId
}
function Read-CertOpsStoreMemberVmId($Registration) {
  if ($Registration.resourceGroup -cne $test.binding.registration.resourceGroup) { throw 'Member lookup escaped the protected scope' }
  return $test.member.vmId
}
function Invoke-CertOpsVmRunCommand([string]$SubscriptionId,[string]$ResourceGroup,[string]$Machine,[string]$Script,
    [string[]]$Parameters,[int]$TimeoutSeconds,[scriptblock]$RefreshAuthentication) {
  if ($SubscriptionId -cne $test.subscriptionId -or $ResourceGroup -cne $test.binding.registration.resourceGroup -or
      $TimeoutSeconds -ne 60 -or $Parameters.Count -ne 2 -or $Parameters[1] -cnotmatch '^nonce=[a-f0-9]{64}$' -or
      $Script -notmatch 'CERTOPS_ACME_RETENTION_PEER=') { throw 'Unexpected ARM read scope or payload' }
  $script:calls.Add($Machine)
  if ($test.scenario -ceq 'denied') {
    $errorRecord = [InvalidOperationException]::new('Denied in fixture')
    $errorRecord.Data['CertOpsArmHttpStatus'] = 403
    throw $errorRecord
  }
  $peer = if ($Machine -ceq 'control-plane') { $test.controller } else { $test.member }
  $peer.nonce = if ($test.scenario -ceq 'stale' -and $Machine -ceq 'windows-agent') { '0' * 64 } else { $Parameters[1].Substring(6) }
  $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($peer | ConvertTo-Json -Depth 4 -Compress)))
  if ($test.scenario -ceq 'pass-linux' -and $Machine -ceq 'control-plane') {
    return [pscustomobject]@{value=@([pscustomobject]@{code='ProvisioningState/succeeded'; message="Enable succeeded: `n[stdout]`nCERTOPS_ACME_RETENTION_PEER=$encoded`n[stderr]`n"})}
  }
  return [pscustomobject]@{value=@([pscustomobject]@{code='ComponentStatus/StdOut/succeeded'; message="CERTOPS_ACME_RETENTION_PEER=$encoded"})}
}

function Run-ReadFixture {
  Invoke-AcmeRetentionArmReadbacks $test.binding $test.subscriptionId $test.member.vmId {}
}
if ($test.scenario -cin @('pass','pass-linux')) {
  $receipt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Run-ReadFixture))) | ConvertFrom-Json -AsHashtable
  if ($receipt.nonce -cnotmatch '^[a-f0-9]{64}$' -or $receipt.controller.nonce -cne $receipt.nonce -or
      $receipt.member.nonce -cne $receipt.nonce) { throw 'Exact nonce was lost between ARM and membership readbacks' }
} else {
  $message = if ($test.scenario -ceq 'denied') { 'runCommand/action on control-plane' } else { 'ARM peers did not verify' }
  try {
    $null = Run-ReadFixture
    throw 'Unexpected readiness acceptance'
  } catch {
    if ($_.Exception.Message -notlike "*$message*") { throw }
  }
}
$expected = if ($test.scenario -ceq 'denied') { 'control-plane' } else { 'control-plane,windows-agent' }
if (($script:calls -join ',') -cne $expected) { throw 'Unexpected ARM peer read order' }
'ACME_RETENTION_ARM_PEER_TEST_PASSED'
