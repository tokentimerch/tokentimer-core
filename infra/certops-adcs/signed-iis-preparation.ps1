<#
Preparation-only IIS handoff under the existing protected AD CS lab and cleanup
identities. The retained artifact contains only the two sanitized guest receipts.
#>

function Get-CertOpsIisTextSha256([string]$Text) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}

function Assert-CertOpsIisPreparationWorkflow([string]$ResourceGroup) {
  $workflow = 'tokentimerch/tokentimer-core/.github/workflows/certops-enterprise-adcs-qualification.yml@refs/heads/main'
  $guid = '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
  if ($env:GITHUB_ACTIONS -cne 'true' -or $env:GITHUB_REPOSITORY -cne 'tokentimerch/tokentimer-core' -or
      $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_WORKFLOW_REF -cne $workflow -or
      $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $env:QUALIFICATION_SCOPE -cne 'signed-iis-prepare' -or
      $env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$' -or $env:GITHUB_RUN_ID -cnotmatch '^[1-9][0-9]*$' -or
      $env:GITHUB_RUN_ATTEMPT -cnotmatch '^[1-9][0-9]*$' -or
      $ResourceGroup -cne "tt-certops-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT" -or
      $env:AZURE_CLIENT_ID -cnotmatch $guid -or $env:AZURE_SUBSCRIPTION_ID -cnotmatch $guid) {
    throw 'Trusted signed IIS preparation and exact owned group required'
  }
}

function Get-CertOpsIisJanitorWorkflow {
  $base = 'https://api.github.com/repos/tokentimerch/tokentimer-core/actions/workflows/certops-adcs-lab-janitor.yml'
  $headers = @{Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
  $janitor = Invoke-RestMethod -Uri $base -Headers $headers -TimeoutSec 15 -MaximumRedirection 0
  if ($janitor.state -cne 'active' -or [string]$janitor.id -cnotmatch '^[1-9][0-9]*$' -or
      $janitor.path -cne '.github/workflows/certops-adcs-lab-janitor.yml') {
    throw 'Stock independent AD CS expiry janitor is unavailable'
  }
  $janitor
}

function Write-CertOpsIisJanitorProof([string]$ResourceGroup) {
  Assert-CertOpsIisPreparationWorkflow $ResourceGroup
  $subscription = az account show --only-show-errors --query id -o tsv
  if ($LASTEXITCODE -or $subscription -cne $env:AZURE_SUBSCRIPTION_ID) {
    throw 'Selected cleanup subscription differs from its protected Azure environment'
  }
  # The stock janitor itself owns this enumeration and eligibility predicate.
  & (Join-Path $PSScriptRoot 'remove-expired-labs.ps1') -WhatIf | Out-Null
  $janitor = Get-CertOpsIisJanitorWorkflow
  $runs = "https://api.github.com/repos/tokentimerch/tokentimer-core/actions/workflows/$($janitor.id)/runs?branch=main&event=schedule&status=completed&per_page=1"
  $history = Invoke-RestMethod -Uri $runs -Headers @{Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'} -TimeoutSec 15 -MaximumRedirection 0
  $run = @($history.workflow_runs)[0]
  if (!$run -or [string]$run.id -cnotmatch '^[1-9][0-9]*$' -or $run.workflow_id -ne $janitor.id -or
      $run.status -cne 'completed' -or $run.conclusion -cne 'success' -or $run.event -cne 'schedule' -or $run.head_branch -cne 'main' -or
      $run.repository.full_name -cne 'tokentimerch/tokentimer-core') {
    throw 'Stock expiry janitor has no successful latest completed main schedule'
  }
  $proof = [ordered]@{
    resourceGroup = $ResourceGroup
    candidateSha = $env:GITHUB_SHA
    runId = $env:GITHUB_RUN_ID
    attempt = $env:GITHUB_RUN_ATTEMPT
    subscriptionSha256 = Get-CertOpsIisTextSha256 $subscription
    cleanupClientSha256 = Get-CertOpsIisTextSha256 $env:AZURE_CLIENT_ID
    janitorWorkflowId = [string]$janitor.id
    janitorRunId = [string]$run.id
  } | ConvertTo-Json -Compress
  Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value @("proof=$proof","sha256=$(Get-CertOpsIisTextSha256 $proof)")
}

function Read-CertOpsIisJanitorProof([string]$ResourceGroup) {
  Assert-CertOpsIisPreparationWorkflow $ResourceGroup
  $raw = $env:IIS_JANITOR_PROOF
  $digest = $env:IIS_JANITOR_PROOF_SHA256
  if (!$raw -or $raw.Length -gt 4096 -or $digest -cnotmatch '^[a-f0-9]{64}$' -or
      (Get-CertOpsIisTextSha256 $raw) -cne $digest) {
    throw 'Exact protected independent IIS cleanup proof required'
  }
  $proof = $raw | ConvertFrom-Json -AsHashtable
  if ($proof.Count -ne 8 -or @($proof.Values | Where-Object { $_ -isnot [string] }).Count -or
      ($proof | ConvertTo-Json -Compress) -cne $raw -or
      $proof.resourceGroup -cne $ResourceGroup -or $proof.candidateSha -cne $env:GITHUB_SHA -or
      $proof.runId -cne $env:GITHUB_RUN_ID -or $proof.attempt -cne $env:GITHUB_RUN_ATTEMPT -or
      $proof.subscriptionSha256 -cne (Get-CertOpsIisTextSha256 $env:AZURE_SUBSCRIPTION_ID) -or
      $proof.cleanupClientSha256 -cnotmatch '^[a-f0-9]{64}$' -or
      $proof.cleanupClientSha256 -ceq (Get-CertOpsIisTextSha256 $env:AZURE_CLIENT_ID) -or
      $proof.janitorWorkflowId -cnotmatch '^[1-9][0-9]*$' -or $proof.janitorRunId -cnotmatch '^[1-9][0-9]*$') {
    throw 'IIS cleanup proof differs from the independently configured owner or subscription'
  }
  $proof
}

function Assert-CertOpsIisPreparationGroup([string]$ResourceGroup,[string]$Location,[string]$Created,[string]$Expires) {
  $raw = az group show --subscription $env:AZURE_SUBSCRIPTION_ID --name $ResourceGroup --only-show-errors -o json
  if ($LASTEXITCODE -or !$raw) { throw 'Could not reidentify the owned IIS preparation group' }
  $group = $raw | ConvertFrom-Json -DateKind String
  $groupId = "/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$ResourceGroup"
  $now = [DateTimeOffset]::UtcNow
  $start = [DateTimeOffset]::ParseExact($Created,'o',[Globalization.CultureInfo]::InvariantCulture)
  $end = [DateTimeOffset]::ParseExact($Expires,'o',[Globalization.CultureInfo]::InvariantCulture)
  if ($group.id -ine $groupId -or $group.name -cne $ResourceGroup -or $group.location -cne $Location -or
      $group.properties.provisioningState -cne 'Succeeded' -or $group.tags.purpose -cne 'certops-adcs-qualification' -or
      $group.tags.candidateSha -cne $env:GITHUB_SHA -or $group.tags.createdAt -cne $Created -or $group.tags.expiresAt -cne $Expires -or
      $start.Offset -ne [TimeSpan]::Zero -or $end.Offset -ne [TimeSpan]::Zero -or
      ($end - $start).TotalHours -notin @(4,8) -or $start -gt $now -or $end -le $now) {
    throw 'IIS preparation group, ownership or live stock expiry eligibility differs'
  }
}

function Write-CertOpsIisPreparationReceipt([string]$ResourceGroup,[string]$Location,[string]$Created,[string]$Expires,[object]$Origin) {
  $null = Read-CertOpsIisJanitorProof $ResourceGroup
  $cleanupBytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($env:IIS_JANITOR_PROOF)
  $receipt = [ordered]@{
    scope = 'signed-iis-preparation'
    resourceGroup = $ResourceGroup
    location = $Location
    candidateSha = $env:GITHUB_SHA
    runId = $env:GITHUB_RUN_ID
    attempt = $env:GITHUB_RUN_ATTEMPT
    createdAt = $Created
    expiresAt = $Expires
    cleanupProofSha256 = $env:IIS_JANITOR_PROOF_SHA256
    cleanupProofBase64 = [Convert]::ToBase64String($cleanupBytes)
    caReceiptBase64 = [Convert]::ToBase64String($Origin.caReceiptBytes)
    caReceiptSha256 = $Origin.caReceiptSha256
    memberReceiptBase64 = [Convert]::ToBase64String($Origin.memberReceiptBytes)
    memberReceiptSha256 = $Origin.memberReceiptSha256
  } | ConvertTo-Json -Compress
  $null = New-Item -ItemType Directory -Force 'qualification-results'
  $path = Join-Path (Resolve-Path 'qualification-results').Path 'signed-iis-preparation.json'
  $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($receipt)
  $file = [IO.File]::Open($path,'CreateNew','Write','None')
  try { $file.Write($bytes); $file.Flush($true) } finally { $file.Dispose() }
  Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "receipt_sha256=$(Get-CertOpsIisTextSha256 $receipt)"
}

function Write-CertOpsIisPreparationHandoff([string]$ResourceGroup) {
  $cleanup = Read-CertOpsIisJanitorProof $ResourceGroup
  $artifactId = $env:IIS_ORIGIN_ARTIFACT_ID
  $artifactDigest = $env:IIS_ORIGIN_ARTIFACT_DIGEST
  $receiptDigest = $env:IIS_ORIGIN_RECEIPT_SHA256
  $path = 'qualification-results/signed-iis-preparation.json'
  if ($artifactId -cnotmatch '^[1-9][0-9]*$' -or $artifactDigest -cnotmatch '^[a-f0-9]{64}$' -or
      $receiptDigest -cnotmatch '^[a-f0-9]{64}$') { throw 'Exact published IIS preparation artifact required for handoff' }
  $item = Get-Item -LiteralPath $path
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $item.Length -lt 1 -or $item.Length -gt 16384) {
    throw 'IIS preparation receipt changed before handoff'
  }
  $bytes = [IO.File]::ReadAllBytes($item.FullName)
  if ($bytes.Length -ne $item.Length -or
      [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $receiptDigest) {
    throw 'IIS preparation receipt changed before handoff'
  }
  $receipt = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
  $cleanupBase64 = [Convert]::ToBase64String([Text.UTF8Encoding]::new($false,$true).GetBytes($env:IIS_JANITOR_PROOF))
  if ($receipt.scope -cne 'signed-iis-preparation' -or $receipt.resourceGroup -cne $ResourceGroup -or
      $receipt.candidateSha -cne $env:GITHUB_SHA -or $receipt.runId -cne $env:GITHUB_RUN_ID -or $receipt.attempt -cne $env:GITHUB_RUN_ATTEMPT -or
      $receipt.cleanupProofSha256 -cne $env:IIS_JANITOR_PROOF_SHA256 -or $receipt.cleanupProofBase64 -cne $cleanupBase64 -or
      [string](Get-CertOpsIisJanitorWorkflow).id -cne $cleanup.janitorWorkflowId) {
    throw 'IIS preparation handoff no longer names the original protected lease or janitor'
  }
  Assert-CertOpsIisPreparationGroup $ResourceGroup $receipt.location $receipt.createdAt $receipt.expiresAt
  Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "handoff=${receiptDigest}:${artifactId}:${artifactDigest}"
}
