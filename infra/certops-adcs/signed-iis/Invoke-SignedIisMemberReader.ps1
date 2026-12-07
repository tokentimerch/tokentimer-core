#Requires -Version 7.5
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Grant','Revoke',IgnoreCase=$false)][string]$Operation,
  [Parameter(Mandatory)][string]$PlanPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PlanSha256,
  [Parameter(Mandatory)][string]$ReceiptDirectory
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

function Get-IisReaderSha([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Read-IisReaderFile([string]$Path,[string]$Digest) {
  $item=Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $item.Length -lt 2 -or $item.Length -gt 8192) { throw 'Exact bounded IIS Reader record required' }
  $bytes=[IO.File]::ReadAllBytes($item.FullName)
  if ($bytes.Length -ne $item.Length -or ($Digest -and (Get-IisReaderSha $bytes) -cne $Digest)) {
    throw 'The original IIS Reader record differs'
  }
  return [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -DateKind String
}
function Write-IisReaderRecord([string]$Name,$Value) {
  $bytes=[Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Depth 8 -Compress))
  $file=[IO.File]::Open((Join-Path $directory $Name),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try { $file.Write($bytes); $file.Flush($true) } finally { $file.Dispose() }
  return (Get-IisReaderSha $bytes)
}

$uuid='^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$'
$sha256='^[a-f0-9]{64}$'
$plan=Read-IisReaderFile $PlanPath $PlanSha256
$subscription=$plan.subscriptionId
$group=[regex]::Match($plan.resourceGroupId,('^/subscriptions/' + [regex]::Escape($subscription) +
  '/resourceGroups/(tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15})$'),[Text.RegularExpressions.RegexOptions]::IgnoreCase)
if ($plan.scope -cne 'signed-iis-member-reader-plan-v1' -or $subscription -cnotmatch $uuid -or !$group.Success -or
    $plan.workflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $plan.location -cnotmatch '^[a-z0-9]+$' -or
    $plan.receiverRunId -cnotmatch '^[1-9][0-9]{0,15}$' -or $plan.assignmentId -cnotmatch $uuid -or
    $plan.memberVmIdSha256 -cnotmatch $sha256 -or $plan.manifestSha256 -cnotmatch $sha256 -or
    $plan.receiverReadbackSha256 -cnotmatch $sha256 -or $plan.memberEndpointSha256 -cnotmatch $sha256 -or
    $plan.fileGuardSha256 -cnotmatch $sha256) {
  throw 'Unexpected IIS member Reader admission'
}
$groupName=$group.Groups[1].Value
$groupId=$plan.resourceGroupId
$container=$plan.containerResourceId
$endpointId="$groupId/providers/Microsoft.Network/privateEndpoints/store-media-ingress"
if ($container -inotmatch ('^' + [regex]::Escape($groupId) +
    '/providers/Microsoft\.Storage/storageAccounts/ttstore[a-z0-9]{13}/blobServices/default/containers/store-media$') -or
    $plan.endpointResourceId -ine $endpointId -or
    $plan.endpointPrivateAddress -cnotmatch '^10\.64\.0\.(?:[7-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $plan.roleId -cne ($container + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.assignmentId)) {
  throw 'The approved IIS Reader must be scoped to store-media in the original group'
}
$roleId=$plan.roleId
$created=[DateTimeOffset]::ParseExact($plan.createdAt,'o',[Globalization.CultureInfo]::InvariantCulture)
$expiry=[DateTimeOffset]::ParseExact($plan.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
if ($created.Offset -ne [TimeSpan]::Zero -or $expiry.Offset -ne [TimeSpan]::Zero -or
    ($expiry-$created).TotalHours -notin @(4,8) -or [DateTimeOffset]::UtcNow -lt $created) { throw 'Invalid original IIS lease' }
$dirItem=Get-Item -LiteralPath $ReceiptDirectory -Force
if (!$dirItem.PSIsContainer -or ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw 'The original IIS Reader evidence directory is required'
}
$directory=$dirItem.FullName
$claimFile=Join-Path $directory 'member-reader-claim.json'
$roleUri='https://management.azure.com' + $roleId + '?api-version=2022-04-01'
$roleDefinition="/subscriptions/$subscription/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"

function Invoke-IisReaderAz([string[]]$Arguments) {
  $result=az @Arguments --subscription $subscription --only-show-errors 2>&1
  return @{exitCode=$LASTEXITCODE;text=($result -join [Environment]::NewLine)}
}
function Read-IisReaderAz([string[]]$Arguments) {
  $result=Invoke-IisReaderAz ($Arguments + @('-o','json'))
  if ($result.exitCode -ne 0) { throw 'An original IIS Reader ARM resource could not be read' }
  return $result.text | ConvertFrom-Json -AsHashtable -DateKind String
}
function Assert-IisGrantWindow {
  if ([DateTimeOffset]::UtcNow.AddMinutes(29) -ge $expiry) { throw 'The original IIS Reader lease has less than 29 minutes' }
}

function Read-IisReaderMember([switch]$ForGrant) {
  $resourceGroup=Read-IisReaderAz @('group','show','--name',$groupName)
  $tags=$resourceGroup.tags
  if ($resourceGroup.id -ine $groupId -or $resourceGroup.location -cne $plan.location -or
      $resourceGroup.properties.provisioningState -cne 'Succeeded' -or $tags.purpose -cne 'certops-adcs-qualification' -or
      $tags.candidateSha -cne $plan.workflowCommit -or $tags.expiresAt -cne $plan.expiresAt) {
    throw 'Original owned IIS group differs'
  }
  $base="$groupId/providers/"
  $memberId=$base + 'Microsoft.Compute/virtualMachines/windows-agent'
  $nicId=$base + 'Microsoft.Network/networkInterfaces/windows-agent-nic'
  $networkId=$base + 'Microsoft.Network/virtualNetworks/qualification-private'
  $subnetId=$networkId + '/subnets/qualification'
  $member=Read-IisReaderAz @('vm','show','--ids',$memberId)
  if ($member.id -ine $memberId -or $member.provisioningState -cne 'Succeeded' -or
      $member.tags.candidateSha -cne $plan.workflowCommit -or $member.tags.expiresAt -cne $plan.expiresAt -or
      $member.vmId -cnotmatch $uuid -or
      (Get-IisReaderSha ([Text.Encoding]::UTF8.GetBytes($member.vmId.ToLowerInvariant()))) -cne $plan.memberVmIdSha256) {
    throw 'The IIS Reader member is outside the original private lease'
  }
  $identity=$member['identity']
  if ($identity -and ($identity.type -cne 'SystemAssigned' -or $identity.principalId -cnotmatch $uuid -or
      ($identity['userAssignedIdentities'] -and $identity.userAssignedIdentities.Count -ne 0))) {
    throw 'The member has an unexpected managed identity'
  }
  # Reader revocation can proceed on the original VM/role even if the
  # data-plane path itself is no longer available.
  if (!$ForGrant) { return $identity }
  $nic=Read-IisReaderAz @('network','nic','show','--ids',$nicId)
  if (
      $member.networkProfile.networkInterfaces.Count -ne 1 -or $member.networkProfile.networkInterfaces[0].id -ine $nicId -or
      $nic.id -ine $nicId -or $nic.virtualMachine.id -ine $memberId -or $nic.ipConfigurations.Count -ne 1 -or
      $nic.ipConfigurations[0].subnet.id -ine $subnetId -or $nic.ipConfigurations[0].privateIPAddress -cne '10.64.0.5' -or
      $nic.ipConfigurations[0].privateIPAllocationMethod -cne 'Static' -or $nic.ipConfigurations[0]['publicIPAddress'] -or
      $nic.ipConfigurations[0]['loadBalancerInboundNatRules'] -or $nic.ipConfigurations[0]['loadBalancerBackendAddressPools']) {
    throw 'The IIS Reader member is outside the original private lease'
  }
  $storageId=$container.Split('/blobServices/')[0]
  $storage=Read-IisReaderAz @('storage','account','show','--ids',$storageId)
  $target=Read-IisReaderAz @('resource','show','--ids',$container,'--api-version','2023-05-01')
  if ($storage.id -ine $storageId -or $storage.tags.candidateSha -cne $plan.workflowCommit -or
      $storage.tags.expiresAt -cne $plan.expiresAt -or $storage.publicNetworkAccess -cne 'Disabled' -or
      $storage.allowBlobPublicAccess -ne $false -or $storage.allowSharedKeyAccess -ne $false -or $storage.minimumTlsVersion -cne 'TLS1_2' -or
      $target.id -ine $container -or $target.properties['publicAccess'] -notin @($null,'None')) {
    throw 'The original IIS Reader container is not private and Entra-only'
  }
  $network=Read-IisReaderAz @('network','vnet','show','--ids',$networkId)
  $endpoint=Read-IisReaderAz @('network','private-endpoint','show','--ids',$endpointId)
  $links=$endpoint.privateLinkServiceConnections
  $manual=$endpoint['manualPrivateLinkServiceConnections']
  $prefix=$base + 'Microsoft.Network/networkInterfaces/'
  if ($network.id -ine $networkId -or $network.virtualNetworkPeerings.Count -ne 0 -or $endpoint.id -ine $endpointId -or
      $endpoint.subnet.id -ine $subnetId -or $endpoint.provisioningState -cne 'Succeeded' -or
      $endpoint.tags.candidateSha -cne $plan.workflowCommit -or $endpoint.tags.expiresAt -cne $plan.expiresAt -or
      $links.Count -ne 1 -or $links[0].privateLinkServiceConnectionState.status -cne 'Approved' -or
      $links[0].privateLinkServiceId -ine $storageId -or $links[0].groupIds.Count -ne 1 -or $links[0].groupIds[0] -cne 'blob' -or
      ($null -ne $manual -and $manual.Count -ne 0) -or $endpoint.networkInterfaces.Count -ne 1 -or
      $endpoint.networkInterfaces[0].id -inotmatch ('^' + [regex]::Escape($prefix) + '[a-z0-9][a-z0-9_.-]{0,79}$')) {
    throw 'The original IIS Reader private link differs'
  }
  $endpointNicId=$endpoint.networkInterfaces[0].id
  $endpointNic=Read-IisReaderAz @('network','nic','show','--ids',$endpointNicId)
  if ($endpointNic.id -ine $endpointNicId -or $endpointNic.ipConfigurations.Count -ne 1 -or
      $endpointNic.ipConfigurations[0].subnet.id -ine $subnetId -or $endpointNic.ipConfigurations[0]['publicIPAddress'] -or
      $endpointNic.ipConfigurations[0].privateIPAddress -cne $plan.endpointPrivateAddress) {
    throw 'The original IIS Reader endpoint address differs'
  }
  return $identity
}

function Read-IisEffectiveReaders([string]$Principal) {
  Read-IisReaderAz @('role','assignment','list','--assignee-object-id',$Principal,'--scope',$container,
    '--include-inherited','--fill-principal-name','false')
}
function Assert-IisExactReader($Row,[string]$Principal) {
  if ($Row.scope -ine $container -or $Row.principalId -ine $Principal -or $Row.principalType -cne 'ServicePrincipal' -or
      $Row.roleDefinitionId -ine $roleDefinition -or $Row['condition'] -or $Row['conditionVersion']) {
    throw 'The existing IIS Reader role differs. Preserve it for review.'
  }
}
function Read-IisDirectReader([string]$Principal) {
  $result=Invoke-IisReaderAz @('rest','--method','get','--uri',$roleUri,'-o','json')
  if ($result.exitCode -ne 0) {
    if ($result.text -notmatch '(?m)(?:^|\s|\()RoleAssignmentNotFound(?:\)|:|\s|$)') {
      throw 'The exact IIS Reader absence is uncertain'
    }
    return $null
  }
  $row=$result.text | ConvertFrom-Json -AsHashtable -DateKind String
  if ($row.id -ine $roleId -or $row.type -ine 'Microsoft.Authorization/roleAssignments') {
    throw 'The existing IIS Reader assignment ID differs'
  }
  Assert-IisExactReader $row.properties $Principal
  return $row
}

function Remove-IisClaimedReader([string]$Principal,[string]$PrincipalSha256) {
  if (Read-IisDirectReader $Principal) {
    $delete=Invoke-IisReaderAz @('role','assignment','delete','--ids',$roleId,'-o','none')
    if ($delete.exitCode -ne 0) { throw 'Original IIS Reader revoke uncertain' }
  }
  if ((Read-IisDirectReader $Principal) -or @(Read-IisEffectiveReaders $Principal).Count -ne 0) {
    throw 'Independent ARM GET or effective role list did not prove original IIS Reader absence'
  }
  $receipt=[ordered]@{scope='signed-iis-member-reader-revoked-v1';planSha256=$PlanSha256;roleId=$roleId;assignmentId=$plan.assignmentId;
    receiverRunId=$plan.receiverRunId;memberPrincipalSha256=$PrincipalSha256;armCode='RoleAssignmentNotFound';directRoleCount=0;
    inheritedRoleCount=0;verifiedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
  $proofPath=Join-Path $directory 'member-reader-revoked.json'
  if (!(Test-Path -LiteralPath $proofPath)) { $null=Write-IisReaderRecord 'member-reader-revoked.json' $receipt }
  return $receipt
}

if ($Operation -ceq 'Grant') {
  Assert-IisGrantWindow
  if (Test-Path -LiteralPath $claimFile) { throw 'The original IIS Reader grant is claimed. Reconcile it before planning new access.' }
  $guardPath=Join-Path (Split-Path -Parent $PSScriptRoot) 'store-calibration-file-guard.ps1'
  $guard=[IO.File]::ReadAllBytes($guardPath)
  if ($guard.Length -gt 32768 -or (Get-IisReaderSha $guard) -cne $plan.fileGuardSha256) { throw 'Reviewed IIS Reader file guard differs' }
  . ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($guard)))
  $identity=Read-IisReaderMember -ForGrant
  $identityCreated=$null -eq $identity
  if ($identityCreated) {
    Assert-IisGrantWindow
    $assign=Invoke-IisReaderAz @('vm','identity','assign','--resource-group',$groupName,'--name','windows-agent','-o','none')
    if ($assign.exitCode -ne 0) { throw 'Original IIS member identity assignment did not complete' }
    $identity=Read-IisReaderMember -ForGrant
  }
  if ($null -eq $identity) { throw 'Original IIS SystemAssigned identity was not independently read' }
  $principal=$identity.principalId.ToLowerInvariant()
  $principalSha=Get-IisReaderSha ([Text.Encoding]::UTF8.GetBytes($principal))
  if (@(Read-IisEffectiveReaders $principal).Count -ne 0 -or (Read-IisDirectReader $principal)) {
    throw 'No direct or inherited IIS member role may exist before the exact grant'
  }
  Assert-IisGrantWindow
  $claim=[ordered]@{scope='signed-iis-member-reader-claim-v1';planSha256=$PlanSha256;receiverRunId=$plan.receiverRunId;
    assignmentId=$plan.assignmentId;roleId=$roleId;memberPrincipalSha256=$principalSha;createdUtc=[DateTimeOffset]::UtcNow.ToString('o')}
  $claimSha=Write-IisReaderRecord 'member-reader-claim.json' $claim
  $body=@{properties=@{principalId=$principal;principalType='ServicePrincipal';roleDefinitionId=$roleDefinition}}
  $bodySha=Write-IisReaderRecord 'member-reader-body.json' $body
  $bodyPath=Join-Path $directory 'member-reader-body.json'
  try {
    $held=Open-VerifiedStoreCalibrationFile $bodyPath $bodySha 8192
    try {
      Assert-IisGrantWindow
      $put=Invoke-IisReaderAz @('rest','--method','put','--uri',$roleUri,'--body',('@' + $bodyPath),'-o','none')
      if ($put.exitCode -ne 0) { throw 'The one IIS Reader PUT was refused or uncertain' }
    } finally { $held.Dispose() }
    if (!(Read-IisDirectReader $principal)) { throw 'The exact Reader was not returned by independent ARM GET' }
    for ($pass=0;$pass -lt 6;$pass++) {
      $roles=@(Read-IisEffectiveReaders $principal)
      if ($roles.Count -ne 0 -or $pass -eq 5) { break }
      Start-Sleep -Seconds 2
    }
    if ($roles.Count -ne 1 -or $roles[0].id -ine $roleId) { throw 'Expected exactly one direct IIS Reader with no inherited role' }
    Assert-IisExactReader $roles[0] $principal
    if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'The original IIS lease expired before Reader proof' }
  } catch {
    $grantFailure=$_
    try { $null=Remove-IisClaimedReader $principal $principalSha }
    catch { throw 'IIS Reader grant failed and its exact removal is uncertain. Reconcile the original claim.' }
    throw $grantFailure
  }
  $receipt=[ordered]@{scope='signed-iis-member-reader-verified-v1';planSha256=$PlanSha256;claimSha256=$claimSha;roleId=$roleId;
    assignmentId=$plan.assignmentId;receiverRunId=$plan.receiverRunId;memberVmIdSha256=$plan.memberVmIdSha256;
    memberPrincipalSha256=$principalSha;identityCreated=$identityCreated;directRoleCount=1;inheritedRoleCount=0;
    expiresAt=$plan.expiresAt;verifiedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
  $null=Write-IisReaderRecord 'member-reader-verified.json' $receipt
  $receipt | ConvertTo-Json -Compress
  return
}

$claim=Read-IisReaderFile $claimFile ''
if ($claim.scope -cne 'signed-iis-member-reader-claim-v1' -or $claim.planSha256 -cne $PlanSha256 -or
    $claim.roleId -cne $roleId -or $claim.assignmentId -cne $plan.assignmentId -or $claim.receiverRunId -cne $plan.receiverRunId) {
  throw 'IIS cleanup requires the original exact Reader claim'
}
$identity=Read-IisReaderMember
if ($null -eq $identity) { throw 'IIS Reader cleanup cannot verify the original system identity' }
$principal=$identity.principalId.ToLowerInvariant()
$principalSha=Get-IisReaderSha ([Text.Encoding]::UTF8.GetBytes($principal))
if ($principalSha -cne $claim.memberPrincipalSha256) { throw 'The original Reader principal was replaced' }
Remove-IisClaimedReader $principal $principalSha | ConvertTo-Json -Compress
