#Requires -Version 7.5
$ErrorActionPreference='Stop'

function Get-Sha([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Assert-Equal($Actual,$Expected) {
  if ($Actual -cne $Expected) { throw "Expected $Expected; received $Actual" }
}
function Expect-Refusal([scriptblock]$Block,[string]$Message) {
  $errorText=$null
  try { $null=& $Block } catch { $errorText=$_.Exception.Message }
  if (!$errorText -or $errorText -notmatch $Message) { throw "Expected refusal $Message; received $errorText" }
}

$global:ReaderFixture=@{}
function global:az {
  $f=$global:ReaderFixture
  $f.calls.Add(($args[0..2] -join ' '))
  $global:LASTEXITCODE=0
  $result=$null
  switch -Regex ($args[0..2] -join ' ') {
    '^group show ' { $result=@{id=$f.group;location='swedencentral';tags=$f.tags;properties=@{provisioningState='Succeeded'}} ; break }
    '^vm show ' {
      $identity=if($f.identity){@{type=$f.identity;principalId=$f.principal}}else{$null}
      $result=@{id=$f.memberId;vmId=$f.vmId;tags=$f.tags;provisioningState='Succeeded';identity=$identity;
        networkProfile=@{networkInterfaces=@(@{id=$f.nicId})}}
      break
    }
    '^network nic show' {
      if ($args[($args.IndexOf('--ids')+1)] -ceq $f.endpointNic) {
        $result=@{id=$f.endpointNic;ipConfigurations=@(@{subnet=@{id=$f.subnetId};privateIPAddress=$f.liveEndpointAddress})}
      } else {
        $result=@{id=$f.nicId;virtualMachine=@{id=$f.memberId};ipConfigurations=@(@{subnet=@{id=$f.subnetId};
          privateIPAddress='10.64.0.5';privateIPAllocationMethod='Static'})}
      }
      break
    }
    '^network vnet show' {
      $result=@{id=$f.networkId;virtualNetworkPeerings=@()}
      break
    }
    '^network private-endpoint show' {
      $result=@{id=$f.endpointId;subnet=@{id=$f.subnetId};provisioningState='Succeeded';tags=$f.tags;
        networkInterfaces=@(@{id=$f.endpointNic});privateLinkServiceConnections=@(@{privateLinkServiceId=$f.storage;
          privateLinkServiceConnectionState=@{status='Approved'};groupIds=@('blob')})}
      break
    }
    '^storage account show' {
      $result=@{id=$f.storage;tags=$f.tags;publicNetworkAccess='Disabled';allowBlobPublicAccess=$false;
        allowSharedKeyAccess=$false;minimumTlsVersion='TLS1_2'}
      break
    }
    '^resource show ' { $result=@{id=$f.container;properties=@{publicAccess='None'}}; break }
    '^vm identity assign' {
      Assert-Equal $args[($args.IndexOf('--resource-group')+1)] 'tt-certops-44-1'
      Assert-Equal $args[($args.IndexOf('--name')+1)] 'windows-agent'
      $f.identity='SystemAssigned'
      $f.assigns++
      break
    }
    '^role assignment list' {
      if ($f.role) { $result=@(@{id=$f.roleId} + $f.properties) }
      elseif ($f.inherited) { $result=@(@{id='inherited'}) }
      else { $result=@() }
      break
    }
    '^rest --method get' {
      Assert-Equal $args[($args.IndexOf('--uri')+1)] ($f.uri)
      if ($f.role) {
        $result=@{id=$f.roleId;type='Microsoft.Authorization/roleAssignments';properties=$f.properties}
      } else {
        $global:LASTEXITCODE=3
        return ('ERROR: (' + $f.absenceCode + ') test fixture')
      }
      break
    }
    '^rest --method put' {
      Assert-Equal $args[($args.IndexOf('--uri')+1)] ($f.uri)
      $body=Get-Content -Raw -LiteralPath $args[($args.IndexOf('--body')+1)].Substring(1) | ConvertFrom-Json -AsHashtable
      Assert-Equal $body.properties.principalId $f.principal
      Assert-Equal $body.properties.roleDefinitionId $f.properties.roleDefinitionId
      $f.puts++
      $f.role=$true
      if ($f.uncertainPut) { $global:LASTEXITCODE=2; return 'ERROR: uncertain fixture response' }
      break
    }
    '^role assignment delete' {
      Assert-Equal $args[($args.IndexOf('--ids')+1)] $f.roleId
      $f.role=$false
      $f.deletes++
      break
    }
    default { throw 'Unexpected command in the synthetic IIS Reader harness' }
  }
  if ($null -ne $result) { ConvertTo-Json -InputObject $result -Depth 20 -Compress }
}

$scriptPath=Join-Path $PSScriptRoot 'Invoke-SignedIisMemberReader.ps1'
$guardPath=Join-Path (Split-Path -Parent $PSScriptRoot) 'store-calibration-file-guard.ps1'
$guardSha=Get-Sha ([IO.File]::ReadAllBytes($guardPath))
$root=[IO.Directory]::CreateTempSubdirectory('signed-iis-reader-tests-').FullName
function New-Fixture([string]$Name,[switch]$Expired) {
  $dir=Join-Path $root $Name
  $null=[IO.Directory]::CreateDirectory($dir)
  $sub='10000000-0000-4000-8000-000000000001'
  $principal='10000000-0000-4000-8000-000000000002'
  $assignment='10000000-0000-4000-8000-000000000003'
  $vmId='10000000-0000-4000-8000-000000000009'
  $group="/subscriptions/$sub/resourceGroups/tt-certops-44-1"
  $workflow='a'*40
  $created=[DateTimeOffset]::UtcNow.AddMinutes(-30)
  if ($Expired) { $created=$created.AddHours(-5) }
  $expiry=$created.AddHours(4).ToString('o')
  $storage="$group/providers/Microsoft.Storage/storageAccounts/ttstore0123456789abc"
  $container="$storage/blobServices/default/containers/store-media"
  $roleId="$container/providers/Microsoft.Authorization/roleAssignments/$assignment"
  $endpointId="$group/providers/Microsoft.Network/privateEndpoints/store-media-ingress"
  $plan=[ordered]@{scope='signed-iis-member-reader-plan-v1';subscriptionId=$sub;resourceGroupId=$group;workflowCommit=$workflow;
    receiverRunId='55';location='swedencentral';assignmentId=$assignment;createdAt=$created.ToString('o');expiresAt=$expiry;
    recipientReadbackSha256=('b'*64);receiverReadbackSha256=('d'*64);manifestSha256=('c'*64);
    memberVmIdSha256=(Get-Sha ([Text.Encoding]::UTF8.GetBytes($vmId)));memberEndpointSha256=('e'*64);fileGuardSha256=$guardSha;
    containerResourceId=$container;roleId=$roleId;endpointResourceId=$endpointId;endpointPrivateAddress='10.64.0.12'}
  $bytes=[Text.Encoding]::UTF8.GetBytes(($plan|ConvertTo-Json -Depth 6 -Compress))
  $planPath=Join-Path $dir 'plan.json'
  [IO.File]::WriteAllBytes($planPath,$bytes)
  $global:ReaderFixture=@{principal=$principal;group=$group;vmId=$vmId;memberId="$group/providers/Microsoft.Compute/virtualMachines/windows-agent";
    nicId="$group/providers/Microsoft.Network/networkInterfaces/windows-agent-nic";
    networkId="$group/providers/Microsoft.Network/virtualNetworks/qualification-private";endpointId=$endpointId;
    endpointNic="$group/providers/Microsoft.Network/networkInterfaces/store-media-ingress-nic";liveEndpointAddress='10.64.0.12';
    subnetId="$group/providers/Microsoft.Network/virtualNetworks/qualification-private/subnets/qualification";
    storage=$storage;container=$container;roleId=$roleId;uri=('https://management.azure.com'+$roleId+'?api-version=2022-04-01');
    tags=@{purpose='certops-adcs-qualification';candidateSha=$workflow;expiresAt=$expiry};identity=$null;assigns=0;puts=0;deletes=0;
    role=$false;inherited=$false;uncertainPut=$false;absenceCode='RoleAssignmentNotFound';calls=[Collections.Generic.List[string]]::new();
    properties=@{scope=$container;principalId=$principal;principalType='ServicePrincipal';
      roleDefinitionId="/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"}}
  return @{PlanPath=$planPath;PlanSha256=(Get-Sha $bytes);ReceiptDirectory=$dir}
}

try {
  $ok=New-Fixture 'valid'
  $verified=& $scriptPath -Operation Grant @ok | ConvertFrom-Json
  Assert-Equal $verified.scope 'signed-iis-member-reader-verified-v1'
  Assert-Equal $verified.directRoleCount 1
  Assert-Equal $global:ReaderFixture.assigns 1
  Assert-Equal $global:ReaderFixture.puts 1
  Expect-Refusal { & $scriptPath -Operation Grant @ok } 'grant is claimed'
  $closure=& $scriptPath -Operation Revoke @ok | ConvertFrom-Json
  Assert-Equal $closure.armCode 'RoleAssignmentNotFound'
  Assert-Equal $closure.directRoleCount 0
  Assert-Equal $global:ReaderFixture.deletes 1
  $null=& $scriptPath -Operation Revoke @ok
  Assert-Equal $global:ReaderFixture.deletes 1

  $inherited=New-Fixture 'inherited'
  $global:ReaderFixture.identity='SystemAssigned'
  $global:ReaderFixture.inherited=$true
  Expect-Refusal { & $scriptPath -Operation Grant @inherited } 'No direct or inherited'
  Assert-Equal $global:ReaderFixture.puts 0

  $wrong=New-Fixture 'wrong-identity'
  $global:ReaderFixture.identity='SystemAssigned, UserAssigned'
  Expect-Refusal { & $scriptPath -Operation Grant @wrong } 'unexpected managed identity'
  Assert-Equal $global:ReaderFixture.assigns 0
  Assert-Equal $global:ReaderFixture.puts 0

  $wrong404=New-Fixture 'wrong-absence'
  $global:ReaderFixture.identity='SystemAssigned'
  $global:ReaderFixture.absenceCode='ResourceNotFound'
  Expect-Refusal { & $scriptPath -Operation Grant @wrong404 } 'Reader absence is uncertain'
  Assert-Equal $global:ReaderFixture.puts 0

  $late=New-Fixture 'expired' -Expired
  Expect-Refusal { & $scriptPath -Operation Grant @late } 'less than 29 minutes'
  Assert-Equal $global:ReaderFixture.calls.Count 0
  $global:ReaderFixture.identity='SystemAssigned'
  $global:ReaderFixture.role=$true
  $lateClaim=@{scope='signed-iis-member-reader-claim-v1';planSha256=$late.PlanSha256;roleId=$global:ReaderFixture.roleId;
    assignmentId=$global:ReaderFixture.roleId.Split('/')[-1];receiverRunId='55';
    memberPrincipalSha256=(Get-Sha ([Text.Encoding]::UTF8.GetBytes($global:ReaderFixture.principal)))}
  $lateClaim | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $late.ReceiptDirectory 'member-reader-claim.json') -Encoding utf8NoBOM
  $lateClosure=& $scriptPath -Operation Revoke @late | ConvertFrom-Json
  Assert-Equal $lateClosure.armCode 'RoleAssignmentNotFound'
  Assert-Equal $global:ReaderFixture.deletes 1

  $lost=New-Fixture 'uncertain'
  $global:ReaderFixture.uncertainPut=$true
  Expect-Refusal { & $scriptPath -Operation Grant @lost } 'PUT was refused or uncertain'
  Assert-Equal $global:ReaderFixture.puts 1
  Assert-Equal $global:ReaderFixture.deletes 1
  Assert-Equal (Test-Path -LiteralPath (Join-Path $lost.ReceiptDirectory 'member-reader-revoked.json')) $true
  Assert-Equal (Test-Path -LiteralPath (Join-Path $lost.ReceiptDirectory 'member-reader-verified.json')) $false

  $scope=New-Fixture 'wrong-plan-bytes'
  Expect-Refusal { & $scriptPath -Operation Grant -PlanPath $scope.PlanPath -PlanSha256 ('e'*64) -ReceiptDirectory $scope.ReceiptDirectory } 'record differs'
  Assert-Equal $global:ReaderFixture.calls.Count 0
  $endpoint=New-Fixture 'changed-endpoint'
  $global:ReaderFixture.liveEndpointAddress='10.64.0.14'
  Expect-Refusal { & $scriptPath -Operation Grant @endpoint } 'endpoint address differs'
  Assert-Equal $global:ReaderFixture.assigns 0
  Assert-Equal $global:ReaderFixture.puts 0
  Write-Output '8 IIS Reader checks passed with a mock Azure CLI and the native Windows file guard.'
} finally {
  $exact=[IO.Path]::GetFullPath($root)
  $temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  if ($exact.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $exact) -like 'signed-iis-reader-tests-*') {
    Remove-Item -LiteralPath $exact -Recurse -Force
  }
}
