#Requires -Version 7.5
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-IisAz([string[]]$Arguments) {
    $out = az @Arguments --subscription $plan.subscriptionId --only-show-errors 2>&1
    return @{exitCode=$LASTEXITCODE; text=($out -join [Environment]::NewLine)}
}

function Read-IisAz([string[]]$Arguments) {
    $response=Invoke-IisAz ($Arguments + @('-o','json'))
    if ($response.exitCode -ne 0) { throw 'An original IIS ARM resource could not be read' }
    return $response.text | ConvertFrom-Json -AsHashtable -DateKind String
}

function Read-IisEndpoint([string]$EndpointId) {
    $endpoint=Read-IisAz @('network','private-endpoint','show','--ids',$EndpointId)
    $nicPrefix=$plan.resourceGroupId + '/providers/Microsoft.Network/networkInterfaces/'
    if ($endpoint.id -ine $EndpointId -or $endpoint.networkInterfaces.Count -ne 1 -or
        $endpoint.networkInterfaces[0].id -inotmatch ('^' + [regex]::Escape($nicPrefix) + '[a-z0-9][a-z0-9_.-]{0,79}$')) {
        throw 'An original IIS private endpoint interface differs'
    }
    return @{endpoint=$endpoint; adapter=(Read-IisAz @('network','nic','show','--ids',$endpoint.networkInterfaces[0].id))}
}

function Confirm-IisMemberReader($Member) {
    $identity=$Member['identity']
    if ($identity.type -cne 'SystemAssigned' -or $identity.principalId -cnotmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$') {
        throw 'The original IIS member has no dedicated system identity'
    }
    $container=$plan.writer.containerResourceId
    $readerId=$container + '/providers/Microsoft.Authorization/roleAssignments/' + $init.memberReaderAssignmentId
    $readerDefinition='/subscriptions/' + $plan.subscriptionId +
        '/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
    $roles=@(Read-IisAz @('role','assignment','list','--assignee-object-id',$identity.principalId,'--scope',$container,
        '--include-inherited','--fill-principal-name','false'))
    if ($roles.Count -ne 1 -or $roles[0].id -ine $readerId -or $roles[0].scope -ine $container -or
        $roles[0].principalId -ine $identity.principalId -or $roles[0].principalType -cne 'ServicePrincipal' -or
        $roles[0].roleDefinitionId -ine $readerDefinition -or $roles[0]['condition']) {
        throw 'The original IIS member must have exactly its approved direct container Reader and no inherited role'
    }
}

function Read-IisInputs {
    $group=$plan.resourceGroupId
    $groupName=$group.Split('/')[-1]
    $prefix=$group + '/providers/'
    $storage=$plan.writer.containerResourceId.Split('/blobServices/')[0]
    $private=Read-IisEndpoint ($prefix + 'Microsoft.Network/privateEndpoints/store-media-ingress')
    $registered=@{
        resources=@{
            resourceGroup=(Read-IisAz @('group','show','--name',$groupName))
            member=(Read-IisAz @('vm','show','--ids',($prefix + 'Microsoft.Compute/virtualMachines/windows-agent')))
            nic=(Read-IisAz @('network','nic','show','--ids',($prefix + 'Microsoft.Network/networkInterfaces/windows-agent-nic')))
            network=(Read-IisAz @('network','vnet','show','--ids',($prefix + 'Microsoft.Network/virtualNetworks/qualification-private')))
        }
        deployment=(Read-IisAz @('deployment','group','show','--resource-group',$groupName,'--name','store-private-media-receiver'))
        storage=(Read-IisAz @('storage','account','show','--ids',$storage))
        container=(Read-IisAz @('resource','show','--ids',$plan.writer.containerResourceId,'--api-version','2023-05-01'))
        endpoint=$private.endpoint
        adapter=$private.adapter
    }
    Confirm-IisMemberReader $registered.resources.member
    $principal=az ad signed-in-user show --only-show-errors --query id -o tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or $principal -ine $plan.writer.properties.principalId) {
        throw 'The exact IIS sender principal could not be confirmed'
    }
    return @{registered=$registered;senderArm=(Read-IisEndpoint $plan.senderEndpointResourceId);principal=$principal}
}

function Read-IisRoute {
    $sender=Read-IisEndpoint $plan.senderEndpointResourceId
    $endpoint=$sender.endpoint
    $ip=@($sender.adapter.ipConfigurations)
    $link=@($endpoint.privateLinkServiceConnections)
    $storage=$plan.writer.containerResourceId.Split('/blobServices/')[0]
    $manual=$endpoint['manualPrivateLinkServiceConnections']
    if ($endpoint.provisioningState -cne 'Succeeded' -or $endpoint.subnet.id -ine $plan.senderSubnetResourceId -or
        $endpoint.location -cne $init.location -or $endpoint.tags.candidateSha -cne $init.candidateSha -or
        $endpoint.tags.expiresAt -cne $plan.expiresAt -or $endpoint.tags.purpose -cne 'certops-adcs-qualification' -or
        $link.Count -ne 1 -or $link[0].privateLinkServiceId -ine $storage -or
        $link[0].privateLinkServiceConnectionState.status -cne 'Approved' -or
        $link[0].groupIds.Count -ne 1 -or $link[0].groupIds[0] -cne 'blob' -or
        ($null -ne $manual -and $manual.Count -ne 0) -or
        $ip.Count -ne 1 -or $ip[0].subnet.id -ine $plan.senderSubnetResourceId -or $ip[0]['publicIPAddress'] -or
        $ip[0].privateIPAddress -cne $plan.senderPrivateAddress) { throw 'The live IIS ARM private endpoint differs' }
    $vpn=Get-VpnConnection -Name $route.profile -ErrorAction Stop
    $gateway=@(Resolve-DnsName -Name $route.server -Type A -DnsOnly -ErrorAction Stop |
        Where-Object Type -EQ 'A' | Select-Object -ExpandProperty IPAddress -Unique)
    $best=@(Find-NetRoute -RemoteIPAddress $plan.senderPrivateAddress -ErrorAction Stop | Where-Object {
        $_.PSObject.Properties['DestinationPrefix'] -and $_.DestinationPrefix
    })
    if ($vpn.ConnectionStatus -cne 'Connected' -or $vpn.TunnelType -ine 'Ikev2' -or !$vpn.SplitTunneling -or
        $vpn.ServerAddress -ine $route.server -or @($vpn.Routes).Count -ne 1 -or $vpn.Routes[0].DestinationPrefix -cne $route.destination -or
        $gateway.Count -ne 1 -or $gateway[0] -cne $route.gatewayAddress -or
        $best.Count -ne 1 -or $best[0].InterfaceAlias -cne $route.profile -or $best[0].DestinationPrefix -cne $route.destination) {
        throw 'The IIS send does not have the exact reviewed live split tunnel'
    }
    return @{privateRouteVerified=$true;expiresAt=$plan.expiresAt;endpointResourceId=$plan.senderEndpointResourceId;
        subnetResourceId=$plan.senderSubnetResourceId;blobHostname=$plan.blobHostname;privateAddress=$plan.senderPrivateAddress;route=$route.destination}
}

function Read-IisWriter {
    $response=Invoke-IisAz @('rest','--method','get','--uri',$roleUri,'-o','json')
    if ($response.exitCode -ne 0) {
        if ($response.text -notmatch '(?m)(?:^|\s|\()RoleAssignmentNotFound(?:\)|:|\s|$)') {
            throw 'Exact IIS Writer readback is uncertain'
        }
        return @{status=404;code='RoleAssignmentNotFound';roleId=$plan.writer.roleId}
    }
    $row=$response.text | ConvertFrom-Json -AsHashtable -DateKind String
    if ($row.id -ine $plan.writer.roleId -or $row.properties.scope -ine $plan.writer.containerResourceId) {
        throw 'Original IIS Writer scope differs'
    }
    foreach ($entry in $plan.writer.properties.GetEnumerator()) {
        if ($entry.Key -in @('principalId','roleDefinitionId')) {
            if ($row.properties[$entry.Key] -ine $entry.Value) { throw 'IIS Writer identity or role differs' }
        } elseif ($row.properties[$entry.Key] -cne $entry.Value) {
            throw 'The approved one-object IIS Writer condition differs'
        }
    }
    return @{status=200;roleId=$row.id;scope=$row.properties.scope;properties=$row.properties}
}

function Assert-IisSendClaim {
    $claimPath=Join-Path $plan.claimDirectory 'send-attempt.claim.json'
    $item=Get-Item -LiteralPath $claimPath -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 2048) {
        throw 'Original IIS send claim unavailable'
    }
    $claim=Get-Content -LiteralPath $claimPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if ($claim.scope -cne 'signed-iis-private-send-attempt-v1' -or $claim.sendPlanSha256 -cne $init.planSha256 -or
        $claim.roleId -cne $plan.writer.roleId -or $claim.blobName -cne $plan.blobName -or $claim.receiverRunId -cne $plan.receiverRunId) {
        throw 'The original IIS send claim differs from the approved operation'
    }
}

function New-IisWriter {
    Assert-IisSendClaim
    if ($null -eq $lease -or $created -or (Read-IisWriter).status -ne 404 -or
        [DateTimeOffset]::Parse($plan.expiresAt) -le [DateTimeOffset]::UtcNow.AddMinutes(29)) {
        throw 'Only the first exact IIS Writer create with sufficient lease remaining is allowed'
    }
    $body=Join-Path $plan.claimDirectory 'writer-body.json'
    $raw=[Text.Encoding]::UTF8.GetBytes((@{properties=$plan.writer.properties} | ConvertTo-Json -Depth 8 -Compress))
    $stream=[IO.File]::Open($body,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $stream.Write($raw)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    $bodySha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw)).ToLowerInvariant()
    $heldBody=Open-VerifiedStoreCalibrationFile $body $bodySha 8192
    try {
        $result=Invoke-IisAz @('rest','--method','put','--uri',$roleUri,'--body',('@' + $body),'-o','none')
        if ($result.exitCode -ne 0) { throw 'The exact IIS Writer create failed or is uncertain' }
    } finally { $heldBody.Dispose() }
}

$lease=$null
try {
    $first=[Console]::ReadLine()
    if (!$IsWindows -or !$first -or $first.Length -gt 32768) { throw 'The local Windows IIS transport requires its protected caller' }
    $message=$first | ConvertFrom-Json -AsHashtable -DateKind String
    if ($message.operation -cne 'initialize') { throw 'The original protected IIS caller must initialize transport' }
    $init=$message.body
    $plan=$init.plan
    $mode=$init.mode
    $roleUri='https://management.azure.com' + $plan.writer.roleId + '?api-version=2022-04-01'
    if ($mode -ceq 'send') {
        $route=$init.route
        $guardPath=Join-Path (Split-Path -Parent $PSScriptRoot) 'store-calibration-file-guard.ps1'
        $bytes=[IO.File]::ReadAllBytes($guardPath)
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        if ($bytes.Length -gt 32768 -or $sha -cne $init.fileGuardSha256) { throw 'The reviewed IIS file guard differs' }
        . ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($bytes)))
    } elseif ($mode -cne 'reconcile') { throw 'Unrecognized IIS transport operation mode' }
    $created=$false
    $tokenRead=$false
    [Console]::WriteLine('{"ok":true}')
    while ($null -ne ($line=[Console]::ReadLine())) {
        try {
            if ($line.Length -gt 128) { throw 'Unexpected IIS transport command shape' }
            $command=$line | ConvertFrom-Json -AsHashtable
            if ($mode -ceq 'reconcile' -and $command.operation -cnotin @('read-writer','revoke-writer')) {
                throw 'IIS reconciliation may only read or remove the original Writer'
            }
            $value=$null
            switch -CaseSensitive ($command.operation) {
                'read-inputs' { $value=Read-IisInputs }
                'read-route' { $value=Read-IisRoute }
                'hold' {
                    if ($lease) { throw 'The exact IIS ciphertext is already held' }
                    $lease=Open-VerifiedStoreCalibrationFile $init.ciphertextPath $plan.ciphertextSha256 256MB
                    $value=@{canonical=$true;sha256=$plan.ciphertextSha256;bytes=$lease.Stream.Length}
                }
                'release' {
                    if ($lease) { $lease.Dispose();$lease=$null }
                }
                'read-writer' { $value=Read-IisWriter }
                'create-writer' {
                    New-IisWriter
                    $created=$true
                }
                'revoke-writer' {
                    Assert-IisSendClaim
                    if ((Read-IisWriter).status -eq 200) {
                        $result=Invoke-IisAz @('role','assignment','delete','--ids',$plan.writer.roleId,'-o','none')
                        if ($result.exitCode -ne 0) { throw 'The exact IIS Writer deletion is uncertain' }
                    }
                }
                'storage-token' {
                    if (!$created -or $null -eq $lease -or $tokenRead -or (Read-IisWriter).status -ne 200 -or
                        [DateTimeOffset]::Parse($plan.expiresAt) -le [DateTimeOffset]::UtcNow.AddMinutes(19)) {
                        throw 'No active single-object IIS Writer with sufficient lease remaining'
                    }
                    $null=Read-IisRoute
                    $tokenRead=$true
                    $result=Invoke-IisAz @('account','get-access-token','--resource','https://storage.azure.com/','--query','accessToken','-o','tsv')
                    if ($result.exitCode -ne 0) { throw 'IIS Storage authorization unavailable' }
                    $value=$result.text.Trim()
                }
                default { throw 'Unexpected IIS transport command' }
            }
            [Console]::WriteLine((@{ok=$true;value=$value} | ConvertTo-Json -Depth 40 -Compress))
        } catch { [Console]::WriteLine('{"ok":false}') }
    }
} finally {
    if ($lease) { $lease.Dispose() }
}
