#Requires -Version 7.4
# Pure policy checks. No store, network, certificate generation or signing.
$ErrorActionPreference = 'Stop'
$module = Import-Module (Join-Path $PSScriptRoot 'windows-inventory-cms.psm1') -PassThru
& $module {
    function Assert-Refused([scriptblock]$Check, [string]$Expected) {
        try { & $Check }
        catch {
            if ($_.Exception.Message -cne $Expected) { throw }
            return
        }
        throw "Expected refusal: $Expected"
    }

    $issuer = [byte[]](1, 2, 3)
    $pin = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($issuer)).ToLowerInvariant()
    Assert-InventoryPublisherIssuer $issuer $pin
    Assert-Refused { Assert-InventoryPublisherIssuer ([byte[]](1, 2, 4)) $pin } 'Inventory publisher issuer differs from the independent pin'

    $profile = '1.3.6.1.4.1.311.97.5.8.13'
    $usages = @('1.3.6.1.5.5.7.3.3', '1.3.6.1.4.1.311.97.1.0', $profile)
    Assert-InventoryPublisherProfile $usages $profile
    foreach ($removed in $usages) {
        Assert-Refused { Assert-InventoryPublisherProfile ($usages -ne $removed) $profile } 'Inventory signer does not match the independent Public Trust publisher profile'
    }

    $scriptText = "`$TokenTimerPublisherId = '$profile'"
    $publisher = 'a' * 64
    $files = @($publisher, $publisher)
    Assert-InventoryPackagePublisher $scriptText $profile $files $publisher
    Assert-Refused { Assert-InventoryPackagePublisher $scriptText "$profile.1" $files $publisher } 'verify-agent.ps1 expects another publisher ID'
    $mismatch = 'The files and the inventory must share one publisher certificate'
    Assert-Refused { Assert-InventoryPackagePublisher $scriptText $profile @($publisher, ('b' * 64)) $publisher } $mismatch
    Assert-Refused { Assert-InventoryPackagePublisher $scriptText $profile $files ('b' * 64) } $mismatch
    Assert-Refused { Assert-InventoryPackagePublisher $scriptText $profile @() $publisher } $mismatch
}
'Inventory publisher policy: 3 accepted, 8 refused'
