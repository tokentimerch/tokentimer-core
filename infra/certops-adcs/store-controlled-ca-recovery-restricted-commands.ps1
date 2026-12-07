# Review-only client construction for the dedicated product CA command.
. (Join-Path $PSScriptRoot 'store-calibration-ca-restricted-commands.ps1')

function New-StoreCaRecoveryExportPipeline {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding,
        [Parameter(Mandatory)][ValidatePattern('(?-i:^[a-f0-9]{64}$)')][string]$ManifestSha256,
        [Parameter(Mandatory)][string]$Frame,
        [ValidateSet('recover-issued','approve-pending')][string]$ProductScenario = 'recover-issued'
    )
    Assert-StoreCaCommandBinding -Binding $Binding
    if ($Frame.Length -lt 2 -or $Frame.Length -ge 4096 -or $Frame[0] -cne '{' -or $Frame -cmatch '[^ -~]') {
        throw 'Bounded original CA product frame required'
    }
    $request = ConvertFrom-Json -InputObject $Frame -ErrorAction Stop
    $keys = @('challenge','index','issuedUnixMs','lifetimeId','manifestSha256','operation','phase','preparationSha256','scope')
    $phases = @('before','after')
    if ($ProductScenario -ceq 'approve-pending') {
        $keys += 'scenario'
        $phases += 'after-restart'
    } elseif ($ProductScenario -cne 'recover-issued') { throw 'Unknown original CA product scenario' }
    if ($null -eq $request -or $request -is [array] -or
        @(Compare-Object -CaseSensitive ($request.PSObject.Properties.Name | Sort-Object) ($keys | Sort-Object)).Count -ne 0 -or
        $request.scope -cne 'certops-adcs-store-ca-product-export-port-v1' -or
        $request.lifetimeId -cne $Binding.lifetimeId -or $request.preparationSha256 -cne $Binding.preparationSha256 -or
        $request.manifestSha256 -cne $ManifestSha256 -or $request.challenge -cnotmatch '^[a-f0-9]{64}$' -or
        $request.phase -cnotin $phases -or
        ($ProductScenario -ceq 'approve-pending' -and $request.scenario -cne $ProductScenario) -or
        $request.operation -cnotin @('begin','read') -or
        ($request.index -isnot [int] -and $request.index -isnot [long]) -or
        $request.index -lt -1 -or $request.index -gt 16 -or ($request.operation -ceq 'begin' -and $request.index -ne -1) -or
        ($request.issuedUnixMs -isnot [int] -and $request.issuedUnixMs -isnot [long]) -or $request.issuedUnixMs -le 0) {
        throw 'Original CA product request differs from the approved manifest and role'
    }
    $pipeline = [PowerShell]::Create()
    try {
        [void]$pipeline.AddCommand('Read-StoreCaRecoveryExport')
        [void]$pipeline.AddParameter('LifetimeId', $Binding.lifetimeId)
        [void]$pipeline.AddParameter('Frame', $Frame)
        return $pipeline
    } catch {
        $pipeline.Dispose()
        throw
    }
}

function Invoke-StoreCaRecoveryExportFrame {
    param(
        [Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$OriginalSession,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding,
        [Parameter(Mandatory)][ValidatePattern('(?-i:^[a-f0-9]{64}$)')][string]$ManifestSha256,
        [Parameter(Mandatory)][string]$Frame,
        [ValidateSet('recover-issued','approve-pending')][string]$ProductScenario = 'recover-issued'
    )
    $connection = $OriginalSession.Runspace.ConnectionInfo
    if ($OriginalSession.State -ne 'Opened' -or $OriginalSession.ComputerName -ine 'tt-ca.lab.certops.test' -or
        $OriginalSession.ConfigurationName -cne 'TokenTimerStoreCalibrationCa' -or
        $connection -isnot [System.Management.Automation.Runspaces.WSManConnectionInfo] -or
        $connection.AuthenticationMechanism -ne 'Kerberos') { throw 'Original restricted CA Kerberos session required' }
    $pipeline = New-StoreCaRecoveryExportPipeline -Binding $Binding -ManifestSha256 $ManifestSha256 -Frame $Frame -ProductScenario $ProductScenario
    try {
        $pipeline.Runspace = $OriginalSession.Runspace
        $response = @($pipeline.Invoke())
        if ($pipeline.HadErrors -or $response.Count -ne 1 -or $response[0].PSObject.BaseObject -isnot [string]) {
            throw 'Original CA product command refused'
        }
        $text = [string]$response[0].PSObject.BaseObject
        if ($text.Length -lt 2 -or $text.Length -gt 44999 -or $text[0] -cne '{' -or $text -cmatch '[^ -~]') {
            throw 'Original CA product response exceeds its frame'
        }
        return $text
    } finally { $pipeline.Dispose() }
}
