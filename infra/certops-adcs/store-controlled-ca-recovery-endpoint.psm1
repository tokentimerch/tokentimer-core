Set-StrictMode -Version Latest

function Assert-StoreCaProductRoleFrame {
    param($Product, $Request)

    $keys = @('challenge','index','issuedUnixMs','lifetimeId','manifestSha256','operation','phase','preparationSha256','scope')
    $phases = @('before','after')
    $scenario = 'recover-issued'
    if ($Product.PSObject.Properties['scenario']) { $scenario = $Product.scenario }
    if ($scenario -ceq 'approve-pending') {
        $keys += 'scenario'
        $phases += 'after-restart'
    } elseif ($scenario -cne 'recover-issued') { throw 'Unknown original CA product role scenario' }
    if ($null -eq $Request -or $Request -is [array] -or
        @(Compare-Object -CaseSensitive ($Request.PSObject.Properties.Name | Sort-Object) ($keys | Sort-Object)).Count -ne 0 -or
        $Request.phase -cnotin $phases -or
        ($scenario -ceq 'approve-pending' -and $Request.scenario -cne $scenario)) {
        throw 'CA product request does not match the original role scenario'
    }
    $scenario
}

function Read-StoreCaRecoveryExport {
    param(
        [Parameter(Mandatory)][ValidatePattern('(?-i:^[a-f0-9]{32}$)')][string]$LifetimeId,
        [Parameter(Mandatory)][string]$Frame
    )
    $ErrorActionPreference = 'Stop'
    if ($Frame.Length -lt 2 -or $Frame.Length -ge 4096 -or $Frame[0] -cne '{' -or $Frame -cmatch '[^ -~]') {
        throw 'Bounded original CA product frame required'
    }
    $modules = @(Get-Module -Name 'StoreCaObservationServer')
    if ($modules.Count -ne 1) { throw 'Original CA observation module required' }

    # Use only the existing actor in its original Kerberos runspace. This
    # companion has no role setup, process launch, or arbitrary command input.
    & $modules[0] {
        param([string]$ExportLifetimeId, [string]$ExportFrame, [scriptblock]$ValidateRoleFrame)
        $ErrorActionPreference = 'Stop'
        $actor = Get-StoreCaCurrentActor $ExportLifetimeId
        try {
            $product = $actor.Channel.productRecovery
            $request = ConvertFrom-Json -InputObject $ExportFrame -ErrorAction Stop
            $scenario = & $ValidateRoleFrame $product $request
            if (!$actor.Active -or $product.scope -cne 'certops-adcs-store-ca-product-export-port-v1' -or
                $product.manifestSha256 -cnotmatch '^[a-f0-9]{64}$' -or $request.scope -cne $product.scope -or
                $request.manifestSha256 -cne $product.manifestSha256 -or $request.lifetimeId -cne $actor.LifetimeId -or
                $request.preparationSha256 -cne $actor.Binding.preparationSha256 -or
                $request.challenge -cnotmatch '^[a-f0-9]{64}$' -or
                $request.operation -cnotin @('begin','read') -or
                $actor.Process.HasExited -or $actor.Diagnostic.IsCompleted -or [DateTimeOffset]::UtcNow -ge $actor.Expires -or
                $actor.LeaseClock.ElapsedMilliseconds -ge $actor.RemainingMs) { throw 'Original CA product authority unavailable' }
            $actor.Active = $false
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $bytes = $script:Utf8.GetBytes($ExportFrame + [char]10)
            $stdin = $actor.Process.StandardInput.BaseStream
            Wait-StoreCaPipe ($stdin.WriteAsync($bytes, 0, $bytes.Length)) $clock 220
            Wait-StoreCaPipe ($stdin.FlushAsync()) $clock 220
            $line = Read-StoreCaPipeLine $actor.Process $clock 220 44999
            $reply = ConvertFrom-Json -InputObject $line -ErrorAction Stop
            if ($reply.scope -cne $request.scope -or $reply.lifetimeId -cne $actor.LifetimeId -or
                $reply.preparationSha256 -cne $actor.Binding.preparationSha256 -or $reply.manifestSha256 -cne $request.manifestSha256 -or
                $reply.phase -cne $request.phase -or $reply.challenge -cne $request.challenge -or
                $reply.issuedUnixMs -ne $request.issuedUnixMs -or $reply.index -ne $request.index -or
                ($scenario -ceq 'approve-pending' -and $reply.scenario -cne $scenario) -or
                ($scenario -ceq 'recover-issued' -and $reply.PSObject.Properties['scenario']) -or
                $reply.type -cnotin @('pending','header','block') -or $actor.Diagnostic.IsCompleted -or $actor.Process.HasExited -or
                [DateTimeOffset]::UtcNow -ge $actor.Expires -or $actor.LeaseClock.ElapsedMilliseconds -ge $actor.RemainingMs) {
                throw 'Product response differs from the original CA role'
            }
            $actor.Active = $true
            return $line
        } catch { throw 'Original CA product export refused' }
    } $LifetimeId $Frame ${function:Assert-StoreCaProductRoleFrame}
}

Export-ModuleMember -Function Read-StoreCaRecoveryExport
