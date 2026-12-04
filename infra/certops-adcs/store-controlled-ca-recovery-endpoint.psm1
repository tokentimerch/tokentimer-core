Set-StrictMode -Version Latest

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
        param([string]$ExportLifetimeId, [string]$ExportFrame)
        $ErrorActionPreference = 'Stop'
        $actor = Get-StoreCaCurrentActor $ExportLifetimeId
        try {
            $product = $actor.Channel.productRecovery
            $request = ConvertFrom-Json -InputObject $ExportFrame -ErrorAction Stop
            $keys = @('challenge','index','issuedUnixMs','lifetimeId','manifestSha256','operation','phase','preparationSha256','scope')
            if (!$actor.Active -or $product.scope -cne 'certops-adcs-store-ca-product-export-port-v1' -or
                $null -eq $request -or $request -is [array] -or
                @(Compare-Object -CaseSensitive ($request.PSObject.Properties.Name | Sort-Object) ($keys | Sort-Object)).Count -ne 0 -or
                $product.manifestSha256 -cnotmatch '^[a-f0-9]{64}$' -or $request.scope -cne $product.scope -or
                $request.manifestSha256 -cne $product.manifestSha256 -or $request.lifetimeId -cne $actor.LifetimeId -or
                $request.preparationSha256 -cne $actor.Binding.preparationSha256 -or
                $request.challenge -cnotmatch '^[a-f0-9]{64}$' -or $request.phase -cnotin @('before','after') -or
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
                $reply.phase -cne $request.phase -or $reply.challenge -cne $request.challenge -or $reply.index -ne $request.index -or
                $reply.type -cnotin @('pending','header','block') -or $actor.Diagnostic.IsCompleted -or $actor.Process.HasExited -or
                [DateTimeOffset]::UtcNow -ge $actor.Expires -or $actor.LeaseClock.ElapsedMilliseconds -ge $actor.RemainingMs) {
                throw 'Product response differs from the original CA role'
            }
            $actor.Active = $true
            return $line
        } catch { throw 'Original CA product export refused' }
    } $LifetimeId $Frame
}

Export-ModuleMember -Function Read-StoreCaRecoveryExport
