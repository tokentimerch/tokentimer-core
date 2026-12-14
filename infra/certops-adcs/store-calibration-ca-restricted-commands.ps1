# Reviewed command construction. The authorized remote runspace and the
# endpoint functions belong to the CA custodian.

function Assert-StoreCaCommandBinding {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Binding)

    $fields = @('caVmId','entrySha256','preparationSha256','memberMachineSid','lifetimeId','baselineSha256','signerSpkiSha256')
    if ($Binding.Count -ne $fields.Count) { throw 'Exact original CA command binding required' }
    foreach ($field in $fields) {
        if (!$Binding.Contains($field) -or $Binding[$field] -isnot [string]) {
            throw 'Exact original CA command binding required'
        }
    }
    if ($Binding.caVmId -cnotmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
        $Binding.memberMachineSid -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -or
        $Binding.lifetimeId -cnotmatch '^[a-f0-9]{32}$') { throw 'Invalid CA host or role identity' }
    foreach ($digest in @($Binding.entrySha256,$Binding.preparationSha256,$Binding.baselineSha256,$Binding.signerSpkiSha256)) {
        if ($digest -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid original CA digest' }
    }
}

function Assert-StoreCaNativeReadiness {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding,
        [Parameter(Mandatory)][AllowEmptyString()][string]$OriginalReadyFrame
    )

    # Consume only the ready response of Start on the original authenticated
    # session. The native producer emits its nested packet after it has opened
    # the originals and verified the audit policy.
    if ($OriginalReadyFrame.Length -lt 2 -or $OriginalReadyFrame.Length -gt 2048 -or
        $OriginalReadyFrame[0] -cne '{' -or $OriginalReadyFrame -match '[\r\n]') {
        throw 'Original CA native readiness is unavailable'
    }
    $observed = ConvertFrom-Json -InputObject $OriginalReadyFrame -ErrorAction Stop
    if ($null -eq $observed -or $observed -is [array] -or
        @(Compare-Object -CaseSensitive ($observed.PSObject.Properties.Name | Sort-Object) @(
            'caVmId','callerSid','effectiveSid','entrySha256','native','preparationSha256','scope'
        )).Count -ne 0) { throw 'Original CA ready fields differ' }
    if ($observed.scope -cne 'store-calibration-ca-endpoint-ready-v1' -or
        $observed.caVmId -cne $Binding.caVmId -or $observed.entrySha256 -cne $Binding.entrySha256 -or
        $observed.preparationSha256 -cne $Binding.preparationSha256 -or
        $observed.callerSid -cne $Binding.memberMachineSid -or $observed.effectiveSid -cne $Binding.memberMachineSid) {
        throw 'Original CA host, caller or effective identity differs'
    }
    if ($null -eq $observed.native -or $observed.native -is [array] -or
        @(Compare-Object -CaseSensitive ($observed.native.PSObject.Properties.Name | Sort-Object) @(
            'baselineSha256','lifetimeId','signerSpkiSha256','type'
        )).Count -ne 0 -or
        $observed.native.type -cne 'ready' -or $observed.native.lifetimeId -cne $Binding.lifetimeId -or
        $observed.native.baselineSha256 -cne $Binding.baselineSha256 -or
        $observed.native.signerSpkiSha256 -cne $Binding.signerSpkiSha256) {
        throw 'Original native CA reader did not arm under the selected role'
    }
}

function New-StoreCaRestrictedPipeline {
    param(
        [Parameter(Mandatory)][ValidateSet('Start','Read','Stop')][string]$Operation,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Binding,
        [string]$OriginalReadyFrame = '',
        [string]$ChallengeFrame = ''
    )

    Assert-StoreCaCommandBinding -Binding $Binding
    if ($Operation -eq 'Read') {
        Assert-StoreCaNativeReadiness -Binding $Binding -OriginalReadyFrame $OriginalReadyFrame
        if ($ChallengeFrame.Length -lt 2 -or $ChallengeFrame.Length -ge 4096 -or
            $ChallengeFrame[0] -cne '{' -or $ChallengeFrame -match '[\r\n]') {
            throw 'Bounded original CA challenge required'
        }
        $challenge = ConvertFrom-Json -InputObject $ChallengeFrame -ErrorAction Stop
        if ($null -eq $challenge -or $challenge -is [array] -or $challenge.source -cne 'ca' -or
            $challenge.lifetimeId -cne $Binding.lifetimeId -or $challenge.challenge -cnotmatch '^[a-f0-9]{64}$' -or
            $challenge.binding.preparationSha256 -cne $Binding.preparationSha256) {
            throw 'The challenge does not belong to the original CA'
        }
    } elseif ($OriginalReadyFrame -or $ChallengeFrame) {
        throw 'Only the CA read command can carry a challenge or ready frame'
    }

    $pipeline = [PowerShell]::Create()
    try {
        [void]$pipeline.AddCommand("$Operation-StoreCaObservation")
        [void]$pipeline.AddParameter('LifetimeId',$Binding.lifetimeId)
        switch ($Operation) {
            'Start' {
                [void]$pipeline.AddParameter('CaVmId',$Binding.caVmId)
                [void]$pipeline.AddParameter('EntrySha256',$Binding.entrySha256)
                [void]$pipeline.AddParameter('PreparationSha256',$Binding.preparationSha256)
                [void]$pipeline.AddParameter('MemberMachineSid',$Binding.memberMachineSid)
            }
            'Read' { [void]$pipeline.AddParameter('Frame',$ChallengeFrame) }
        }
        return $pipeline
    } catch {
        $pipeline.Dispose()
        throw
    }
}
