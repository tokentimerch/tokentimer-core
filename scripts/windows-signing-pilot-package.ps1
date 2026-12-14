function Get-PilotPackageSelection([string]$Version, [string]$Profile) {
    if ($Version -cnotin @('0.20.0','0.21.0-rc.2','0.21.0')) {
        throw 'Expected an exact reviewed Windows pilot version'
    }
    if ([string]::IsNullOrEmpty($Profile)) { $Profile = 'adcs-iis' }
    $suffix = switch -CaseSensitive ($Profile) {
        'adcs-iis' { '' }
        { $_ -cin @('adcs-proof-only','acme-store') -and $Version -cne '0.20.0' } { "-qualification-$Profile" }
        default { throw 'Expected an exact reviewed Windows Store qualification profile' }
    }
    $stem = "tokentimer-agent-$Version-windows-amd64$suffix"
    return [pscustomobject]@{ Profile = $Profile; OptIn = ($suffix -cne ''); Stem = $stem; Archive = "$stem.tgz" }
}

function Assert-PilotQualificationReceipt($Receipt, $Selection, [string]$ExpectedCapabilitiesSha256) {
    if (!$Selection.OptIn) {
        if ($null -ne $Receipt.qualificationProfile -or $null -ne $Receipt.qualificationCapabilitiesSha256) {
            throw 'The historical AD CS/IIS pilot does not accept opt-in qualification provenance'
        }
        return
    }
    if ($ExpectedCapabilitiesSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $Receipt.qualificationProfile -cne $Selection.Profile -or
        $Receipt.qualificationCapabilitiesSha256 -cne $ExpectedCapabilitiesSha256) {
        throw 'Receipt differs from the reviewed Store qualification profile or capability digest'
    }
}

function Assert-PilotStagedQualification([string]$CapabilityDirectory, [string]$ExpectedCapabilitiesSha256) {
    $manifestSha = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $CapabilityDirectory 'qualified-capabilities.json')).Hash.ToLowerInvariant()
    $generatedSha = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $CapabilityDirectory 'qualified-capabilities.generated.js')).Hash.ToLowerInvariant()
    $binding = [Text.Encoding]::ASCII.GetBytes("$manifestSha`n$generatedSha`n")
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($binding)).ToLowerInvariant() -cne $ExpectedCapabilitiesSha256) {
        throw 'Staged capability files differ from the exact reviewed native package proof'
    }
}

function Get-PilotLauncherQualificationFields {
    @('qualificationProfile','qualificationCapabilitiesSha256','archive','archiveSha256','inventorySha256','cmsSha256')
}

function Assert-PilotLauncherPackageBinding($Receipt, $Selection, $Policy) {
    Assert-PilotQualificationReceipt $Receipt $Selection $Policy.qualificationCapabilitiesSha256
    if ($Selection.OptIn) {
        foreach ($name in @('archive','archiveSha256','inventorySha256','cmsSha256')) {
            if ($Receipt[$name] -cne $Policy[$name]) { throw 'Launcher receipt does not bind the exact signed package inventory' }
        }
    }
}
