#Requires -Version 7.4
# Runs the steps of the generic package signing job that need no signing access,
# on an unsigned archive. Produces nothing to publish.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Stage)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
& (Join-Path $PSScriptRoot 'windows-signing-pilot-stage.ps1') -RunnerTemp $env:RUNNER_TEMP -VerifyStage $Stage

function Assert-Refused([scriptblock]$Action, [string]$Expected) {
    $message = 'accepted'
    try { $null = & $Action } catch { $message = $_.Exception.Message }
    if ($message -notmatch $Expected) { throw "Expected the refusal '$Expected', got: $message" }
    Write-Host "Refused as expected: $message"
}

$name = "tokentimer-agent-$env:TT_AGENT_VERSION.tgz"
$files = Join-Path $Stage 'files'
$signed = (New-Item -ItemType Directory -Path (Join-Path $Stage 'signed')).FullName
$archive = Join-Path $signed $name
$tool = Join-Path $PSScriptRoot 'windows-agent-release-archive.py'
$source = '--archive', (Join-Path $Stage "unsigned/$name"), '--sha256', $env:TT_ARCHIVE_SHA256, '--version', $env:TT_AGENT_VERSION, '--stage', $files
python -I $tool extract @source
# Signing changes exactly these files. Any other change stops the repackaging.
$targets = node -e 'for (const file of require(process.argv[1]).collect(process.argv[2], "generic")) console.log(file);' `
    (Join-Path $PSScriptRoot 'windows-signing-targets.cjs') (Join-Path $files 'package')
foreach ($file in $targets) { [IO.File]::AppendAllText($file, "# signing rehearsal`n") }
$env:TT_ARCHIVE_SHA256 = python -I $tool repack @source --output $archive --inventory-commit $env:GITHUB_SHA
& (Join-Path $PSScriptRoot 'windows-inventory-signing.ps1') -Stage $Stage -Package generic -Version $env:TT_AGENT_VERSION -Rehearse

# Well-formed test pins that match no certificate. The refusals below come first.
$env:TT_SIGNING_PROFILE_EKU = '1.3.6.1.4.1.311.97.9.9.9.9'
$env:TT_SIGNING_ISSUER_SHA256 = '0' * 64
Assert-Refused {
    & (Join-Path $PSScriptRoot 'verify-windows-release-agent.ps1') -Archive $archive -Stage (Join-Path $Stage 'verification') `
        -Version $env:TT_AGENT_VERSION -PackageProfile release
} 'signature is invalid \(NotSigned\)'
Import-Module (Join-Path $PSScriptRoot 'windows-release-authenticode.psm1')
Assert-Refused {
    Confirm-ReleaseAuthenticodeSignature -Path (Join-Path $PSScriptRoot 'verify-agent.ps1') `
        -PublisherProfileEku $env:TT_SIGNING_PROFILE_EKU -PublisherIssuerSha256 $env:TT_SIGNING_ISSUER_SHA256
} 'signature is invalid \(NotSigned\)'
# This timestamped signature is genuine, but its test certificate is not trusted.
$inventory = Join-Path $Stage 'untrusted.inventory.json'
[IO.File]::WriteAllText($inventory, '{"fixture":true}')
Assert-Refused {
    & (Join-Path $PSScriptRoot 'verify-windows-inventory-signature.ps1') -Inventory $inventory `
        -Signature (Join-Path $PSScriptRoot 'fixtures/windows-rfc3161/timestamped.p7') -FilePublisherSha256 ('0' * 64) `
        -PublisherProfileEku $env:TT_SIGNING_PROFILE_EKU -PublisherIssuerSha256 $env:TT_SIGNING_ISSUER_SHA256
} 'signature chain is not trusted'
