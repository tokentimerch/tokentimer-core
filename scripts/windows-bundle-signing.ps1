#Requires -Version 7.4
# Packaging steps around the signatures of the Windows amd64 agent package with
# bundled Node.js. Files are signed between Extract and Describe. Rehearse runs
# every step that needs no signing access and produces nothing to publish.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Extract', 'Describe', 'SignInventory', 'Rehearse')][string]$Operation,
    [Parameter(Mandatory)][string]$Stage
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
& (Join-Path $PSScriptRoot 'windows-signing-pilot-stage.ps1') -RunnerTemp $env:RUNNER_TEMP -VerifyStage $Stage

$version = $env:TT_AGENT_VERSION
if ($version -cnotmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$' -or $env:TT_ARCHIVE_SHA256 -cnotmatch '^[a-f0-9]{64}$' -or
    $env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$') {
    throw 'The version, unsigned archive digest and source commit are required'
}
$name = "tokentimer-agent-$version-windows-amd64"
$unsigned = Join-Path $Stage "unsigned/$name.tgz"
$files = Join-Path $Stage 'files'
$signed = Join-Path $Stage 'signed'
$signer = Join-Path $PSScriptRoot 'windows-inventory-signing.ps1'

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-ArchiveTool([string]$Action, [string[]]$More = @()) {
    python -I (Join-Path $PSScriptRoot 'windows-agent-release-archive.py') $Action --archive $unsigned `
        --sha256 $env:TT_ARCHIVE_SHA256 --version $version --architecture amd64 --stage $files @More
}

function Get-SigningTarget {
    node -e 'for (const file of require(process.argv[1]).collect(process.argv[2], "amd64")) console.log(file);' `
        (Join-Path $PSScriptRoot 'windows-signing-targets.cjs') (Join-Path $files 'package')
}

function New-DescribedPackage {
    $null = New-Item -ItemType Directory -Path $signed
    $archive = Join-Path $signed "$name.tgz"
    Invoke-ArchiveTool repack @('--output', $archive)
    $inputs = Join-Path $Stage 'inputs'
    $bundle = Join-Path $PSScriptRoot 'windows-bundle.cjs'
    $env:PILOT_PWSH = Join-Path $PSHOME 'pwsh.exe'
    node $bundle fetch --out $inputs
    node $bundle describe --archive $archive --sha256 (Get-Sha256 $archive) --inputs $inputs --source-commit $env:GITHUB_SHA --out $signed
    node $bundle check --dir $signed --version $version --source-commit $env:GITHUB_SHA
}

switch ($Operation) {
    'Extract' { Invoke-ArchiveTool extract }
    'Describe' { New-DescribedPackage }
    'SignInventory' {
        & $signer -Stage $Stage -Package windows-amd64 -Version $version -SignedFile (Get-SigningTarget)
    }
    'Rehearse' {
        Invoke-ArchiveTool extract
        # Signing changes exactly these files. Any other change stops the repackaging.
        foreach ($file in Get-SigningTarget) { [IO.File]::AppendAllText($file, "# signing rehearsal`n") }
        New-DescribedPackage
        & $signer -Stage $Stage -Package windows-amd64 -Version $version -Rehearse
        # Well-formed test pins that match no certificate. The refusal below comes first.
        $env:TT_SIGNING_PROFILE_EKU = '1.3.6.1.4.1.311.97.9.9.9.9'
        $env:TT_SIGNING_ISSUER_SHA256 = '0' * 64
        $refusal = ''
        try {
            & (Join-Path $PSScriptRoot 'verify-windows-bundle.ps1') -Candidate $signed -Stage (Join-Path $Stage 'verification')
        } catch { $refusal = $_.Exception.Message }
        if ($refusal -notmatch 'signature is invalid \(NotSigned\)') { throw "The unsigned package was not refused as unsigned: $refusal" }
        Write-Host "Unsigned package refused as expected: $refusal"
    }
}
