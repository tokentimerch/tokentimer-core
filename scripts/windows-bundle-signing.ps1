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
$dotnet = Join-Path $Stage 'dotnet/dotnet.exe'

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

function Build-InventorySigner {
    $sdkZip = Join-Path $Stage 'dotnet-sdk.zip'
    Invoke-WebRequest -Uri 'https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.404/dotnet-sdk-10.0.404-win-x64.zip' `
        -OutFile $sdkZip -MaximumRedirection 2 -TimeoutSec 180
    if ((Get-FileHash -LiteralPath $sdkZip -Algorithm SHA512).Hash -ne '330ddd2665b43cd2e428216a0d8ea1ac7bb19b5434fdc530e62010dc3b52823a620bf95489d628e1ed6f5122401793ee4887cca4a019122361a1231497f632ee') {
        throw 'The exact Microsoft .NET SDK archive is required'
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($sdkZip, (Split-Path -Parent $dotnet))
    $project = (New-Item -ItemType Directory -Path (Join-Path $Stage 'signer-source')).FullName
    foreach ($file in 'InventoryCmsSigner.csproj', 'InventoryCmsProducer.cs', 'NuGet.Config', 'Program.cs', 'packages.lock.json') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "windows-inventory-cms-signer/$file") -Destination $project
    }
    $env:DOTNET_CLI_HOME = Join-Path $Stage 'dotnet-home'
    $env:NUGET_PACKAGES = Join-Path $Stage 'nuget-packages'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
    Push-Location -LiteralPath $project
    try {
        & $dotnet restore ./InventoryCmsSigner.csproj --configfile ./NuGet.Config --locked-mode
        & $dotnet build ./InventoryCmsSigner.csproj --no-restore -c Release --output (Join-Path $Stage 'signer')
    } finally {
        Pop-Location
    }
}

switch ($Operation) {
    'Extract' { Invoke-ArchiveTool extract }
    'Describe' { New-DescribedPackage }
    'SignInventory' {
        # The signer refuses a certificate that rotated since the files were signed.
        $publishers = @(Get-SigningTarget |
            ForEach-Object { (Get-AuthenticodeSignature -LiteralPath $_).SignerCertificate.GetCertHashString('SHA256').ToLowerInvariant() } |
            Select-Object -Unique)
        if ($publishers.Count -ne 1) { throw 'All packaged files must share one publisher certificate' }
        Build-InventorySigner
        $env:PILOT_STAGE = $signed
        $env:PILOT_VERSION = $version
        $env:PILOT_QUALIFICATION_PROFILE = 'release'
        $env:PILOT_INVENTORY_SHA256 = Get-Sha256 (Join-Path $signed "$name.inventory.json")
        & $dotnet (Join-Path $Stage 'signer/InventoryCmsSigner.dll') $publishers[0]
        if (!(Test-Path -LiteralPath (Join-Path $signed "$name.inventory.json.p7") -PathType Leaf)) { throw 'The inventory signature is missing' }
    }
    'Rehearse' {
        Invoke-ArchiveTool extract
        # Signing changes exactly these files. Any other change stops the repackaging.
        foreach ($file in Get-SigningTarget) { [IO.File]::AppendAllText($file, "# signing rehearsal`n") }
        New-DescribedPackage
        Build-InventorySigner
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
