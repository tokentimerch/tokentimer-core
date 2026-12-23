#Requires -Version 7.4
# Signs the inventory of a Windows agent package with the certificate that signed
# its files. The signer is built here from reviewed sources and a pinned SDK.
# Rehearse stops at the inventory digest check, before any signing access.
[CmdletBinding(DefaultParameterSetName = 'Sign')]
param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory)][ValidateSet('generic', 'windows-amd64')][string]$Package,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory, ParameterSetName = 'Sign')][string[]]$SignedFile,
    [Parameter(Mandatory, ParameterSetName = 'Rehearse')][switch]$Rehearse
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$signed = Join-Path $Stage 'signed'
$name = $Package -ceq 'generic' ? "tokentimer-agent-$Version" : "tokentimer-agent-$Version-$Package"
$inventory = Join-Path $signed "$name.inventory.json"
$signature = "$inventory.p7"
$dotnet = Join-Path $Stage 'dotnet/dotnet.exe'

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

$env:PILOT_STAGE = $signed
$env:PILOT_VERSION = $Version
$env:PILOT_QUALIFICATION_PROFILE = $Package -ceq 'generic' ? 'generic-release' : 'release'

if ($Rehearse) {
    Build-InventorySigner
    # Well-formed values that name no signing account. The wrong digest is refused first.
    $env:PILOT_ENDPOINT = 'https://rehearsal.codesigning.azure.net'
    $env:PILOT_ACCOUNT = 'rehearsal'
    $env:PILOT_PROFILE = 'rehearsal'
    $env:PILOT_PROFILE_EKU = '1.3.6.1.4.1.311.97.9.9.9.9'
    $env:PILOT_ISSUER_SHA256 = '0' * 64
    $env:PILOT_INVENTORY_SHA256 = '0' * 64
    $PSNativeCommandUseErrorActionPreference = $false
    $refusal = (& $dotnet (Join-Path $Stage 'signer/InventoryCmsSigner.dll') ('0' * 64) 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 1 -or $refusal -cne 'Inventory does not match its independently pinned digest.' -or (Test-Path -LiteralPath $signature)) {
        throw "The signer did not refuse the inventory digest: $refusal"
    }
    Write-Host "Inventory signer rehearsed: $refusal"
    return
}

# The signer refuses a certificate that rotated since the files were signed.
$publishers = @($SignedFile |
    ForEach-Object { (Get-AuthenticodeSignature -LiteralPath $_).SignerCertificate.GetCertHashString('SHA256').ToLowerInvariant() } |
    Select-Object -Unique)
if ($publishers.Count -ne 1) { throw 'All packaged files must share one publisher certificate' }
Build-InventorySigner
$env:PILOT_INVENTORY_SHA256 = (Get-FileHash -LiteralPath $inventory -Algorithm SHA256).Hash.ToLowerInvariant()
& $dotnet (Join-Path $Stage 'signer/InventoryCmsSigner.dll') $publishers[0]
if (!(Test-Path -LiteralPath $signature -PathType Leaf)) { throw 'The inventory signature is missing' }
