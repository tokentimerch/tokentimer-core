#Requires -Version 5.1
# Windows side of windows-bundle-acme-iis.js: runs one action and prints its result
# as JSON on the last line. The package checks and the installer call are those of
# windows-bundle-acceptance.ps1, loaded from that file so that they stay identical.
# -UnsignedTest skips the publisher checks; its report can never qualify a package.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('prepare', 'install', 'agent', 'sites', 'bindings', 'key', 'cleanup')][string]$Action,
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$SourceCommit,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [switch]$UnsignedTest
)

# Everything before the first step of the acceptance test: names and functions.
$statements = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\windows-bundle-acceptance.ps1", [ref]$null, [ref]$null).EndBlock.Statements
$steps = @($statements | Where-Object { $_.Extent.Text.StartsWith('$checks = ') })
if ($steps.Count -ne 1) { throw 'the acceptance test no longer separates its functions from its steps' }
foreach ($statement in $statements) {
    if ($statement.Extent.StartOffset -ge $steps[0].Extent.StartOffset) { break }
    . ([scriptblock]::Create($statement.Extent.Text))
}

$checks = @{}
$assets = [ordered]@{}
$installRoot = Join-Path $env:ProgramFiles 'TokenTimerAgent'
$appRoot = "$installRoot\app"
$work = $WorkDirectory
$package = "$work\verified\package"
$candidate = (Resolve-Path -LiteralPath $CandidateDirectory).ProviderPath
$inventory = Get-Content -LiteralPath (Join-Path $candidate $assetNames.inventory) -Raw | ConvertFrom-Json
$options = if ($env:TT_ACTION_OPTIONS) { $env:TT_ACTION_OPTIONS | ConvertFrom-Json }

function Get-Certificates {
    foreach ($store in 'My', 'Root', 'CA') {
        Get-ChildItem -LiteralPath "Cert:\LocalMachine\$store" | ForEach-Object { "$store\$($_.Thumbprint)" }
    }
}

function Get-HttpBinding([string]$HostName) {
    $output = @(& "$env:SystemRoot\System32\netsh.exe" http show sslcert "hostnameport=${HostName}:$($options.port)")
    if ($LASTEXITCODE -eq 0) { ($output | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ }) -join "`n" }
}

# Signing first proves that this account can use the key, so that a refused export
# comes from the export policy and not from missing access.
function Test-KeyExport($Certificate) {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]
    $key = $rsa::GetRSAPrivateKey($Certificate)
    $data = [byte[]](1..32)
    $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
    $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
    $exports = [ordered]@{
        pkcs8 = { $key.Key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob) }
        pfx   = { $Certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'export-attempt') }
    }
    $outcome = [ordered]@{
        usable       = $rsa::GetRSAPublicKey($Certificate).VerifyData($data, $key.SignData($data, $hash, $padding), $hash, $padding)
        machineKey   = $key.Key.IsMachineKey
        provider     = $key.Key.Provider.Provider
        exportPolicy = [string]$key.Key.ExportPolicy
    }
    foreach ($format in $exports.Keys) {
        try {
            $null = & $exports[$format]
            $outcome[$format] = 'exported'
        } catch { $outcome[$format] = '0x{0:X8}' -f $_.Exception.GetBaseException().HResult }
    }
    $outcome
}

$result = [ordered]@{}
switch ($Action) {
    'prepare' {
        $os = Get-CimInstance Win32_OperatingSystem
        if ($env:TT_WINDOWS_BUNDLE_DISPOSABLE_HOST -cne '1') { throw 'set TT_WINDOWS_BUNDLE_DISPOSABLE_HOST=1 on a disposable server only' }
        if ($os.ProductType -eq 1 -or -not $servers.ContainsKey([int]$os.BuildNumber)) { throw 'Windows Server 2019, 2022 or 2025 is required' }
        Assert-MachineUntouched
        foreach ($role in $assetNames.Keys) { $assets[$role] = Get-Sha256 (Join-Path $candidate $assetNames[$role]) }
        $archive = Join-Path $candidate $archiveName
        Assert-ArchiveChecksum $archive (Join-Path $candidate $assetNames.checksum)
        if ($inventory.version -cne $Version -or $inventory.sourceCommit -cne $SourceCommit -or $inventory.architecture -cne 'amd64' -or
            $inventory.archive.sha256 -cne $assets.archive -or $inventory.sbom.sha256 -cne $assets.sbom) {
            throw 'inventory does not describe this package'
        }
        New-ProtectedDirectory $work
        New-ProtectedDirectory $options.acmeHome
        Expand-Package $archive "$work\verified"
        Assert-PackageInventory "$work\verified" $inventory
        if (-not $UnsignedTest) {
            Assert-SignedPackage $package (Get-Content -LiteralPath (Join-Path $candidate $assetNames.receipt) -Raw | ConvertFrom-Json)
        }
        Import-Module WebAdministration
        $result.system = $servers[[int]$os.BuildNumber]
        $result.build = [int]$os.BuildNumber
        $result.assets = $assets
        $result.certificates = @(Get-Certificates)
        $result.sites = @(Get-ChildItem -LiteralPath IIS:\Sites | ForEach-Object { $_.Name })
    }
    'install' {
        $install = Invoke-Installer $package @('--api-url', $options.apiUrl, '--workspace-id', $options.workspaceId, '--allow-insecure-local-http') $env:TT_BOOTSTRAP_TOKEN
        if ($install.ExitCode -ne 0) { throw "installation failed with exit code $($install.ExitCode)" }
    }
    'agent' {
        Wait-Until 'agent process' 60 { try { Assert-AgentRunning; $true } catch { Write-Host "  $($_.Exception.Message)"; $false } }
        $service = Get-AgentService
        $node = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($service.ProcessId)" | Where-Object { $_.Name -eq 'node.exe' }
        $result.state = $service.State
        $result.account = $service.StartName
        $result.servicePid = $service.ProcessId
        $result.nodePid = $node.ProcessId
        $result.nodeStarted = $node.CreationDate.ToUniversalTime().ToString('o')
        $result.nodePath = $node.ExecutablePath
        $result.nodeSha256 = Get-Sha256 $node.ExecutablePath
    }
    'sites' {
        Import-Module WebAdministration
        $null = New-Item -ItemType Directory -Path "$work\site"
        foreach ($name in $options.target, $options.witness) {
            $null = New-Website -Name $name -PhysicalPath "$work\site" -IPAddress '*' -Port $options.port -HostHeader $name -Ssl
            Set-WebBinding -Name $name -BindingInformation "*:$($options.port):$name" -PropertyName sslFlags -Value 1
        }
        $certificate = New-SelfSignedCertificate -DnsName $options.witness -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(2)
        (Get-WebBinding -Name $options.witness -Protocol https).AddSslCertificate($certificate.Thumbprint, 'My')
        $result.thumbprint = $certificate.Thumbprint
        $result.certificate = [Convert]::ToBase64String($certificate.RawData)
    }
    'bindings' {
        Import-Module WebAdministration
        foreach ($name in $options.target, $options.witness) {
            $binding = Get-WebBinding -Name $name -Protocol https
            $result[$name] = [ordered]@{
                information = $binding.bindingInformation
                hash = [string]$binding.certificateHash
                store = [string]$binding.certificateStoreName
                sslFlags = [int]$binding.sslFlags
                httpSys = Get-HttpBinding $name
            }
        }
    }
    'key' { $result = Test-KeyExport (Get-Item -LiteralPath "Cert:\LocalMachine\My\$($options.thumbprint)") }
    'cleanup' {
        # Removes the names, certificates and folders of this test, and nothing else.
        Import-Module WebAdministration
        if (Get-AgentService) {
            $uninstall = Invoke-Installer $package @('--uninstall')
            if ($uninstall.ExitCode -ne 0 -or (Get-AgentService) -or (Test-Path -LiteralPath $appRoot)) { throw 'the documented uninstallation failed' }
        }
        $names = @($options.target, $options.witness)
        foreach ($name in $names) {
            if (Test-Path -LiteralPath "IIS:\Sites\$name") { Remove-Website -Name $name }
            if (Get-HttpBinding $name) { Invoke-Native netsh.exe @('http', 'delete', 'sslcert', "hostnameport=${name}:$($options.port)") }
        }
        foreach ($path in $options.certificates) {
            if (-not (Test-Path -LiteralPath "Cert:\LocalMachine\$path")) { continue }
            if ($path.StartsWith('My\')) { Remove-Item -LiteralPath "Cert:\LocalMachine\$path" -DeleteKey }
            else { Remove-Item -LiteralPath "Cert:\LocalMachine\$path" }
        }
        # The uninstaller keeps the state, which administrators cannot open completely.
        # This test created it: 'prepare' refuses a server that already has one.
        if (Test-Path -LiteralPath $installRoot) {
            $null = Invoke-AsSystem "$env:SystemRoot\System32\cmd.exe" "/d /c rd /s /q `"$installRoot`""
        }
        Remove-Item -LiteralPath $options.acmeHome -Recurse -Force
        $result.certificates = @(Get-Certificates)
        $result.sites = @(Get-ChildItem -LiteralPath IIS:\Sites | ForEach-Object { $_.Name })
        $result.leftovers = @(
            $names | Where-Object { (Test-Path -LiteralPath "IIS:\Sites\$_") -or (Get-HttpBinding $_) }
            $options.certificates | Where-Object { Test-Path -LiteralPath "Cert:\LocalMachine\$_" }
            $installRoot, $options.acmeHome | Where-Object { Test-Path -LiteralPath $_ }
        )
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
$result | ConvertTo-Json -Depth 5 -Compress
