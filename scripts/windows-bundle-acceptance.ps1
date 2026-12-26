#Requires -Version 5.1
# Installs, repairs and uninstalls one exact Windows amd64 agent package with
# bundled Node.js on a disposable Windows Server, then writes a report bound to
# the tested bytes. Runs in Windows PowerShell 5.1 so that it covers Server 2019.
# -UnsignedTest skips the publisher checks; its report can never qualify a package.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CandidateDirectory,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')][string]$Version,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$ReportPath,
    [switch]$UnsignedTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$serviceName = 'TokenTimerAgent'
$servers = @{
    17763 = 'windows-server-2019'
    20348 = 'windows-server-2022'
    26100 = 'windows-server-2025'
}
$archiveName = "tokentimer-agent-$Version-windows-amd64.tgz"
$assetNames = [ordered]@{
    archive   = $archiveName
    checksum  = "$archiveName.sha256"
    sbom      = "tokentimer-agent-$Version-windows-amd64.cdx.json"
    inventory = "tokentimer-agent-$Version-windows-amd64.inventory.json"
}
if (-not $UnsignedTest) {
    $assetNames.inventorySignature = "$($assetNames.inventory).p7"
    $assetNames.receipt = 'windows-bundle-authenticode.json'
}

# Present in every TokenTimer signing certificate, and expected by verify-agent.ps1.
$publisherId = '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730'

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-CertificateSha256($Certificate) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Certificate.RawData)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-ArchiveChecksum([string]$Archive, [string]$ChecksumFile) {
    $expected = "$(Get-Sha256 $Archive)  $archiveName"
    if ((Get-Content -LiteralPath $ChecksumFile -Raw).Trim() -cne $expected) { throw 'archive checksum mismatch' }
}

# The installer checks its own runtime and helpers. Only this comparison covers
# every shipped file, JavaScript included, before anything runs.
function Assert-PackageInventory([string]$Root, $Inventory) {
    $expected = New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    foreach ($entry in $Inventory.files) { $expected.Add($entry.path, $entry.sha256) }
    foreach ($file in Get-ChildItem -LiteralPath $Root -Recurse -File -Force) {
        $path = $file.FullName.Substring($Root.Length + 1).Replace('\', '/')
        if (-not $expected.ContainsKey($path)) { throw "file is not in the inventory: $path" }
        if ((Get-Sha256 $file.FullName) -cne $expected[$path]) { throw "file differs from the inventory: $path" }
        $null = $expected.Remove($path)
    }
    if ($expected.Count) { throw "files are missing from the package: $(@($expected.Keys) -join ', ')" }
}

function Assert-Signature([string]$Path, [string]$PublisherSha256) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate) { throw "invalid signature: $Path" }
    if ((Get-CertificateSha256 $signature.SignerCertificate) -cne $PublisherSha256) { throw "unexpected publisher: $Path" }
}

function Assert-SignedPackage([string]$PackageRoot, $Receipt) {
    if ($Receipt.kind -cne 'windows-bundled-agent' -or $Receipt.status -cne 'passed' -or
        $Receipt.version -cne $Version -or $Receipt.sourceSha -cne $SourceCommit -or $Receipt.architecture -cne 'amd64') {
        throw 'signature receipt does not describe this package'
    }
    foreach ($role in @($assetNames.Keys | Where-Object { $_ -ne 'receipt' })) {
        $asset = $Receipt.assets.$role
        if ($asset.name -cne $assetNames[$role] -or $asset.sha256 -cne $assets[$role]) { throw "receipt does not match: $role" }
    }
    $signed = @($Receipt.files | ForEach-Object { $_.path }) + @($Receipt.runtime.path)
    $executable = @(Get-ChildItem -LiteralPath $PackageRoot -Recurse -File -Force |
        Where-Object { $_.Extension -in '.exe', '.ps1' } |
        ForEach-Object { $_.FullName.Substring($PackageRoot.Length + 1).Replace('\', '/') })
    if (Compare-Object $signed $executable -CaseSensitive) { throw 'signed files differ from the packaged executables and scripts' }
    foreach ($entry in @($Receipt.files) + @($Receipt.runtime)) {
        $path = Join-Path $PackageRoot $entry.path
        if ((Get-Sha256 $path) -cne $entry.sha256) { throw "file differs from the receipt: $($entry.path)" }
        Assert-Signature $path $entry.publisherSha256
    }
    foreach ($entry in $Receipt.files) {
        $certificate = (Get-AuthenticodeSignature -LiteralPath (Join-Path $PackageRoot $entry.path)).SignerCertificate
        $ids = $certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value }
        if ($ids -cnotcontains $publisherId -or $entry.publisherSha256 -cne $Receipt.inventoryPublisherSha256) {
            throw "not signed by TokenTimer: $($entry.path)"
        }
    }

    # Windows has checked the publisher certificate of the files above. The inventory
    # must be signed with that same certificate, as in the published guide.
    Add-Type -AssemblyName System.Security
    $cms = New-Object Security.Cryptography.Pkcs.SignedCms
    $cms.Decode([IO.File]::ReadAllBytes((Join-Path $candidate $assetNames.inventorySignature)))
    $cms.CheckSignature($true)
    $content = [Convert]::ToBase64String($cms.ContentInfo.Content)
    if ($cms.SignerInfos.Count -ne 1 -or
        $content -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $candidate $assetNames.inventory))) -or
        (Get-CertificateSha256 $cms.SignerInfos[0].Certificate) -cne $Receipt.inventoryPublisherSha256) {
        throw 'inventory signature does not match the inventory'
    }
}

function New-ProtectedDirectory([string]$Path) {
    $null = New-Item -ItemType Directory -Path $Path
    Invoke-Native icacls.exe @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/Q')
    Invoke-Native icacls.exe @($Path, '/setowner', '*S-1-5-32-544', '/T', '/Q')
}

function Invoke-Native([string]$Name, [string[]]$Arguments) {
    $output = & (Join-Path $env:SystemRoot "System32\$Name") @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed with exit code $LASTEXITCODE`: $output" }
}

function Expand-Package([string]$Archive, [string]$Destination) {
    New-ProtectedDirectory $Destination
    Invoke-Native tar.exe @('-xzf', $Archive, '-C', $Destination)
    Invoke-Native icacls.exe @($Destination, '/setowner', '*S-1-5-32-544', '/T', '/Q')
}

function Invoke-Installer([string]$PackageRoot, [string[]]$Arguments, [string]$Token) {
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $PackageRoot 'scripts\install-agent.ps1'
    $previous = $ErrorActionPreference
    try {
        # Windows PowerShell turns redirected native stderr into errors.
        $ErrorActionPreference = 'Continue'
        $env:TOKENTIMER_AGENT_BOOTSTRAP_TOKEN = $Token
        $output = @(& $powershell -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $script @Arguments 2>&1 |
            ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
    } finally {
        $env:TOKENTIMER_AGENT_BOOTSTRAP_TOKEN = $null
        $ErrorActionPreference = $previous
    }
    $output | ForEach-Object { Write-Host "  | $_" }
    [pscustomobject]@{ ExitCode = $code; Output = $output -join "`n" }
}

function Invoke-AsSystem([string]$Program, [string]$Arguments) {
    $task = "TokenTimerAcceptance-$([Guid]::NewGuid().ToString('N'))"
    $log = "$work\$task.txt"
    $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') -Argument "/d /c `"`"$Program`" $Arguments > `"$log`" 2>&1`""
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal
    try {
        Start-ScheduledTask -TaskName $task
        # 267009 means still running and 267011 not started yet.
        Wait-Until 'command run as SYSTEM' 300 { (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult -notin 267009, 267011 }
        $code = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    $output = @(Get-Content -LiteralPath $log)
    $output | ForEach-Object { Write-Host "  | $_" }
    [pscustomobject]@{ ExitCode = $code; Output = $output -join "`n" }
}

# Runs the installer as an account other than the one that installed the agent.
function Invoke-InstallerAsSystem([string]$PackageRoot, [string[]]$Arguments) {
    Invoke-AsSystem (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') (
        "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$PackageRoot\scripts\install-agent.ps1`" $($Arguments -join ' ')")
}

# Adds a folder to the state exactly as the running agent does for its own data:
# created by SYSTEM and restricted with the packaged permission code.
function Add-AgentPrivateFolder([string]$PackageRoot, [string]$Path) {
    $script = "$work\private-folder.js"
    [IO.File]::WriteAllText($script, @'
const fs = require("node:fs");
const [, , platform, folder] = process.argv;
fs.mkdirSync(folder);
require(platform).applyRestrictivePermissions(folder, { kind: "directory" });
fs.writeFileSync(`${folder}/entry.json`, "{}");
'@)
    $result = Invoke-AsSystem "$PackageRoot\runtime\amd64\node.exe" "`"$script`" `"$PackageRoot\src\platform\index.js`" `"$Path`""
    if ($result.ExitCode -ne 0) { throw 'could not create a private agent folder' }
}

function Assert-InstallerRefusal($Result, [string]$Reason) {
    if ($Result.ExitCode -eq 0) { throw "installer accepted what it must refuse: $Reason" }
    # PowerShell wraps redirected error lines at the console width.
    if (($Result.Output -replace '\s+', ' ') -notmatch $Reason) { throw "installer refused for another reason than: $Reason" }
}

function Wait-Until([string]$What, [int]$Seconds, [scriptblock]$Condition) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $Condition) { return }
        Start-Sleep -Seconds 1
    }
    throw "timed out: $What"
}

function Get-AgentService { Get-CimInstance Win32_Service -Filter "Name='$serviceName'" }

function Get-AgentProcess {
    Get-CimInstance Win32_Process | Where-Object {
        $_.ExecutablePath -and $_.ExecutablePath.StartsWith("$appRoot\", [StringComparison]::OrdinalIgnoreCase)
    }
}

function Get-Status { Invoke-RestMethod -Uri "$apiUrl/acceptance/status" -UseBasicParsing -TimeoutSec 10 }

function Get-RegisteredPath {
    foreach ($key in 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKCU:\Environment') {
        (Get-Item -LiteralPath $key).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    }
}

function Assert-NoSystemNode {
    $folders = @((@($env:PATH) + @(Get-RegisteredPath)) -join ';' -split ';' | Where-Object { $_ } |
        ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).Trim('"') })
    foreach ($folder in $folders + @("$env:ProgramFiles\nodejs", "${env:ProgramFiles(x86)}\nodejs")) {
        if ([IO.File]::Exists("$folder\node.exe")) { throw "Node.js is installed on this server: $folder" }
    }
}

function Assert-AgentRunning {
    $service = Get-AgentService
    $hostExe = "$appRoot\bin\tokentimer-agent-host-amd64.exe"
    if (-not $service -or $service.State -ne 'Running' -or $service.StartName -ne 'LocalSystem') { throw 'agent service is not running as LocalSystem' }
    if (-not $service.PathName.StartsWith("`"$hostExe`" ", [StringComparison]::OrdinalIgnoreCase) -or
        $service.PathName.IndexOf("`"$appRoot\runtime\amd64\node.exe`"", [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "agent service does not use explicit paths in the installed package: $($service.PathName)"
    }
    $checks.serviceRunning = $true
    $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($service.ProcessId)" | Where-Object { $_.Name -eq 'node.exe' })
    if ($children.Count -ne 1 -or $children[0].ExecutablePath -ine "$appRoot\runtime\amd64\node.exe") { throw 'agent does not run with the bundled Node.js' }
    $pinned = @($inventory.files | Where-Object { $_.path -ceq 'package/runtime/amd64/node.exe' })
    if ($pinned.Count -ne 1 -or (Get-Sha256 $children[0].ExecutablePath) -cne $pinned[0].sha256) { throw 'installed Node.js differs from the package' }
    $checks.bundledRuntime = $true
}

# Administrators cannot read the credential, so compare its metadata. The control
# plane accepts only the first credential, which proves that the content is kept.
function Get-StateSnapshot {
    foreach ($name in 'config.json', 'credential') {
        $item = Get-Item -LiteralPath "$installRoot\state\$name" -Force
        '{0}|{1}|{2}' -f $name, $item.Length, $item.LastWriteTimeUtc.Ticks
    }
}

function Assert-Uninstalled([string[]]$State) {
    if (Get-AgentService) { throw 'agent service is still registered' }
    if (Test-Path -LiteralPath $appRoot) { throw 'agent application is still installed' }
    if (Get-AgentProcess) { throw 'an agent process is still running' }
    if (Compare-Object $State @(Get-StateSnapshot)) { throw 'agent state changed' }
}

function Assert-SameAgent([string]$Action, $Before, [string[]]$State) {
    Assert-AgentRunning
    Wait-Until "heartbeats after $Action" 120 { (Get-Status).heartbeats -ge $Before.heartbeats + 2 }
    $after = Get-Status
    if ($after.registrations -ne 1 -or $after.rejected -ne 0 -or $after.agentId -cne $agent.agentId) { throw "$Action did not keep the agent identity" }
    if (Compare-Object $State @(Get-StateSnapshot)) { throw "$Action changed the agent state" }
}

function Assert-Repaired($Result, $Before, [string[]]$State) {
    if ($Result.ExitCode -ne 0) { throw "repair failed with exit code $($Result.ExitCode)" }
    Assert-SameAgent 'repair' $Before $State
}

function Assert-MachineUntouched {
    if (Get-AgentService) { throw 'the agent service is registered' }
    foreach ($path in $installRoot, "$env:ProgramData\TokenTimerAgent") {
        if (Test-Path -LiteralPath $path) { throw "existing agent files: $path" }
    }
}

$checks = [ordered]@{}
foreach ($name in 'signatures', 'noSystemNode', 'refusals', 'freshInstall', 'serviceRunning', 'bundledRuntime',
    'heartbeat', 'discovery', 'pathUnchanged', 'restart', 'repair', 'uninstall') { $checks[$name] = $false }
$assets = [ordered]@{}
$system = $null
$status = 'failed'
$controlPlane = $null
$certificate = $null
$installRoot = Join-Path $env:ProgramFiles 'TokenTimerAgent'
$appRoot = "$installRoot\app"
$work = Join-Path $env:ProgramFiles ('TokenTimerAgentAcceptance-' + [Guid]::NewGuid().ToString('N'))
$candidate = (Resolve-Path -LiteralPath $CandidateDirectory).ProviderPath

# This test installs a service and leaves the agent state behind.
$os = Get-CimInstance Win32_OperatingSystem
$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if ($env:TT_WINDOWS_BUNDLE_DISPOSABLE_HOST -cne '1') { throw 'set TT_WINDOWS_BUNDLE_DISPOSABLE_HOST=1 on a disposable server only' }
if ($os.ProductType -eq 1 -or -not $servers.ContainsKey([int]$os.BuildNumber)) { throw 'Windows Server 2019, 2022 or 2025 is required' }
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -cne 'AMD64') { throw 'an amd64 server is required' }
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'an elevated session is required' }
if (Test-Path -LiteralPath $ReportPath) { throw 'the report already exists' }
$system = $servers[[int]$os.BuildNumber]
Assert-MachineUntouched

try {
    Write-Host "== $system, build $($os.BuildNumber), agent $Version"
    Assert-NoSystemNode
    $checks.noSystemNode = $true
    $registeredPath = @(Get-RegisteredPath)

    foreach ($role in $assetNames.Keys) { $assets[$role] = Get-Sha256 (Join-Path $candidate $assetNames[$role]) }
    $archive = Join-Path $candidate $archiveName
    Assert-ArchiveChecksum $archive (Join-Path $candidate $assetNames.checksum)
    $inventory = Get-Content -LiteralPath (Join-Path $candidate $assetNames.inventory) -Raw | ConvertFrom-Json
    if ($inventory.version -cne $Version -or $inventory.sourceCommit -cne $SourceCommit -or $inventory.architecture -cne 'amd64' -or
        $inventory.archive.sha256 -cne $assets.archive -or $inventory.sbom.sha256 -cne $assets.sbom) {
        throw 'inventory does not describe this package'
    }
    New-ProtectedDirectory $work
    Expand-Package $archive "$work\verified"
    $package = "$work\verified\package"
    Assert-PackageInventory "$work\verified" $inventory
    if (-not $UnsignedTest) {
        Assert-SignedPackage $package (Get-Content -LiteralPath (Join-Path $candidate $assetNames.receipt) -Raw | ConvertFrom-Json)
        $checks.signatures = $true
    }

    Write-Host '== Start the loopback control plane'
    $null = New-Item -ItemType Directory -Path "$work\control-plane"
    $node = "$work\control-plane\node.exe"
    Copy-Item -LiteralPath "$package\runtime\amd64\node.exe" -Destination $node
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows-bundle-control-plane.js') -Destination "$work\control-plane"
    $token = 'ttboot_' + [Guid]::NewGuid().ToString('N')
    try {
        $env:TT_ACCEPTANCE_BOOTSTRAP_TOKEN = $token
        $controlPlane = Start-Process -FilePath $node -PassThru -WindowStyle Hidden -ArgumentList @(
            "`"$work\control-plane\windows-bundle-control-plane.js`"", "`"$work\control-plane\port.txt`"")
    } finally { $env:TT_ACCEPTANCE_BOOTSTRAP_TOKEN = $null }
    Wait-Until 'control plane start' 30 { (Test-Path "$work\control-plane\port.txt") -and (Get-Item "$work\control-plane\port.txt").Length }
    $apiUrl = "http://127.0.0.1:$(Get-Content -LiteralPath "$work\control-plane\port.txt" -Raw)"
    $install = @('--api-url', $apiUrl, '--workspace-id', [Guid]::NewGuid().ToString(), '--allow-insecure-local-http')

    Write-Host '== Refuse a wrong checksum and modified packages'
    $damaged = "$work\$archiveName"
    $bytes = [IO.File]::ReadAllBytes($archive)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes($damaged, $bytes)
    $refused = $false
    try { Assert-ArchiveChecksum $damaged (Join-Path $candidate $assetNames.checksum) } catch { $refused = $_.Exception.Message -ceq 'archive checksum mismatch' }
    if (-not $refused) { throw 'a wrong checksum was accepted' }
    Expand-Package $archive "$work\modified"
    Add-Content -LiteralPath "$work\modified\package\src\index.js" -Value '// modified'
    $refused = $false
    try { Assert-PackageInventory "$work\modified" $inventory } catch { $refused = $_.Exception.Message -ceq 'file differs from the inventory: package/src/index.js' }
    if (-not $refused) { throw 'a modified package file was accepted' }
    Expand-Package $archive "$work\runtime"
    $stream = [IO.File]::OpenWrite("$work\runtime\package\runtime\amd64\node.exe")
    try { $null = $stream.Seek(0, 'End'); $stream.WriteByte(0) } finally { $stream.Dispose() }
    Assert-InstallerRefusal (Invoke-Installer "$work\runtime\package" $install $token) 'packaged runtime checksum mismatch'
    if (-not $UnsignedTest) {
        Add-Content -LiteralPath "$work\modified\package\scripts\install-agent.ps1" -Value '# modified'
        if ((Get-AuthenticodeSignature -LiteralPath "$work\modified\package\scripts\install-agent.ps1").Status -eq 'Valid') { throw 'a modified signed script was accepted' }
    }
    Assert-MachineUntouched
    $checks.refusals = $true

    Write-Host '== Install on a server without Node.js'
    $certificate = New-SelfSignedCertificate -Subject "CN=tokentimer-acceptance-$([Guid]::NewGuid())" -CertStoreLocation Cert:\LocalMachine\My
    $fingerprint = Get-CertificateSha256 $certificate
    $result = Invoke-Installer $package $install $token
    if ($result.ExitCode -ne 0) { throw "fresh installation failed with exit code $($result.ExitCode)" }
    $checks.freshInstall = $true
    Assert-AgentRunning
    Wait-Until 'registration and heartbeats' 120 { $value = Get-Status; $value.registrations -eq 1 -and $value.heartbeats -ge 2 }
    $agent = Get-Status
    if ($agent.agentVersion -cne $Version) { throw 'the control plane saw another agent version' }
    $checks.heartbeat = $true
    Wait-Until 'certificate discovery' 180 { (Get-Status).observedFingerprints -ccontains $fingerprint }
    $checks.discovery = $true
    Wait-Until 'bootstrap token removal' 30 {
        $environment = (Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName").GetValue('Environment', @())
        -not (@($environment) -match 'TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=')
    }

    Write-Host '== Restart the service'
    $state = @(Get-StateSnapshot)
    Stop-Service -Name $serviceName
    Wait-Until 'agent stop' 60 { -not (Get-AgentProcess) }
    # No agent runs here, so every later heartbeat comes from the new process.
    $before = Get-Status
    $hostLog = Join-Path $installRoot 'state\host.log'
    $logOffset = (Get-Item -LiteralPath $hostLog).Length
    Start-Service -Name $serviceName
    Assert-SameAgent 'restart' $before $state
    # Read only this start. The service log can contain private operational data.
    $stream = [IO.File]::Open($hostLog, 'Open', 'Read', 'ReadWrite')
    try {
        $stream.Position = $logOffset
        $reader = [IO.StreamReader]::new($stream)
        try { $restartLog = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    if ($restartLog -notmatch 'started child pid=\d+') { throw 'no service startup record after restart' }
    if ($restartLog -match 'could not confirm the Windows service registry') {
        throw 'the registered agent warned about a bootstrap token already removed'
    }
    $checks.restart = $true

    Write-Host '== Repair a damaged application with the same package'
    $processId = (Get-AgentService).ProcessId
    Assert-InstallerRefusal (Invoke-Installer $package $install $token) 'existing'
    if ((Get-AgentService).ProcessId -ne $processId) { throw 'a refused installation changed the running service' }
    Stop-Service -Name $serviceName
    Wait-Until 'agent stop' 60 { -not (Get-AgentProcess) }
    Remove-Item -LiteralPath "$appRoot\runtime\amd64\node.exe" -Force
    $result = Invoke-Installer $package @('--uninstall')
    if ($result.ExitCode -ne 0) { throw "uninstalling a damaged application failed with exit code $($result.ExitCode)" }
    Assert-Uninstalled $state
    # The kept state belongs to one package: another one would be an upgrade.
    Assert-InstallerRefusal (Invoke-Installer "$work\modified\package" $install) 'installed package differs from this package'
    Assert-Uninstalled $state
    # An agent that has worked keeps folders that administrators cannot open.
    $private = "$installRoot\state\acceptance-private"
    Add-AgentPrivateFolder $package $private
    $before = Get-Status
    $result = Invoke-Installer $package $install
    Assert-Repaired $result $before $state
    if (($result.Output -replace '\s+', '') -notmatch [regex]::Escape(($private -replace '\s+', ''))) { throw 'repair did not report the folder that it could not check' }

    Write-Host '== Repair again from another administrative account'
    $result = Invoke-Installer $package @('--uninstall')
    if ($result.ExitCode -ne 0) { throw "uninstall before the second repair failed with exit code $($result.ExitCode)" }
    Assert-Uninstalled $state
    # The state grants access to the account that installed the agent. The repair
    # must recognize that account from the install record.
    $installer = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $granted = (Get-Item -LiteralPath "$installRoot\state" -Force).GetAccessControl().GetAccessRules($true, $true, $installer.GetType())
    if ($granted.IdentityReference.Value -notcontains $installer.Value) { throw 'the state does not cover a repair by another account' }
    $before = Get-Status
    Assert-Repaired (Invoke-InstallerAsSystem $package $install) $before $state
    $checks.repair = $true

    Write-Host '== Uninstall'
    $result = Invoke-Installer $package @('--uninstall')
    if ($result.ExitCode -ne 0) { throw "uninstall failed with exit code $($result.ExitCode)" }
    Assert-Uninstalled $state
    $checks.uninstall = $true
    if (Compare-Object $registeredPath @(Get-RegisteredPath)) { throw 'the registered PATH changed' }
    Assert-NoSystemNode
    $checks.pathUnchanged = $true
    $status = 'passed'
} catch {
    Write-Host "== FAILED: $($_.Exception.Message) ($($_.InvocationInfo.ScriptLineNumber))"
    throw
} finally {
    if ($controlPlane) { Stop-Process -Id $controlPlane.Id -Force -ErrorAction SilentlyContinue }
    if ($certificate) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($certificate.Thumbprint)" -DeleteKey -ErrorAction SilentlyContinue }
    $report = [ordered]@{
        schemaVersion = 1
        kind = 'windows-bundled-agent-acceptance'
        status = $status
        signed = -not $UnsignedTest
        system = $system
        build = [int]$os.BuildNumber
        sourceSha = $SourceCommit
        version = $Version
        architecture = 'amd64'
        assets = $assets
        checks = $checks
    }
    [IO.File]::WriteAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath),
        ($report | ConvertTo-Json -Depth 4))
    Write-Host "== Report: $status"
}
