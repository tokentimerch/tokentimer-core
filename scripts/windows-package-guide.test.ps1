<# Runs the exact check published in docs/certops/agent/windows/verify-archive.md,
and the signature checks of the acceptance test, on small synthetic packages. The inventory signatures are real and use temporary
certificates kept in memory. Get-AuthenticodeSignature is simulated, so nothing is
added to a certificate store. Run with Windows PowerShell 5.1 and PowerShell 7. #>
$ErrorActionPreference = 'Stop'
$guide = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\docs\certops\agent\windows\verify-archive.md'))
$section = $guide.Substring($guide.IndexOf('## Check a package with bundled Node.js'))
$block = [regex]::Match($section, '(?s)```powershell\r?\n(.*?)\r?\n```').Groups[1].Value
$publisherId = [regex]::Match($block, "\`$publisherId = '([0-9.]+)'").Groups[1].Value
if (!$publisherId -or $block.IndexOf("'X.Y.Z'") -lt 0) { throw 'The guide no longer contains the expected check' }
$block = $block.Replace("'X.Y.Z'", "'1.2.3'")
$acceptance = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows-bundle-acceptance.ps1'))
if ($acceptance.IndexOf("'$publisherId'") -lt 0) { throw 'The acceptance test expects another publisher' }

Add-Type -AssemblyName System.Security
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$base = Join-Path ([IO.Path]::GetTempPath()) ('tokentimer-package-guide-' + [Guid]::NewGuid().ToString('N'))
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
$nodePath = 'package/runtime/amd64/node.exe'
$scriptPath = 'package/scripts/install-agent.ps1'
$codePath = 'package/src/index.js'

function New-TestPublisher([string]$Id) {
    $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest(
        'CN=TokenTimer test publisher', [Security.Cryptography.RSA]::Create(2048),
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $usages = New-Object Security.Cryptography.OidCollection
    foreach ($value in '1.3.6.1.5.5.7.3.3', $Id) { $null = $usages.Add((New-Object Security.Cryptography.Oid $value)) }
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($usages, $false)))
    $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
}

function Get-Digest([string]$Path) { (Get-FileHash -LiteralPath $Path).Hash.ToLower() }

function New-Signature([byte[]]$Content, $Certificate) {
    $cms = New-Object Security.Cryptography.Pkcs.SignedCms (New-Object Security.Cryptography.Pkcs.ContentInfo (, $Content))
    $signer = New-Object Security.Cryptography.Pkcs.CmsSigner $Certificate
    $signer.IncludeOption = 'EndCertOnly'
    $signer.DigestAlgorithm = New-Object Security.Cryptography.Oid '2.16.840.1.101.3.4.2.1'
    $cms.ComputeSignature($signer)
    , $cms.Encode()
}

# Writes the four downloads from the package files. Without a certificate, the
# existing signature is kept, as it would be by someone who cannot sign.
function Write-Downloads([string]$Case, $Certificate, [string]$Version = '1.2.3') {
    $name = "$Case\tokentimer-agent-1.2.3-windows-amd64"
    & $tar -czf "$name.tgz" -C "$Case\files" package
    if ($LASTEXITCODE) { throw 'Could not create the test package' }
    [IO.File]::WriteAllText("$name.cdx.json", '{}')
    $root = "$Case\files"
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
            @{ path = $_.FullName.Substring($root.Length + 1).Replace('\', '/'); sha256 = Get-Digest $_.FullName } })
    $json = @{ version = $Version; architecture = 'amd64'; files = $files
        archive = @{ sha256 = Get-Digest "$name.tgz" }; sbom = @{ sha256 = Get-Digest "$name.cdx.json" } } | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText("$name.inventory.json", $json)
    if ($Certificate) {
        [IO.File]::WriteAllBytes("$name.inventory.json.p7", (New-Signature ([IO.File]::ReadAllBytes("$name.inventory.json")) $Certificate))
    }
}

$publisher = New-TestPublisher $publisherId
$samePublisherId = New-TestPublisher $publisherId
$otherPublisher = New-TestPublisher '1.3.6.1.4.1.311.97.1.2.3.4'
$nodePublisher = New-TestPublisher '1.3.6.1.4.1.311.97.5.6.7.8'

function Get-AuthenticodeSignature([string]$LiteralPath) {
    $path = $LiteralPath.Substring($LiteralPath.IndexOf('\package\') + 1).Replace('\', '/')
    $result = $script:signatures[$path]
    if (!$result) { return [pscustomobject]@{ Status = 'NotSigned'; TimeStamperCertificate = $null; SignerCertificate = $null } }
    [pscustomobject]$result
}
# Without elevation, the real command would lock this test out of its own files.
if (!$elevated) { function icacls { $global:LASTEXITCODE = 0 } }

function New-Case {
    $case = Join-Path $base ([Guid]::NewGuid().ToString('N'))
    foreach ($path in $nodePath, $scriptPath, $codePath) {
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent "$case\files\$path"))
        [IO.File]::WriteAllText("$case\files\$path", "content of $path")
    }
    $valid = @{ Status = 'Valid'; TimeStamperCertificate = $publisher }
    $script:signatures = @{ $scriptPath = $valid + @{ SignerCertificate = $publisher }; $nodePath = $valid + @{ SignerCertificate = $nodePublisher } }
    Write-Downloads $case $publisher
    $case
}

$script:checks = 0
function Test-Guide([string]$Name, [string]$Refusal, [scriptblock]$Change) {
    $case = New-Case
    if ($Change) { . $Change }
    $null = [IO.Directory]::CreateDirectory("$case\installed")
    $programFiles = $env:ProgramFiles
    $message = $null
    $output = @()
    Push-Location -LiteralPath $case
    try {
        $env:ProgramFiles = "$case\installed"
        $output = @(& ([scriptblock]::Create($block)))
    } catch { $message = $_.Exception.Message } finally {
        $env:ProgramFiles = $programFiles
        Pop-Location
    }
    $verified = @($output | Where-Object { "$_" -like 'Verified. Install from *\package' }).Count -eq 1
    if ($Refusal) {
        if ($verified -or !$message -or $message -notmatch $Refusal) { throw "${Name}: expected '$Refusal', got '$message'" }
    } elseif (!$verified -or $message) { throw "${Name}: expected a verified package, got '$message'" }
    $script:checks++
}

# The acceptance test runs with a signed package only during the final
# qualification. Exercise its signature checks here, before that.
$parsed = [Management.Automation.Language.Parser]::ParseInput($acceptance, [ref]$null, [ref]$null)
foreach ($function in 'Get-Sha256', 'Get-CertificateSha256', 'Assert-Signature', 'Assert-SignedPackage') {
    $definition = $parsed.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $function }, $true)
    Invoke-Expression $definition.Extent.Text
}
$Version = '1.2.3'
$SourceCommit = 'a' * 40
$assetNames = [ordered]@{ archive = "tokentimer-agent-$Version-windows-amd64.tgz"; inventory = "tokentimer-agent-$Version-windows-amd64.inventory.json"
    inventorySignature = "tokentimer-agent-$Version-windows-amd64.inventory.json.p7"; receipt = 'windows-bundle-authenticode.json' }

# The receipt always describes the tested files, so only the signatures can refuse them.
function Test-Acceptance([string]$Name, [string]$Refusal, [scriptblock]$Change) {
    $case = New-Case
    $inventorySigner = $publisher
    if ($Change) { . $Change }
    $candidate = $case
    $assets = @{}
    foreach ($role in 'archive', 'inventory', 'inventorySignature') { $assets[$role] = Get-Digest "$case\$($assetNames[$role])" }
    $entry = { param($Path) @{ path = $Path.Substring('package/'.Length); sha256 = Get-Digest "$case\files\$Path"
            publisherSha256 = Get-CertificateSha256 $script:signatures[$Path].SignerCertificate } }
    $receipt = @{ kind = 'windows-bundled-agent'; status = 'passed'; version = $Version; sourceSha = $SourceCommit; architecture = 'amd64'
        assets = @{ archive = @{ name = $assetNames.archive; sha256 = $assets.archive }; inventory = @{ name = $assetNames.inventory; sha256 = $assets.inventory }
            inventorySignature = @{ name = $assetNames.inventorySignature; sha256 = $assets.inventorySignature } }
        files = @(& $entry $scriptPath); runtime = & $entry $nodePath; inventoryPublisherSha256 = Get-CertificateSha256 $inventorySigner
    } | ConvertTo-Json -Depth 5 | ConvertFrom-Json
    $message = $null
    Set-StrictMode -Version Latest # As in the acceptance test.
    try { $null = Assert-SignedPackage "$case\files\package" $receipt } catch { $message = $_.Exception.Message }
    if ($Refusal) { if (!$message -or $message -notmatch $Refusal) { throw "${Name}: expected '$Refusal', got '$message'" } }
    elseif ($message) { throw "${Name}: refused with '$message'" }
    $script:checks++
}

try {
    Test-Acceptance 'acceptance: signed package' ''
    Test-Acceptance 'acceptance: modified code, kept signature' 'inventory signature does not match' {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case
    }
    Test-Acceptance 'acceptance: inventory signed with another certificate' 'not signed by TokenTimer' {
        $inventorySigner = $samePublisherId
        Write-Downloads $case $samePublisherId
    }
    Test-Acceptance 'acceptance: package signed by another publisher' 'not signed by TokenTimer' {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        $inventorySigner = $otherPublisher
        Write-Downloads $case $otherPublisher
    }
    Test-Acceptance 'acceptance: signature without a timestamp' 'invalid signature' { $script:signatures[$scriptPath].TimeStamperCertificate = $null }
    Test-Guide 'signed package' ''
    Test-Guide 'modified code, recomputed checksums, kept signature' 'The inventory differs from its signature' {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case
    }
    Test-Guide 'modified code, signed again with the same publisher ID in another certificate' 'Unexpected publisher' {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case $samePublisherId
    }
    Test-Guide 'package fully signed by another trusted publisher' 'Unexpected publisher' {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        Write-Downloads $case $otherPublisher
    }
    Test-Guide 'no file signed by TokenTimer' 'No file signed by TokenTimer was found' {
        Remove-Item -LiteralPath "$case\files\$scriptPath"
        Write-Downloads $case $otherPublisher
    }
    Test-Guide 'older package under the new name' 'The inventory describes another package' { Write-Downloads $case $publisher '1.2.2' }
    Test-Guide 'archive replaced after signing' 'The package differs from the inventory' {
        Add-Content -LiteralPath "$case\tokentimer-agent-1.2.3-windows-amd64.tgz" -Value 'x'
    }
    Test-Guide 'SBOM replaced after signing' 'The SBOM differs from the inventory' {
        Add-Content -LiteralPath "$case\tokentimer-agent-1.2.3-windows-amd64.cdx.json" -Value 'x'
    }
    Test-Guide 'damaged inventory signature' '.' {
        $signature = "$case\tokentimer-agent-1.2.3-windows-amd64.inventory.json.p7"
        $bytes = [IO.File]::ReadAllBytes($signature)
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes($signature, $bytes)
    }
    Test-Guide 'unsigned script' 'Invalid timestamped signature' { $script:signatures.Remove($scriptPath) }
    Test-Guide 'signature without a timestamp' 'Invalid timestamped signature' { $script:signatures[$scriptPath].TimeStamperCertificate = $null }
    Test-Guide 'invalid Node.js signature' 'Invalid timestamped signature' { $script:signatures[$nodePath].Status = 'HashMismatch' }
} finally {
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
"Windows package guide: $($script:checks) checks passed (PowerShell $($PSVersionTable.PSVersion), elevated: $elevated)"
