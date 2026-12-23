<# Runs the exact checks published in docs/certops/agent/windows/verify-archive.md,
the commands of the dashboard and the signature checks of the acceptance test, on small
synthetic packages. The inventory signatures are real and use temporary
certificates kept in memory. Get-AuthenticodeSignature is simulated, so nothing is
added to a certificate store. Run with Windows PowerShell 5.1 and PowerShell 7. #>
$ErrorActionPreference = 'Stop'
$guide = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\docs\certops\agent\windows\verify-archive.md'))
function Get-PublishedCheck([string]$Heading) {
    $section = $guide.Substring($guide.IndexOf("## $Heading"))
    [regex]::Match($section, '(?s)```powershell\r?\n(.*?)\r?\n```').Groups[1].Value
}
$bundledCheck = Get-PublishedCheck 'Check a package with bundled Node.js'
$genericCheck = Get-PublishedCheck 'Check a signed package'
$receiptCheck = Get-PublishedCheck 'Check versions 0.21.0 to 0.23.0'
$publisherId = [regex]::Match($bundledCheck, "\`$publisherId = '([0-9.]+)'").Groups[1].Value
foreach ($check in $bundledCheck, $genericCheck) {
    if (!$publisherId -or $check.IndexOf("`$publisherId = '$publisherId'") -lt 0 -or $check.IndexOf("'X.Y.Z'") -lt 0) {
        throw 'The guide no longer contains the expected check'
    }
}
$bundledCheck = $bundledCheck.Replace("'X.Y.Z'", "'1.2.3'")
$genericCheck = $genericCheck.Replace("'X.Y.Z'", "'1.2.3'")
# The commands that the dashboard shows for a release with an inventory, and for one without.
$config = ([Uri](Join-Path $PSScriptRoot '..\apps\dashboard\src\components\onboarding\certopsConfig.js')).AbsoluteUri
$dashboard = node --input-type=module -e "const { buildWindowsPackageSteps: steps } = await import(process.argv[1]); console.log(JSON.stringify(['1.2.3', '0.23.0'].map(version => steps(version))))" $config | ConvertFrom-Json
if ($LASTEXITCODE -or $dashboard[0].authenticode.IndexOf("'$publisherId'") -lt 0) { throw 'The dashboard expects another publisher' }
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

# Writes the downloads from the package files. Without a certificate, the
# existing signature is kept, as it would be by someone who cannot sign.
function Write-Downloads([string]$Case, $Certificate, [string]$Version = '1.2.3', [string]$Architecture = $script:architecture) {
    $name = "$Case\$($script:packageName)"
    & $tar -czf "$name.tgz" -C "$Case\files" package
    if ($LASTEXITCODE) { throw 'Could not create the test package' }
    $root = "$Case\files"
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
            @{ path = $_.FullName.Substring($root.Length + 1).Replace('\', '/'); sha256 = Get-Digest $_.FullName } })
    $inventory = @{ version = $Version; architecture = $Architecture; files = $files; archive = @{ sha256 = Get-Digest "$name.tgz" } }
    if ($script:architecture -ceq 'generic') {
        [IO.File]::WriteAllText("$name.tgz.sha256", "$($inventory.archive.sha256)  $($script:packageName).tgz`n")
        $programs = @($files | Where-Object { $_.path -match '\.(exe|ps1)$' } | ForEach-Object {
                @{ path = $_.path.Substring('package/'.Length); sha256 = $_.sha256; publisherSha256 = Get-CertificateSha256 $script:signatures[$_.path].SignerCertificate } })
        [IO.File]::WriteAllText("$Case\windows-authenticode.json", (@{ status = 'passed'; version = $script:packageVersion
                    archiveSha256 = $inventory.archive.sha256; files = $programs } | ConvertTo-Json -Depth 4))
    } else {
        [IO.File]::WriteAllText("$name.cdx.json", '{}')
        $inventory.sbom = @{ sha256 = Get-Digest "$name.cdx.json" }
    }
    [IO.File]::WriteAllText("$name.inventory.json", ($inventory | ConvertTo-Json -Depth 4))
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
    if (!$result) { return [pscustomobject]@{ Status = 'NotSigned'; SignatureType = 'None'; TimeStamperCertificate = $null; SignerCertificate = $null } }
    [pscustomobject]$result
}
# Without elevation, the real command would lock this test out of its own files.
if (!$elevated) { function icacls { $global:LASTEXITCODE = 0 } }

# Selects the package that New-Case builds: with bundled Node.js, or generic.
function Set-Package([string]$Architecture, [string]$Version = '1.2.3') {
    $script:architecture = $Architecture
    $script:packageVersion = $Version
    $script:packageName = "tokentimer-agent-$Version" + $(if ($Architecture -ceq 'amd64') { '-windows-amd64' })
}

function New-Case {
    $case = Join-Path $base ([Guid]::NewGuid().ToString('N'))
    $script:signatures = @{}
    foreach ($path in $nodePath, $scriptPath, $codePath) {
        if ($path -ceq $nodePath -and $script:architecture -ceq 'generic') { continue }
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent "$case\files\$path"))
        [IO.File]::WriteAllText("$case\files\$path", "content of $path")
    }
    $valid = @{ Status = 'Valid'; SignatureType = 'Authenticode'; TimeStamperCertificate = $publisher }
    $script:signatures[$scriptPath] = $valid + @{ SignerCertificate = $publisher }
    if ($script:architecture -ceq 'amd64') { $script:signatures[$nodePath] = $valid + @{ SignerCertificate = $nodePublisher } }
    Write-Downloads $case $publisher $script:packageVersion
    $case
}

$script:checks = 0
# Runs a published check in the download folder. $Verified recognizes its success.
function Test-Check([string]$Name, [string]$Refusal, [scriptblock]$Change, [string]$Check, [scriptblock]$Verified) {
    $case = New-Case
    if ($Change) { . $Change }
    $null = [IO.Directory]::CreateDirectory("$case\installed")
    $programFiles = $env:ProgramFiles
    $message = $null
    $output = @()
    Push-Location -LiteralPath $case
    try {
        $env:ProgramFiles = "$case\installed"
        $output = @(& ([scriptblock]::Create($Check)))
    } catch { $message = $_.Exception.Message } finally {
        $env:ProgramFiles = $programFiles
        Pop-Location
    }
    $accepted = [bool](. $Verified)
    if ($Refusal) {
        if ($accepted -or !$message -or $message -notmatch $Refusal) { throw "${Name}: expected '$Refusal', got '$message'" }
    } elseif (!$accepted -or $message) { throw "${Name}: expected a verified package, got '$message'" }
    $script:checks++
}

$guideVerified = { @($output | Where-Object { "$_" -like 'Verified. Install from *\package' }).Count -eq 1 }
$dashboardVerified = { $global:TtSignatureVerified }
function Test-Guide([string]$Name, [string]$Refusal, [scriptblock]$Change) {
    Test-Check "bundled: $Name" $Refusal $Change $bundledCheck $guideVerified
}

# The guide and the dashboard must refuse the same generic packages.
function Test-Generic([string]$Name, [string]$Refusal, [scriptblock]$Change) {
    Test-Check "guide: $Name" $Refusal $Change $genericCheck $guideVerified
    $global:TtSignatureVerified = $false
    Test-Check "dashboard: $Name" $Refusal $Change ($dashboard[0].verifyAndExtract, $dashboard[0].authenticode -join "`n") $dashboardVerified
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
    Set-Package amd64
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

    Set-Package generic
    Test-Generic 'signed package' ''
    Test-Generic 'modified code, recomputed checksum and receipt, kept inventory' 'The inventory describes another package' {
        $signed = [IO.File]::ReadAllBytes("$case\tokentimer-agent-1.2.3.inventory.json")
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case
        [IO.File]::WriteAllBytes("$case\tokentimer-agent-1.2.3.inventory.json", $signed)
    }
    Test-Generic 'modified code, recomputed checksum, receipt and inventory, kept signature' 'The inventory differs from its signature' {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case
    }
    Test-Generic 'modified code, signed again with the same publisher ID in another certificate' 'Unexpected publisher' {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '// modified'
        Write-Downloads $case $samePublisherId
    }
    Test-Generic 'package fully signed by another trusted publisher' 'Unexpected publisher' {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        Write-Downloads $case $otherPublisher
    }
    Test-Generic 'no file signed by TokenTimer' 'No file signed by TokenTimer was found|Missing signature evidence' {
        Remove-Item -LiteralPath "$case\files\$scriptPath"
        Write-Downloads $case $otherPublisher
    }
    Test-Generic 'file added after the inventory was signed' 'The extracted files differ from the inventory' {
        $name = "$case\tokentimer-agent-1.2.3"
        $inventory = [IO.File]::ReadAllText("$name.inventory.json") | ConvertFrom-Json
        [IO.File]::WriteAllText("$case\files\package\src\added.js", 'added')
        Write-Downloads $case
        $inventory.archive.sha256 = Get-Digest "$name.tgz"
        [IO.File]::WriteAllText("$name.inventory.json", ($inventory | ConvertTo-Json -Depth 4))
        [IO.File]::WriteAllBytes("$name.inventory.json.p7", (New-Signature ([IO.File]::ReadAllBytes("$name.inventory.json")) $publisher))
    }
    Test-Generic 'older package under the new name' 'The inventory describes another package' { Write-Downloads $case $publisher '1.2.2' }
    Test-Generic 'inventory of another package type' 'The inventory describes another package' { Write-Downloads $case $publisher '1.2.3' 'amd64' }
    Test-Generic 'missing inventory' 'inventory\.json' { Remove-Item -LiteralPath "$case\tokentimer-agent-1.2.3.inventory.json" }
    Test-Generic 'missing inventory signature' 'inventory\.json\.p7' { Remove-Item -LiteralPath "$case\tokentimer-agent-1.2.3.inventory.json.p7" }
    Test-Generic 'damaged inventory signature' '.' {
        $signature = "$case\tokentimer-agent-1.2.3.inventory.json.p7"
        $bytes = [IO.File]::ReadAllBytes($signature)
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes($signature, $bytes)
    }
    Test-Generic 'archive replaced after signing' 'checksum' { Add-Content -LiteralPath "$case\tokentimer-agent-1.2.3.tgz" -Value 'x' }
    Test-Generic 'receipt of another version' 'receipt' {
        $receipt = [IO.File]::ReadAllText("$case\windows-authenticode.json").Replace('1.2.3', '1.2.2')
        [IO.File]::WriteAllText("$case\windows-authenticode.json", $receipt)
    }
    Test-Generic 'unsigned script' 'Invalid timestamped signature' { $script:signatures.Remove($scriptPath) }
    Test-Generic 'signature without a timestamp' 'Invalid timestamped signature' { $script:signatures[$scriptPath].TimeStamperCertificate = $null }

    # Published releases without an inventory keep their check.
    Set-Package generic '0.23.0'
    $withoutInventory = { Remove-Item -Path "$case\*.inventory.json*" }
    Test-Check 'guide: 0.23.0' '' $withoutInventory "& '$tar' -xzf tokentimer-agent-0.23.0.tgz; Set-Location package`n$receiptCheck" {
        "$output" -ceq 'All Windows files match the release receipt.' }
    $global:TtSignatureVerified = $false
    Test-Check 'dashboard: 0.23.0' '' $withoutInventory ($dashboard[1].verifyAndExtract, $dashboard[1].authenticode -join "`n") $dashboardVerified
} finally {
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
"Windows package guide: $($script:checks) checks passed (PowerShell $($PSVersionTable.PSVersion), elevated: $elevated)"
