<# Runs the real verify-agent.ps1 with the commands of the guide and of the dashboard,
and the signature checks of the acceptance test, on small synthetic packages. It compares
what an administrator reads. The inventory signatures are real and use temporary
certificates kept in memory. Get-AuthenticodeSignature is simulated, so nothing is
added to a certificate store. Run with Windows PowerShell 5.1 and PowerShell 7. #>
$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'windows-archive-policy.test.ps1')
$verifyScript = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'verify-agent.ps1'))
$publisherId = [regex]::Match($verifyScript, "\`$TokenTimerPublisherId = '([0-9.]+)'").Groups[1].Value
$acceptance = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'windows-bundle-acceptance.ps1'))
if (!$publisherId -or $acceptance.IndexOf("'$publisherId'") -lt 0) { throw 'The acceptance test expects another publisher' }
# The guide and the dashboard show the same two commands.
$guide = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\docs\certops\agent\windows\verify-archive.md'))
$config = ([Uri](Join-Path $PSScriptRoot '..\apps\dashboard\src\components\onboarding\certopsConfig.js')).AbsoluteUri
$dashboard = node --input-type=module -e "const { buildWindowsPackageSteps: steps, WINDOWS_INSTALLER: installer } = await import(process.argv[1]); console.log(JSON.stringify({ ...steps('X.Y.Z'), installer }))" $config | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Could not read the dashboard commands' }
foreach ($command in $dashboard.checkSigner, $dashboard.checkPackage) {
    if ($guide.IndexOf("``````powershell`n$command`n``````") -lt 0) { throw "The guide does not show: $command" }
}

$help = Get-Help (Join-Path $PSScriptRoot 'verify-agent.ps1') -Full
if ($help.Synopsis -notlike 'Checks a downloaded TokenTimer agent package*' -or !$help.examples) { throw 'Get-Help does not explain verify-agent.ps1' }

Add-Type -AssemblyName System.Security
$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$base = Join-Path ([IO.Path]::GetTempPath()) ('tokentimer-package-guide-' + [Guid]::NewGuid().ToString('N'))
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
$nodePath = 'package/runtime/amd64/node.exe'
$scriptPath = 'package/scripts/install-agent.ps1'
$codePath = 'package/src/index.js'

function New-TestPublisher([string]$Id, [string]$Name = 'TokenTimer') {
    $request = New-Object Security.Cryptography.X509Certificates.CertificateRequest(
        "CN=$Name test publisher", [Security.Cryptography.RSA]::Create(2048),
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $usages = New-Object Security.Cryptography.OidCollection
    foreach ($value in '1.3.6.1.5.5.7.3.3', $Id) { $null = $usages.Add((New-Object Security.Cryptography.Oid $value)) }
    $request.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($usages, $false)))
    $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
}

function Get-Digest([string]$Path) { (Get-FileHash -LiteralPath $Path).Hash.ToLower() }

function New-Signature([byte[]]$Content, $Certificates) {
    $cms = New-Object Security.Cryptography.Pkcs.SignedCms (New-Object Security.Cryptography.Pkcs.ContentInfo (, $Content))
    foreach ($certificate in $Certificates) {
        $signer = New-Object Security.Cryptography.Pkcs.CmsSigner $certificate
        $signer.IncludeOption = 'EndCertOnly'
        $signer.DigestAlgorithm = New-Object Security.Cryptography.Oid '2.16.840.1.101.3.4.2.1'
        $cms.ComputeSignature($signer)
    }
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
$nodePublisher = New-TestPublisher '1.3.6.1.4.1.311.97.5.6.7.8' 'Node.js'

$lockedPackage = $null
function Get-AuthenticodeSignature([string]$LiteralPath) {
    if ($lockedPackage) {
        # Nobody can replace the package while verify-agent.ps1 checks it.
        $locked = $false
        try { [IO.File]::OpenWrite($lockedPackage).Dispose() } catch { $locked = $true }
        if (!$locked) { throw 'The package can change during the check' }
    }
    $path = $LiteralPath.Substring($LiteralPath.IndexOf('\package\') + 1).Replace('\', '/')
    # Not $script:, which is the scope of verify-agent.ps1 when it calls this.
    if ($LiteralPath.EndsWith('\publisher.ps1')) {
        if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $LiteralPath) 'package')) { throw 'package expanded before signer check' }
        $path = $scriptPath
    }
    $result = $signatures[$path]
    if (!$result) { return [pscustomobject]@{ Status = 'NotSigned'; SignatureType = 'None'; TimeStamperCertificate = $null; SignerCertificate = $null } }
    [pscustomobject]$result
}
# Without elevation, the real command would lock this test out of its own files.
if (!$elevated) {
    function Set-Acl { param($LiteralPath, $AclObject) $script:fixtureAcl = $AclObject }
    function Get-Acl { param($LiteralPath) $script:fixtureAcl }
    function icacls { $global:LASTEXITCODE = 0 }
}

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
        [IO.File]::WriteAllText("$case\files\$path", "'Installer called with: ' + `$args # $path")
    }
    [IO.File]::WriteAllText("$case\verify-agent.ps1", $verifyScript)
    $null = [IO.Directory]::CreateDirectory("$case\installed")
    $valid = @{ Status = 'Valid'; SignatureType = 'Authenticode'; TimeStamperCertificate = $publisher }
    $script:signatures[$scriptPath] = $valid + @{ SignerCertificate = $publisher }
    if ($script:architecture -ceq 'amd64') { $script:signatures[$nodePath] = $valid + @{ SignerCertificate = $nodePublisher } }
    Write-Downloads $case $publisher $script:packageVersion
    $case
}

$script:checks = 0
# Returns the text that the script shows, without its colors.
function Read-Display($Records) {
    -join ($Records | ForEach-Object {
            if ($_ -isnot [Management.Automation.InformationRecord]) { "$_`n" }
            elseif ($_.MessageData.NoNewLine) { $_.MessageData.Message }
            else { "$($_.MessageData.Message)`n" }
        })
}

# Runs the published command in the download folder. $Expected is the list of passed
# checks, or the refusal: problem, file and the start of what to do.
function Test-Package([string]$Name, $Expected, [scriptblock]$Change) {
    $case = New-Case
    $version = $script:packageVersion
    if ($Change) { . $Change }
    $lockedPackage = "$case\$($script:packageName).tgz"
    $programFiles, $systemRoot = $env:ProgramFiles, $env:SystemRoot
    Push-Location -LiteralPath $case
    try {
        $env:ProgramFiles = "$case\installed"
        if ($noTar) { $env:SystemRoot = $case }
        $global:LASTEXITCODE = 0
        $display = Read-Display (& ([scriptblock]::Create($dashboard.checkPackage.Replace('X.Y.Z', $version))) *>&1)
        $exitCode = $LASTEXITCODE
    } finally {
        $env:ProgramFiles, $env:SystemRoot = $programFiles, $systemRoot
        Pop-Location
        if ($otherCheck) { $otherCheck.Dispose() }
    }
    $folder = "$case\installed\TokenTimerAgentPackage-$($version.TrimStart('v'))"
    if ($Expected -is [hashtable]) {
        $pattern = '  STOP  ' + [regex]::Escape($Expected.Problem) + '\n' +
            $(if ($Expected.File) { '        File:  ' + [regex]::Escape($Expected.File) + '\n' }) +
            '        To do: ' + [regex]::Escape($Expected.ToDo) + '[^\n]*\n(?: {15}\S[^\n]*\n)*\nNothing was installed\.\n$'
        # A refusal removes the folder of this check, and no other folder.
        $remaining = @(Get-ChildItem -LiteralPath "$case\installed")
        if ($display -cnotmatch $pattern -or $exitCode -ne 1 -or $remaining.Count -ne [int]$Expected.KeepsFolder) { throw "${Name}: unexpected refusal ($exitCode, $remaining):`n$display" }
    } else {
        $lines = @("TokenTimer agent $($version.TrimStart('v'))") + @($Expected | ForEach-Object { "  OK    $_" }) +
            @('', 'Ready to install. Next:', "  cd `"$folder\package`"", '')
        if ($display -cne ($lines -join "`n") -or $exitCode) { throw "${Name}: unexpected display ($exitCode):`n$display" }
        if ($elevated) {
            $allowed = @('S-1-5-18', 'S-1-5-32-544')
            foreach ($entry in @((Get-Item -LiteralPath $folder)) + @(Get-ChildItem -LiteralPath $folder -Recurse -Force)) {
                $acl = Get-Acl -LiteralPath $entry.FullName
                if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { throw 'untrusted owner' }
                if ($entry.FullName -eq $folder -and !$acl.AreAccessRulesProtected) { throw 'package folder inherits access' }
                $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                foreach ($sid in $allowed) {
                    if ($rules.IdentityReference.Value -notcontains $sid) { throw 'missing package access' }
                }
                foreach ($rule in $rules) {
                    if ($rule.IdentityReference.Value -notin $allowed -or $rule.AccessControlType -ne 'Allow' -or
                        $rule.FileSystemRights -ne 'FullControl') {
                        $kind = if ($entry.FullName -eq $folder) { 'root' } elseif ($entry.PSIsContainer) { 'folder' } else { 'file' }
                        $principal = if ($rule.IdentityReference.Value -in $allowed) { 'trusted' } else { 'other' }
                        throw ("unexpected package access ({0}, {1}, {2}, mask {3:X8}, inherited {4}, {5}, {6})" -f
                            $kind, $principal, $rule.AccessControlType, [int]$rule.FileSystemRights,
                            $rule.IsInherited, $rule.InheritanceFlags, $rule.PropagationFlags)
                    }
                }
            }
        }
        $files = @(Get-ChildItem -LiteralPath $folder -Recurse -File -Force)
        if ($files.Count -ne $script:signatures.Count + 1 -or @(Get-ChildItem -LiteralPath "$case\installed").Count -ne 1) { throw "${Name}: unexpected files" }
    }
    if ($env:TT_SHOW_DISPLAY) { Write-Host "--- $Name`n$($display.Replace("$case\installed", 'C:\Program Files').Replace($case, 'C:\Downloads'))" }
    $script:checks++
}
$downloadAgain = "Delete the downloaded files.`n               Download them again from https://github.com/tokentimerch/tokentimer-core/releases/tag/v"
function New-Refusal([string]$Problem, [string]$File, [string]$ToDo = $downloadAgain) { @{ Problem = $Problem; File = $File; ToDo = $ToDo } }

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
    Test-Package 'bundled: signed package' @(
        'The signed file list belongs to this package'
        'The list of software components is unchanged'
        'All 3 files match the file list'
        'All 2 programs and scripts have a valid signature'
        'TokenTimer test publisher signed them, except node.exe, signed by Node.js test publisher'
        'The file list has the same signer'
    )
    $packageFile = 'tokentimer-agent-1.2.3-windows-amd64'
    Test-Package 'bundled: modified code, recomputed checksums, kept signature' (New-Refusal 'The file list was changed after it was signed' "$packageFile.inventory.json") {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified'
        Write-Downloads $case
    }
    Test-Package 'bundled: modified code, signed again with the same publisher ID in another certificate' (New-Refusal 'The file list and the programs do not have the same signer' "$packageFile.inventory.json.p7") {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified'
        Write-Downloads $case $samePublisherId
    }
    Test-Package 'bundled: package fully signed by another trusted publisher' (New-Refusal 'A program or script was not signed by TokenTimer' $scriptPath) {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        Write-Downloads $case $otherPublisher
    }
    Test-Package 'bundled: no file signed by TokenTimer' (New-Refusal 'The package contains no program signed by TokenTimer') {
        Remove-Item -LiteralPath "$case\files\$scriptPath"
        Write-Downloads $case $otherPublisher
    }
    Test-Package 'bundled: older package under the new name' (New-Refusal 'The file list belongs to another package' "$packageFile.inventory.json") { Write-Downloads $case $publisher '1.2.2' }
    Test-Package 'bundled: archive replaced after signing' (New-Refusal 'The file list belongs to another package' "$packageFile.inventory.json") { Add-Content -LiteralPath "$case\$packageFile.tgz" -Value 'x' }
    Test-Package 'bundled: SBOM replaced after signing' (New-Refusal 'The list of software components (SBOM) was changed' "$packageFile.cdx.json") { Add-Content -LiteralPath "$case\$packageFile.cdx.json" -Value 'x' }
    Test-Package 'bundled: damaged inventory signature' (New-Refusal 'The signature of the file list is damaged' "$packageFile.inventory.json.p7") {
        $bytes = [IO.File]::ReadAllBytes("$case\$packageFile.inventory.json.p7")
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes("$case\$packageFile.inventory.json.p7", $bytes)
    }
    Test-Package 'bundled: invalid Node.js signature' (New-Refusal 'A program or script was changed after it was signed' $nodePath) { $script:signatures[$nodePath].Status = 'HashMismatch' }
    Test-Package 'bundled: Node.js signature without a time stamp' (New-Refusal 'The signature of a program or script has no time stamp' $nodePath) { $script:signatures[$nodePath].TimeStamperCertificate = $null }
    Set-Package amd64 '0.23.0'
    Test-Package 'bundled: old version without an inventory' (New-Refusal 'Some files of the release are missing' `
            'tokentimer-agent-0.23.0-windows-amd64.inventory.json, tokentimer-agent-0.23.0-windows-amd64.inventory.json.p7' 'Download them from ') { Remove-Item -Path "$case\*.inventory.json*" }

    Set-Package generic
    $passed = @(
        'The package matches its checksum'
        'The signed file list belongs to this package'
        'All 2 files match the file list'
        'All 1 programs and scripts have a valid signature'
        'TokenTimer test publisher signed them'
        'The file list has the same signer'
        'The signature receipt matches these programs and scripts'
    )
    $packageFile = 'tokentimer-agent-1.2.3'
    Test-Package 'signed package' $passed
    Test-Package 'version written with a v' $passed { $version = 'v1.2.3' }
    Test-Package 'after an interrupted check' $passed {
        $null = [IO.Directory]::CreateDirectory("$case\installed\TokenTimerAgentPackage-1.2.3.unchecked\package")
        [IO.File]::WriteAllText("$case\installed\TokenTimerAgentPackage-1.2.3.unchecked\package\old.js", 'old')
    }
    Test-Package 'modified code, recomputed checksum and receipt, kept inventory' (New-Refusal 'The file list belongs to another package' "$packageFile.inventory.json") {
        $signed = [IO.File]::ReadAllBytes("$case\$packageFile.inventory.json")
        Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified'
        Write-Downloads $case
        [IO.File]::WriteAllBytes("$case\$packageFile.inventory.json", $signed)
    }
    Test-Package 'modified code, recomputed checksum, receipt and inventory, kept signature' (New-Refusal 'The file list was changed after it was signed' "$packageFile.inventory.json") {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified'
        Write-Downloads $case
    }
    Test-Package 'modified code, signed again with the same publisher ID in another certificate' (New-Refusal 'The file list and the programs do not have the same signer' "$packageFile.inventory.json.p7") {
        Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified'
        Write-Downloads $case $samePublisherId
    }
    Test-Package 'package fully signed by another trusted publisher' (New-Refusal 'A program or script was not signed by TokenTimer' $scriptPath) {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        Write-Downloads $case $otherPublisher
    }
    Test-Package 'no file signed by TokenTimer' (New-Refusal 'The package contains no program signed by TokenTimer') {
        Remove-Item -LiteralPath "$case\files\$scriptPath"
        Write-Downloads $case $otherPublisher
    }
    # Signs an inventory that differs from the packaged files.
    $signOtherFiles = {
        $inventory = [IO.File]::ReadAllText("$case\$packageFile.inventory.json") | ConvertFrom-Json
        . $changeFiles
        Write-Downloads $case
        $inventory.archive.sha256 = Get-Digest "$case\$packageFile.tgz"
        [IO.File]::WriteAllText("$case\$packageFile.inventory.json", ($inventory | ConvertTo-Json -Depth 4))
        [IO.File]::WriteAllBytes("$case\$packageFile.inventory.json.p7", (New-Signature ([IO.File]::ReadAllBytes("$case\$packageFile.inventory.json")) $publisher))
    }
    foreach ($change in @(
            @{ Name = 'added'; File = 'package/src/added.js'; Files = { [IO.File]::WriteAllText("$case\files\package\src\added.js", 'added') } }
            @{ Name = 'removed'; File = $codePath; Files = { Remove-Item -LiteralPath "$case\files\$codePath" } }
            @{ Name = 'changed'; File = $codePath; Files = { Add-Content -LiteralPath "$case\files\$codePath" -Value '# modified' } })) {
        $changeFiles = $change.Files
        Test-Package "file $($change.Name) after the inventory was signed" (New-Refusal 'A file in the package differs from the file list' $change.File) $signOtherFiles
    }
    Test-Package 'inventory with a second signer' (New-Refusal 'The file list must have exactly one signer' "$packageFile.inventory.json.p7") { Write-Downloads $case @($publisher, $otherPublisher) }
    Test-Package 'older package under the new name' (New-Refusal 'The file list belongs to another package' "$packageFile.inventory.json") { Write-Downloads $case $publisher '1.2.2' }
    Test-Package 'inventory of another package type' (New-Refusal 'The file list belongs to another package' "$packageFile.inventory.json") { Write-Downloads $case $publisher '1.2.3' 'amd64' }
    $missing = 'Some files of the release are missing'
    $download = "Download them from https://github.com/tokentimerch/tokentimer-core/releases/tag/v1.2.3`n               Save them in "
    Test-Package 'missing inventory' (New-Refusal $missing "$packageFile.inventory.json, windows-authenticode.json" $download) {
        Remove-Item -LiteralPath "$case\$packageFile.inventory.json", "$case\windows-authenticode.json"
    }
    Test-Package 'missing inventory signature' (New-Refusal $missing "$packageFile.inventory.json.p7" $download) { Remove-Item -LiteralPath "$case\$packageFile.inventory.json.p7" }
    Test-Package 'damaged inventory signature' (New-Refusal 'The signature of the file list is damaged' "$packageFile.inventory.json.p7") {
        $bytes = [IO.File]::ReadAllBytes("$case\$packageFile.inventory.json.p7")
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 1
        [IO.File]::WriteAllBytes("$case\$packageFile.inventory.json.p7", $bytes)
    }
    Test-Package 'archive replaced after signing' (New-Refusal 'The package does not match its checksum' "$packageFile.tgz") { Add-Content -LiteralPath "$case\$packageFile.tgz" -Value 'x' }
    $editReceipt = {
        $receipt = [IO.File]::ReadAllText("$case\windows-authenticode.json") | ConvertFrom-Json
        . $changeReceipt
        [IO.File]::WriteAllText("$case\windows-authenticode.json", ($receipt | ConvertTo-Json -Depth 4))
    }
    foreach ($changeReceipt in { $receipt.version = '1.2.2' }, { $receipt.status = 'failed' }, { $receipt.archiveSha256 = '0' * 64 }) {
        Test-Package "receipt of another package:$changeReceipt" (New-Refusal 'The signature receipt belongs to another package' 'windows-authenticode.json') $editReceipt
    }
    Test-Package 'damaged receipt' (New-Refusal 'The signature receipt is damaged' 'windows-authenticode.json') { [IO.File]::WriteAllText("$case\windows-authenticode.json", '{') }
    foreach ($changeReceipt in { $receipt.files[0].sha256 = '0' * 64 }, { $receipt.files[0].publisherSha256 = '0' * 64 }, { $receipt.files = @() }) {
        Test-Package "receipt of other files:$changeReceipt" (New-Refusal 'A program or script differs from the signature receipt' $scriptPath) $editReceipt
    }
    Test-Package 'unsigned script' (New-Refusal 'A program or script is not signed' $scriptPath) { $script:signatures[$scriptPath] = @{ Status = 'NotSigned' } }
    Test-Package 'signature without a time stamp' (New-Refusal 'The signature of a program or script has no time stamp' $scriptPath) { $script:signatures[$scriptPath].TimeStamperCertificate = $null }
    Test-Package 'signature from a Windows catalog' (New-Refusal 'A program or script does not contain its own signature' $scriptPath) { $script:signatures[$scriptPath].SignatureType = 'Catalog' }
    Test-Package 'root certificate missing on an offline server' (New-Refusal 'Windows does not trust the signature of a program or script' $scriptPath "A server without internet access may lack this root certificate of Microsoft:`n               Microsoft Identity Verification Root Certificate Authority 2020`n") {
        $script:signatures[$scriptPath].Status = 'UnknownError'
    }

    # Versions without a signed inventory. The script knows their published checksums.
    Set-Package generic '0.23.0'
    $published = [regex]::Match($verifyScript, "'0\.23\.0' = '([a-f0-9]{64})'").Groups[1].Value
    $withoutInventory = {
        Remove-Item -Path "$case\*.inventory.json*"
        [IO.File]::WriteAllText("$case\verify-agent.ps1", $verifyScript.Replace($published, (Get-Digest "$case\tokentimer-agent-0.23.0.tgz")))
    }
    Test-Package '0.23.0: published package' @(
        'The package matches its checksum'
        'This is the package that TokenTimer published as 0.23.0'
        'All 1 programs and scripts have a valid signature'
        'TokenTimer test publisher signed them'
        'The signature receipt matches these programs and scripts'
    ) $withoutInventory
    Test-Package '0.23.0: another package' (New-Refusal 'This is not the package that TokenTimer published as 0.23.0' 'tokentimer-agent-0.23.0.tgz') { Remove-Item -Path "$case\*.inventory.json*" }
    Test-Package '0.23.0: another publisher' (New-Refusal 'A program or script was not signed by TokenTimer' $scriptPath) {
        $script:signatures[$scriptPath].SignerCertificate = $otherPublisher
        Write-Downloads $case
        . $withoutInventory
    }
    Set-Package generic '0.20.0'
    Test-Package '0.20.0' (New-Refusal 'This script cannot check version 0.20.0' '' 'Use a release with a signed file list')

    Set-Package generic '0.23.0-rc.1'
    Test-Package 'old prerelease' (New-Refusal 'This script cannot check version 0.23.0-rc.1' '' 'Use a release with a signed file list')
    Set-Package generic '0.23.1'
    Test-Package 'patch release with its signed list' $passed
    Set-Package generic '0.24.0-rc.1'
    Test-Package 'versioned release candidate' $passed
    Test-Package 'beta label differs from file name' (New-Refusal 'The package of version 0.24.0-beta.1 is not in the folder of this script' 'tokentimer-agent-0.24.0-beta.1.tgz' 'Download it from the agent-release-attempt-N artifact') {
        $version = '0.24.0-beta.1'
    }

    # Problems that are not about the package.
    Set-Package generic
    Test-Package 'invalid version' (New-Refusal "'latest' is not a version number" '' 'Use the version you downloaded') { $version = 'latest' }
    Test-Package 'package in another folder' (New-Refusal 'The package of version 1.2.4 is not in the folder of this script' 'tokentimer-agent-1.2.4.tgz' 'Download it from ') { $version = '1.2.4' }
    Test-Package 'two packages' (New-Refusal 'This folder contains two packages' "$packageFile-windows-amd64.tgz" 'Keep only the package') { [IO.File]::WriteAllText("$case\$packageFile-windows-amd64.tgz", 'x') }
    Test-Package 'folder already there' ((New-Refusal 'The folder for the checked package already exists' 'installed\TokenTimerAgentPackage-1.2.3' 'The generic package and the package with Node.js share this folder.') + @{ KeepsFolder = $true }) {
        $null = [IO.Directory]::CreateDirectory("$case\installed\TokenTimerAgentPackage-1.2.3")
    }
    Test-Package 'folder of a check in another window' ((New-Refusal 'This folder contains two packages' "$packageFile-windows-amd64.tgz" 'Keep only the package') + @{ KeepsFolder = $true }) {
        $null = [IO.Directory]::CreateDirectory("$case\installed\TokenTimerAgentPackage-1.2.3.unchecked")
        [IO.File]::WriteAllText("$case\$packageFile-windows-amd64.tgz", 'x')
    }
    Test-Package 'another check is running' ((New-Refusal 'Another check of version 1.2.3 is running on this server' '' 'Wait until it ends') + @{ KeepsFolder = $true }) {
        $otherCheck = [IO.FileStream]::new("$case\installed\TokenTimerAgentPackage-1.2.3.lock", [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        $null = [IO.Directory]::CreateDirectory("$case\installed\TokenTimerAgentPackage-1.2.3.unchecked")
    }
    Test-Package 'package that cannot be extracted' (New-Refusal 'The archive file list is damaged' "$packageFile.tgz") {
        [IO.File]::WriteAllText("$case\$packageFile.tgz", 'not an archive')
        $digest = Get-Digest "$case\$packageFile.tgz"
        [IO.File]::WriteAllText("$case\$packageFile.tgz.sha256", $digest)
        foreach ($file in 'windows-authenticode.json', "$packageFile.inventory.json") {
            $content = [IO.File]::ReadAllText("$case\$file") | ConvertFrom-Json
            if ($content.archive) { $content.archive.sha256 = $digest } else { $content.archiveSha256 = $digest }
            [IO.File]::WriteAllText("$case\$file", ($content | ConvertTo-Json -Depth 4))
        }
        [IO.File]::WriteAllBytes("$case\$packageFile.inventory.json.p7", (New-Signature ([IO.File]::ReadAllBytes("$case\$packageFile.inventory.json")) $publisher))
    }
    Test-Package 'without administrator rights' (New-Refusal 'This check needs administrator rights' '' 'Open PowerShell with "Run as administrator"') {
        function New-Item { throw (New-Object UnauthorizedAccessException) }
    }
    Test-Package 'folder protection fails' (New-Refusal 'Windows could not protect the folder of the package' 'installed\TokenTimerAgentPackage-1.2.3.unchecked' 'Run the check again.') {
        function Set-Acl { throw 'access denied' }
    }
    Test-Package 'folder access readback differs' (New-Refusal 'Windows could not protect the folder of the package' 'installed\TokenTimerAgentPackage-1.2.3.unchecked' 'Run the check again.') {
        function Set-Acl { param($LiteralPath, $AclObject) $script:fixtureAcl = $AclObject }
        function Get-Acl {
            $script:fixtureAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'Read', 'Allow'))
            $script:fixtureAcl
        }
    }
    Test-Package 'folder owner fails' (New-Refusal 'Windows could not change the owner of the extracted files' 'installed\TokenTimerAgentPackage-1.2.3.unchecked' 'Run the check again.') {
        function icacls { $global:LASTEXITCODE = if ($args -match '/setowner') { 5 } else { 0 } }
    }
    Test-Package 'unexpected error' (New-Refusal 'The check could not finish: disk error' '' 'Run the check again.') { function Get-FileHash { throw 'disk error' } }
    $openPackage = $null
    try {
        Test-Package 'download still running' (New-Refusal 'Another program is using the package' "$packageFile.tgz" 'Wait until the download is complete') {
            $script:openPackage = [IO.File]::Open("$case\$packageFile.tgz", 'Open', 'Write', 'ReadWrite')
        }
    } finally { if ($script:openPackage) { $script:openPackage.Dispose() } }
    Test-Package 'no tar.exe' (New-Refusal 'This Windows version has no tar.exe, which extracts the package' '' 'Use 64-bit PowerShell') { $noTar = $true }

    # A security policy such as App Control restricts the language of the script.
    $case = New-Case
    $state = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $state.LanguageMode = 'ConstrainedLanguage'
    $restricted = [PowerShell]::Create($state)
    $null = $restricted.AddCommand("$case\verify-agent.ps1").AddParameter('Version', '1.2.3').Invoke()
    $display = Read-Display $restricted.Streams.Information
    $restricted.Dispose()
    if ($display -cnotmatch 'STOP  A security policy on this server restricts this script\n        To do: Ask the person who manages App Control or AppLocker\n {15}to allow scripts signed by TokenTimer\.') { throw "Restricted language: $display" }
    $script:checks++

    # The dashboard commands find the installer only in a checked package.
    $case = New-Case
    $installer = $dashboard.installer -replace 'Package-\d+\.\d+\.\d+[^\\]*', 'Package-1.2.3'
    $programFiles = $env:ProgramFiles
    try {
        $env:ProgramFiles = "$case\installed"
        $install = [scriptblock]::Create("$installer --dry-run")
        $refused = $false
        try { & $install } catch [Management.Automation.CommandNotFoundException] { $refused = $true }
        & "$case\verify-agent.ps1" -Version 1.2.3 6>$null
        if (!$refused -or (& $install) -cne 'Installer called with: --dry-run') { throw 'The dashboard installs a package that was not checked' }
    } finally { $env:ProgramFiles = $programFiles }
    $script:checks++
} finally {
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
"Windows package guide: $($script:checks) checks passed (PowerShell $($PSVersionTable.PSVersion), elevated: $elevated)"
