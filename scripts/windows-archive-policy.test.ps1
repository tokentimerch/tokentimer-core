# Exercise the archive checks on plain text in a disposable directory. The
# signature and ACL boundaries are mocked. No installer or service is run.
$ErrorActionPreference = 'Stop'
$errors = $null
$source = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'verify-agent.ps1'), [ref]$null, [ref]$errors)
if ($errors.Count) { throw 'Verifier syntax error' }
foreach ($name in 'Assert-PackageEntries', 'Assert-NoPackageLinks', 'Assert-InstallerSigner', 'Assert-SignatureIsValid',
    'Get-CertificateSha256', 'Get-CertificateUsages', 'Get-FileSha256', 'Lock-File', 'Stop-Check', 'Expand-Package',
    'Write-Refusal', 'Assert-NoOtherCheckIsRunning', 'Assert-VersionIsValid') {
    $definition = $source.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }, $true)
    if (!$definition) { throw "Missing $name" }
    . ([scriptblock]::Create($definition.Extent.Text))
}
$checks = 0
$Version = '0.24.0'
$DownloadAgain = @('Download again.')
$installer = 'package/scripts/install-agent.ps1'
function Expect-Stop([scriptblock]$Operation, [string]$Reason) {
    $script:Refusal = $null
    try { & $Operation } catch {
        if ($script:Refusal.Problem -notlike $Reason) { throw }
        $script:checks++
        return
    }
    throw "Expected refusal: $Reason"
}
Assert-PackageEntries @('package/', $installer) @('drwxr-xr-x package/', "-rwxr-xr-x $installer")
$checks++
foreach ($type in 'l', 'h', 'b', 'c', 'p', 's') {
    Expect-Stop { Assert-PackageEntries @($installer) @("$type--------- $installer") } '*link or an unsupported entry*'
}
foreach ($path in 'other/file', 'package/../file', 'package/a:b', 'package/test.', 'package/aux.txt', 'package/CON') {
    Expect-Stop { Assert-PackageEntries @($installer, $path) @("-r-- $installer", "-r-- $path") } 'The package contains*'
}
Expect-Stop { Assert-PackageEntries @($installer, $installer) @("-r-- $installer", "-r-- $installer") } '*unsupported entry*'
Expect-Stop { Assert-PackageEntries @($installer) @("-r-- $installer link to file") } '*unsupported entry*'
Expect-Stop { $Version = '99999999999.0.0'; Assert-VersionIsValid } '*not a version number'
$script:Refusal = @{ Problem = 'Rejected'; File = "bad`r`nOK$([char]27)"; ToDo = $DownloadAgain }
$display = @(Write-Refusal 6>&1) -join ''
if ($display -match '[\r\n\x1b]' -or $display -notlike '*bad??OK?*') { throw 'Unsafe file name was displayed' }
$checks++

$root = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$case = Join-Path $root ('token-archive-' + [Guid]::NewGuid().ToString('N'))
$FinalFolder = Join-Path $case 'target'
$TokenTimerPublisherId = '1.2.3.4'
$certificate = @{ RawData = [byte[]](1,2,3); Extensions = @(@{ EnhancedKeyUsages = @(@{ Value = $TokenTimerPublisherId }) }) }
function Get-AuthenticodeSignature([string]$LiteralPath) {
    if ([IO.File]::ReadAllText($LiteralPath) -cne 'synthetic text') { throw 'Unexpected installer bytes' }
    if ($script:expanded) { throw 'Extracted the package before checking its signer' }
    $script:checked = $true
    @{ Status = 'Valid'; SignatureType = 'Authenticode'; SignerCertificate = $certificate; TimeStamperCertificate = $certificate }
}
function Invoke-WindowsTool([string]$Tool, [string[]]$Arguments) {
    if (!$script:checked) { throw 'Mutation before publisher verification' }
    if ($Tool -eq 'icacls') {
        if (!$script:expanded -or $Arguments -notcontains '/L') { throw 'Unexpected ownership request' }
        $script:owner = $true
    } elseif ($Tool -eq "$env:SystemRoot\System32\tar.exe" -and ($Arguments -join ' ') -ceq '-xzf download.tgz') {
        $script:expanded = $true
    } else { throw "Unexpected tool: $Tool" }
    $global:LASTEXITCODE = 0
}
try {
    $null = [IO.Directory]::CreateDirectory((Join-Path $case 'package\scripts'))
    [IO.File]::WriteAllText((Join-Path $case $installer), 'synthetic text')
    $null = [IO.Directory]::CreateDirectory($FinalFolder)
    Assert-NoOtherCheckIsRunning
    $lock = $script:Reservation
    try { Expect-Stop { Assert-NoOtherCheckIsRunning } 'Another check*' } finally { $lock.Dispose() }
    if (Test-Path -LiteralPath "$FinalFolder.lock") { throw 'Lock file remained' }
    $checks++

    Push-Location -LiteralPath $case
    try {
        & "$env:SystemRoot\System32\tar.exe" -czf package.tgz package
        if ($LASTEXITCODE) { throw 'Could not create the synthetic archive' }
    } finally { Pop-Location }
    $download = Join-Path $case ("dl_" + [char]0x65e5 + [char]0x672c)
    $null = [IO.Directory]::CreateDirectory($download)
    $archive = Join-Path $download 'package.tgz'
    [IO.File]::Copy((Join-Path $case 'package.tgz'), $archive)
    $package = @{ Archive = $archive; HasFileList = $true; Checksum = Get-FileSha256 $archive; FileListSignature = 'test.p7' }
    $script:PackageLock = Lock-File $archive
    try {
        $script:expanded = $false
        $script:checked = $false
        $script:owner = $false
        Expect-Stop { Expand-Package $package $FinalFolder @{ Certificate = @{ RawData = [byte[]](4,5,6) } } } 'The file list and the programs*'
        if (!$script:checked -or $script:expanded -or $script:owner) { throw 'Signer rejection came too late' }
        $script:checked = $false
        Expand-Package $package $FinalFolder @{ Certificate = $certificate }
        if (!$script:checked -or !$script:expanded -or !$script:owner) { throw 'Missing package step' }
        if ([IO.Directory]::GetFileSystemEntries($FinalFolder).Length) { throw 'Probe or temporary archive remained' }
        $checks++
    } finally { $script:PackageLock.Dispose() }
} finally {
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($case)) -ne $root.TrimEnd('\') -or
        [IO.Path]::GetFileName($case) -cnotmatch '^token-archive-[a-f0-9]{32}$') { throw 'Unexpected test path' }
    if (Test-Path -LiteralPath $case) { Remove-Item -LiteralPath $case -Force -Recurse }
}
"Archive policy: $checks checks passed, synthetic content, no installation, signing or ACL changes."
