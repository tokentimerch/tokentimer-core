<#
.SYNOPSIS
Checks a downloaded TokenTimer agent package and extracts it, ready to install.

.DESCRIPTION
Put this script in the same folder as the files of the release. First check who
signed the script itself, as the installation guide shows:

    Get-AuthenticodeSignature .\verify-agent.ps1 | Format-List Status, SignerCertificate

Then run it in PowerShell opened as administrator. It answers two questions: does
the package come from TokenTimer, and is every file in it unchanged?

If all checks pass, the package is in C:\Program Files\TokenTimerAgentPackage-<version>.
If one check fails, the script says what to do and removes what it extracted.
It installs nothing, changes no setting and needs no internet connection.

.PARAMETER Version
The version you downloaded, for example 0.24.0.

.EXAMPLE
.\verify-agent.ps1 -Version 0.24.0

.LINK
https://github.com/tokentimerch/tokentimer-core/blob/main/docs/certops/agent/windows/verify-archive.md
#>

#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Version
)

$ErrorActionPreference = 'Stop'
# A value missing from a downloaded file must end in a clear refusal, not in a PowerShell error.
Set-StrictMode -Off

# Microsoft puts this ID in every TokenTimer signing certificate. The certificates
# change every few days and another company could have a similar name. The ID stays.
$TokenTimerPublisherId = '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730'

# From this version on, each release has a signed list of all the files in the package.
$FirstVersionWithFileList = [version]'0.24.0'

# Earlier releases have no such list. Their published checksums are recorded here
# instead, where the signature of this script protects them.
$PublishedChecksums = @{
    '0.21.0' = 'bbab9668a44652aa7fc97e676d4169b18d5ba17052359912c7c2034ff85abf00'
    '0.21.1' = '2b2677f686ae596593f38dfc2385ca16be8cfccc5bc2b14e88459105082b8261'
    '0.22.0' = '24c9b6ade92416fd739e2b862f5225b96abfe7baf4b244e4c87284a84d0c00db'
    '0.23.0' = '18bb4dd1f8ed6580ecc4fcef4e7809aaacbbe1bb69f6c117367e36dc9dedaa1f'
}

$Version = $Version.Trim().TrimStart('v')
$ReleasePage = "https://github.com/tokentimerch/tokentimer-core/releases/tag/v$Version"
$DownloadAgain = "Delete the downloaded files, then get them again from $ReleasePage. If the check stops again, contact TokenTimer support."

# ---------------------------------------------------------------- What you see

function Write-Passed([string]$Text) {
    Write-Host '  OK    ' -ForegroundColor Green -NoNewline
    Write-Host $Text
}

# Ends the check. Every refusal says what is wrong, which file it is about and what to do.
function Stop-Check([string]$Problem, [string]$File, [string]$ToDo = $DownloadAgain) {
    $script:Refusal = @{ Problem = $Problem; File = $File; ToDo = $ToDo }
    throw $Problem
}

function Write-Refusal([string]$UnexpectedError) {
    if (!$script:Refusal) {
        $script:Refusal = @{
            Problem = "The check could not finish: $UnexpectedError"
            ToDo    = 'Run the check again. If it stops again, send this message to TokenTimer support.'
        }
    }
    Write-Host '  STOP  ' -ForegroundColor Red -NoNewline
    Write-Host $script:Refusal.Problem
    if ($script:Refusal.File) { Write-Host "        File:  $($script:Refusal.File.Replace("$PSScriptRoot\", ''))" }
    Write-Host "        To do: $($script:Refusal.ToDo)"
    Write-Host ''
    Write-Host 'Nothing was installed.'
}

# ------------------------------------------------------------- Before the check

function Assert-CanRunHere {
    if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$') {
        Stop-Check "'$Version' is not a version number" -ToDo 'Use the version you downloaded, for example: .\verify-agent.ps1 -Version 0.24.0'
    }
    # App Control and AppLocker restrict PowerShell for scripts that their policy does not allow.
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Stop-Check 'A security policy on this server restricts this script' -ToDo ('Ask the person who manages App Control or ' +
            'AppLocker to allow scripts signed by TokenTimer, then run the check again.')
    }
    if (!(Test-Path -LiteralPath "$env:SystemRoot\System32\tar.exe")) {
        Stop-Check 'This Windows version has no tar.exe, which extracts the package' -ToDo 'Use 64-bit PowerShell on Windows Server 2019 or later.'
    }
}

# Finds the package beside this script. Its name says if it includes Node.js.
function Find-Package {
    $name = Join-Path $PSScriptRoot "tokentimer-agent-$Version"
    $found = @("$name.tgz", "$name-windows-amd64.tgz" | Where-Object { Test-Path -LiteralPath $_ })
    if ($found.Count -eq 0) {
        Stop-Check "The package of version $Version is not in the folder of this script" "$name.tgz" "Download it from $ReleasePage into $PSScriptRoot"
    }
    if ($found.Count -eq 2) {
        Stop-Check 'This folder contains two packages' $found[1] 'Keep only the package that you want to install, then run the check again.'
    }
    $found[0].Substring(0, $found[0].Length - '.tgz'.Length)
}

function Assert-AllDownloaded([string[]]$Files) {
    $missing = @($Files | Where-Object { !(Test-Path -LiteralPath $_) })
    if ($missing) {
        Stop-Check 'Some files of the release are missing' ($missing -join ', ') "Download them from $ReleasePage into $PSScriptRoot"
    }
}

# ------------------------------------------------------------------ The checks

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
}

function Get-CertificateSha256($Certificate) {
    $sha256 = [Security.Cryptography.SHA256]::Create()
    [BitConverter]::ToString($sha256.ComputeHash($Certificate.RawData)).Replace('-', '').ToLower()
}

# Detects a damaged or incomplete download.
function Test-Checksum([string]$Package, [string]$Checksum) {
    $published = (-split (Get-Content -LiteralPath "$Package.tgz.sha256" -Raw))[0]
    if ($published -ne $Checksum) { Stop-Check 'The package does not match its checksum' "$Package.tgz" }
    Write-Passed 'The package matches its checksum'
}

# The receipt lists the signed programs of one package. Make sure that it is this package.
function Read-Receipt([string]$Path, [string]$Checksum) {
    $receipt = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($receipt.status -cne 'passed' -or $receipt.version -cne $Version -or $receipt.archiveSha256 -ne $Checksum) {
        Stop-Check 'The signature receipt belongs to another package' $Path
    }
    $receipt
}

function Test-PublishedChecksum([string]$Package, [string]$Checksum) {
    if ($PublishedChecksums[$Version] -ne $Checksum) {
        Stop-Check "This is not the package that TokenTimer published as $Version" "$Package.tgz"
    }
    Write-Passed "This is the package that TokenTimer published as $Version"
}

# Reads the list of packaged files and makes sure that it did not change after its
# signature. Test-Publisher then checks who made this signature.
function Read-FileList([string]$Package, [string]$Architecture, [string]$Checksum) {
    $path = "$Package.inventory.json"
    Add-Type -AssemblyName System.Security
    $signature = New-Object Security.Cryptography.Pkcs.SignedCms
    try {
        $signature.Decode([IO.File]::ReadAllBytes("$path.p7"))
        $signature.CheckSignature($true) # $true: check the signature only, not yet the signer.
    } catch {
        Stop-Check 'The signature of the file list is damaged' "$path.p7"
    }
    $bytes = [IO.File]::ReadAllBytes($path)
    $signedBytes = $signature.ContentInfo.Content
    if ($signature.SignerInfos.Count -ne 1 -or [Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String($signedBytes)) {
        Stop-Check 'The file list was changed after it was signed' $path
    }
    $list = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
    # Without this, a genuine but older package could be passed off as this version.
    if ($list.version -cne $Version -or $list.architecture -cne $Architecture -or $list.archive.sha256 -ne $Checksum) {
        Stop-Check 'The file list belongs to another package' $path
    }
    if ($Architecture -ceq 'amd64' -and $list.sbom.sha256 -ne (Get-Sha256 "$Package.cdx.json")) {
        Stop-Check 'The list of software components (SBOM) was changed' "$Package.cdx.json"
    }
    @{ Files = $list.files; Certificate = $signature.SignerInfos[0].Certificate }
}

# Creates a folder that only administrators and Windows can change, so that nobody
# else can replace a file between this check and the installation.
function New-ProtectedFolder([string]$Path) {
    try {
        $null = New-Item -ItemType Directory -Path $Path
    } catch [UnauthorizedAccessException] {
        Stop-Check 'This check needs administrator rights' -ToDo 'Open PowerShell with "Run as administrator", then run the check again.'
    }
    # S-1-5-18 is SYSTEM and S-1-5-32-544 is Administrators, in every Windows language.
    $null = icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
    if ($LASTEXITCODE) { throw "could not protect the folder $Path" }
}

function Expand-Package([string]$Package, [string]$Destination) {
    & "$env:SystemRoot\System32\tar.exe" -xzf "$Package.tgz" -C $Destination
    if ($LASTEXITCODE) { Stop-Check 'The package could not be extracted' "$Package.tgz" }
    # The account that runs this check must not keep special rights on the files.
    $null = icacls $Destination /setowner '*S-1-5-32-544' /T /Q
    if ($LASTEXITCODE) { throw "could not change the owner of the folder $Destination" }
}

# Returns the path, as written in the file list, and the checksum of each extracted file.
function Get-ExtractedFiles([string]$Folder) {
    foreach ($file in Get-ChildItem -LiteralPath $Folder -Recurse -File -Force) {
        [pscustomobject]@{
            Path     = $file.FullName.Substring($Folder.Length + 1).Replace('\', '/')
            FullName = $file.FullName
            Sha256   = Get-Sha256 $file.FullName
        }
    }
}

# Finds a changed file, but also one that was added or removed.
function Test-AllFiles($Listed, $Extracted) {
    $expected = @($Listed | ForEach-Object { "$($_.sha256) $($_.path)" })
    $actual = @($Extracted | ForEach-Object { "$($_.Sha256) $($_.Path)" })
    $difference = Compare-Object $expected $actual -CaseSensitive | Select-Object -First 1
    if ($difference) { Stop-Check 'A file in the package differs from the file list' ($difference.InputObject -split ' ', 2)[1] }
    Write-Passed "All $($actual.Count) files match the file list"
}

# Asks Windows to check the signature of every program and script. The time stamp
# proves that each one was signed while its certificate was valid.
function Test-Signatures($Programs) {
    foreach ($program in $Programs) {
        $signature = Get-AuthenticodeSignature -LiteralPath $program.FullName
        switch ($signature.Status) {
            'Valid' { break }
            'NotSigned' { Stop-Check 'A program or script is not signed' $program.Path }
            'HashMismatch' { Stop-Check 'A program or script was changed after it was signed' $program.Path }
            default {
                Stop-Check 'Windows does not trust the signature of a program or script' $program.Path ('Without internet access, Windows may lack the root certificate ' +
                    '"Microsoft Identity Verification Root Certificate Authority 2020". Install it, then run the check again. Otherwise: d' + $DownloadAgain.Substring(1))
            }
        }
        if ($signature.SignatureType -ne 'Authenticode' -or !$signature.TimeStamperCertificate) {
            Stop-Check 'The signature of a program or script has no time stamp' $program.Path
        }
        $program | Add-Member -NotePropertyName Certificate -NotePropertyValue $signature.SignerCertificate
    }
    Write-Passed "All $($Programs.Count) programs and scripts have a valid signature"
}

# Checks that TokenTimer signed the programs, the scripts and the file list. Windows has
# already checked the certificate of the programs, so the file list must use the same one.
function Test-Publisher($Programs, $FileListCertificate) {
    # The Node.js project signs its own program, which the file list covers too.
    $node, $ours = $Programs.Where({ $_.Path -ceq 'package/runtime/amd64/node.exe' }, 'Split')
    if (!$ours) { Stop-Check 'The package contains no program signed by TokenTimer' }
    foreach ($program in $ours) {
        $ids = $program.Certificate.Extensions | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value }
        if ($ids -cnotcontains $TokenTimerPublisherId) { Stop-Check 'A program or script was not signed by TokenTimer' $program.Path }
        if ($FileListCertificate -and (Get-CertificateSha256 $program.Certificate) -cne (Get-CertificateSha256 $FileListCertificate)) {
            Stop-Check 'The file list and the programs do not have the same signer' $program.Path
        }
    }
    $signer = $ours[0].Certificate.GetNameInfo('SimpleName', $false)
    if ($node) { Write-Passed "$signer signed the file list and all of them except node.exe, signed by $($node[0].Certificate.GetNameInfo('SimpleName', $false))" }
    elseif ($FileListCertificate) { Write-Passed "$signer signed them and the file list" }
    else { Write-Passed "$signer signed them" }
}

# Compares each program, script and signing certificate with the receipt of the release.
function Test-Receipt($Receipt, $Programs) {
    $actual = @($Programs | ForEach-Object { "$($_.Sha256) $(Get-CertificateSha256 $_.Certificate) $($_.Path)" })
    $expected = @($Receipt.files | ForEach-Object { "$($_.sha256) $($_.publisherSha256) package/$($_.path)" })
    $difference = Compare-Object $expected $actual -CaseSensitive | Select-Object -First 1
    if ($difference) { Stop-Check 'A program or script differs from the signature receipt' ($difference.InputObject -split ' ', 3)[2] }
    Write-Passed 'The signature receipt matches these programs and scripts'
}

# The final folder name means "checked", so the package gets this name only now. The
# installation commands of the dashboard use it and find nothing before this point.
function Complete-Check([string]$CheckFolder, [string]$Folder) {
    for ($attempt = 1; ; $attempt++) {
        try { Rename-Item -LiteralPath $CheckFolder -NewName (Split-Path -Leaf $Folder); break }
        catch { if ($attempt -eq 20) { throw } }
        Start-Sleep -Milliseconds 500 # An antivirus may still be reading the new files.
    }
}

# --------------------------------------------------------------- Run the checks

$folder = "$env:ProgramFiles\TokenTimerAgentPackage-$Version"
$checkFolder = "$folder.unchecked"
$packageLock = $null
$script:Refusal = $null
Write-Host "TokenTimer agent $Version"
try {
    Assert-CanRunHere
    $package = Find-Package
    $includesNode = $package.EndsWith('-windows-amd64')
    $hasFileList = $includesNode -or [version]($Version -split '-')[0] -ge $FirstVersionWithFileList
    if (!$hasFileList -and !$PublishedChecksums[$Version]) {
        Stop-Check "This script cannot check version $Version" -ToDo 'Use version 0.21.0 or later.'
    }

    $files = @("$package.tgz")
    if ($hasFileList) { $files += "$package.inventory.json", "$package.inventory.json.p7" }
    if ($includesNode) { $files += "$package.cdx.json" }
    else { $files += "$package.tgz.sha256", (Join-Path $PSScriptRoot 'windows-authenticode.json') }
    Assert-AllDownloaded $files

    if (Test-Path -LiteralPath $folder) {
        Stop-Check 'The folder for the checked package already exists' $folder ('If this script created it and ended with "Ready to install", ' +
            'install from this folder. Otherwise delete it, then run the check again.')
    }
    # Left behind if an earlier check was interrupted.
    if (Test-Path -LiteralPath $checkFolder) { Remove-Item -LiteralPath $checkFolder -Recurse -Force }
    New-ProtectedFolder $checkFolder

    # Keep the package open: nobody can change it while we check and extract it.
    $packageLock = [IO.File]::Open("$package.tgz", 'Open', 'Read', 'Read')
    $checksum = Get-Sha256 "$package.tgz"
    if (!$includesNode) {
        Test-Checksum $package $checksum
        $receipt = Read-Receipt (Join-Path $PSScriptRoot 'windows-authenticode.json') $checksum
    }
    if ($hasFileList) {
        $fileList = Read-FileList $package $(if ($includesNode) { 'amd64' } else { 'generic' }) $checksum
    } else {
        Test-PublishedChecksum $package $checksum
    }

    Expand-Package $package $checkFolder
    $extracted = @(Get-ExtractedFiles $checkFolder)
    $programs = @($extracted | Where-Object { $_.Path -match '\.(exe|ps1)$' })
    if ($hasFileList) { Test-AllFiles $fileList.Files $extracted }
    Test-Signatures $programs
    Test-Publisher $programs $fileList.Certificate
    if (!$includesNode) { Test-Receipt $receipt $programs }
    Complete-Check $checkFolder $folder
} catch {
    Write-Refusal $_.Exception.Message
    exit 1
} finally {
    if ($packageLock) { $packageLock.Dispose() }
    if (Test-Path -LiteralPath $checkFolder) {
        Remove-Item -LiteralPath $checkFolder -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $checkFolder) { Write-Host "Delete this folder, its content is not verified: $checkFolder" }
    }
}
Write-Host ''
Write-Host 'Ready to install. Next:'
Write-Host "  cd `"$folder\package`""
