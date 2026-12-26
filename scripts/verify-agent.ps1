<#
.SYNOPSIS
Checks a downloaded TokenTimer agent package and extracts it, ready to install.

.DESCRIPTION
The TokenTimer agent runs on your server with high privileges. Before you install it,
this script answers two questions:

  - Does the package come from TokenTimer?
  - Is every file in it unchanged?

BEFORE YOU RUN IT

Put this script in the same folder as the other files of the release. Then check who
signed the script itself. The status must be Valid and the signer must be Tokentimer:

    Get-AuthenticodeSignature .\verify-agent.ps1 | Format-List Status, SignerCertificate

Run the script in PowerShell opened as administrator.

WHAT IT DOES, IN THIS ORDER

  1. Makes sure that it can work on this server.
  2. Finds the package and the files that prove its origin.
  3. Creates a folder that only administrators and Windows can change.
  4. Compares the package with its checksum and its signed file list.
  5. Checks the file list signer before it extracts the package into the protected folder.
  6. Compares every extracted file with the signed file list.
  7. Checks that TokenTimer signed the programs, the scripts and the file list.
  8. Compares the result with the receipt of the release.
  9. Gives the folder its final name.

It stops at the first problem and says what to do.

WHAT IT WRITES ON THE DISK

One folder: C:\Program Files\TokenTimerAgentPackage-<version>. Its name ends with
".unchecked" until all checks pass. If a check fails, the script deletes this folder. It
also deletes an ".unchecked" folder that an interrupted check left behind.

While it works, a temporary lock file next to the folder prevents a second check of
the same version. Windows removes the lock file when the script closes it.

WHAT IT NEVER DOES

It does not install or start the agent, and does not run any file of the package. It
does not change a Windows setting or your downloaded files. It does not use the network.
Windows itself may contact Microsoft when it checks a signature, for example to get a
missing root certificate.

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

# Stop at the first unexpected error. By default, PowerShell can continue with the next
# line, and could then announce a package as checked after a check that did not work.
$ErrorActionPreference = 'Stop'

# If a downloaded file lacks a value, read this value as empty. The comparison then fails
# with a clear message instead of a PowerShell error.
Set-StrictMode -Off


# ==========================================================================
# What this script knows about TokenTimer
# ==========================================================================

# The identity of TokenTimer as a publisher. Microsoft checks a company before it can sign
# programs, then writes this number into each of its certificates. It is more reliable than
# the certificate, which changes every few days, and than the name, which can look similar.
$TokenTimerPublisherId = '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730'

# The package can include Node.js. This is the only program that TokenTimer does not sign:
# the Node.js project does.
$NodeProgram = 'package/runtime/amd64/node.exe'

# A release after this one must ship a signed file list, including patch releases.
$LastVersionWithoutFileList = [version]'0.23.0'

# Earlier releases have no signed list. This table has the checksum of each of these
# packages. A change in this table breaks the signature of this script, which you have
# checked before you run it.
$PublishedChecksums = @{
    '0.21.0' = 'bbab9668a44652aa7fc97e676d4169b18d5ba17052359912c7c2034ff85abf00'
    '0.21.1' = '2b2677f686ae596593f38dfc2385ca16be8cfccc5bc2b14e88459105082b8261'
    '0.22.0' = '24c9b6ade92416fd739e2b862f5225b96abfe7baf4b244e4c87284a84d0c00db'
    '0.23.0' = '18bb4dd1f8ed6580ecc4fcef4e7809aaacbbe1bb69f6c117367e36dc9dedaa1f'
}

# Accept "v0.24.0", as written on the release page, as well as "0.24.0".
$Version = $Version.Trim() -replace '^v', ''
$ReleasePage = if ($Version.Contains('-')) {
    'the agent-release-attempt-N artifact of the release run. Sign in to GitHub and use the version in the archive name.'
} else {
    "https://github.com/tokentimerch/tokentimer-core/releases/tag/v$Version"
}

# The script extracts the package into the "unchecked" folder. After all checks, it renames
# this folder to the final one. The downloaded files stay where they are.
$FinalFolder = "$env:ProgramFiles\TokenTimerAgentPackage-$Version"
$UncheckedFolder = "$FinalFolder.unchecked"

# The advice for most problems, one sentence per line.
$DownloadAgain = @(
    'Delete the downloaded files.'
    "Download them again from $ReleasePage"
    'If the check stops again, contact TokenTimer support.'
)
$RunAgain = @(
    'Run the check again.'
    'If it stops again, send this message to TokenTimer support.'
)


# ==========================================================================
# The steps. Each function is explained below, in the same order.
# ==========================================================================

function Invoke-AllSteps {
    # Step 1. Make sure that this script can work on this server.
    # A security policy or a missing tool would otherwise cause an error that looks like a
    # problem in the package.
    Assert-VersionIsValid
    Assert-ScriptIsNotRestricted
    if (-not [Environment]::Is64BitProcess) {
        Stop-Check -Problem 'This PowerShell process is 32-bit' -ToDo 'Use 64-bit PowerShell on Windows Server 2019 or later.'
    }
    Assert-TarIsInstalled

    # Step 2. Find the package and the files that prove its origin.
    # A missing file must stop the script. It must never mean one check fewer.
    $package = Find-Package
    Assert-VersionCanBeChecked $package
    Assert-DownloadIsComplete $package

    # Step 3. Protect the package while the script works.
    # Another user of this server could otherwise replace the package, or an extracted
    # file, just after its check. A second check could delete the files of this one.
    Assert-NoOtherCheckIsRunning
    Assert-FinalFolderIsFree
    New-ProtectedFolder $UncheckedFolder
    $script:PackageLock = Lock-File $package.Archive
    $package.Checksum = Get-FileSha256 $package.Archive

    # Step 4. Compare the package with its checksum and its signed file list.
    # This finds a damaged download, a changed package or a package of another version
    # before extraction. Step 5 checks the signer before expanding the archive.
    if ($package.HasReceipt) {
        Test-Checksum $package
        $receipt = Read-Receipt $package
    }
    $fileListSignature = $null
    if ($package.HasFileList) {
        $fileListSignature = Read-FileListSignature $package
        $fileList = Read-FileList $package $fileListSignature
    } else {
        Test-PublishedChecksum $package
    }
    if ($package.IncludesNode) {
        Test-ComponentList $package $fileList
    }

    # Step 5. Extract the package into the protected folder.
    Expand-Package $package $UncheckedFolder $fileListSignature
    $extractedFiles = @(Get-ExtractedFiles $UncheckedFolder)
    # Windows programs (.exe) and PowerShell scripts (.ps1) contain a signature.
    $programs = @($extractedFiles | Where-Object { $_.Path -match '\.(exe|ps1)$' })

    # Step 6. Compare every extracted file with the signed list.
    # Most files are JavaScript and have no signature of their own. Only this list can show
    # that one of them was changed, added or removed.
    if ($package.HasFileList) {
        Test-AllFiles $extractedFiles $fileList
    }

    # Step 7. Check that TokenTimer signed the programs, the scripts and the file list.
    # Windows accepts the signature of any company that has a certificate. The script must
    # also make sure that this company is TokenTimer.
    Test-WindowsSignatures $programs
    Test-Publisher $programs
    if ($package.HasFileList) {
        Test-FileListSigner $package $programs $fileListSignature
    }

    # Step 8. Compare the result with the receipt of the release.
    # A difference shows that the files do not come from the same release.
    if ($package.HasReceipt) {
        Test-Receipt $programs $receipt
    }

    # Step 9. Give the folder its final name.
    # The installation commands of TokenTimer use this name. They find nothing before this
    # point, so you cannot install an unchecked package by mistake.
    Rename-CheckedFolder
}


# ==========================================================================
# What you see on the screen
# ==========================================================================

function Write-Passed([string]$Text) {
    Write-Host '  OK    ' -ForegroundColor Green -NoNewline
    Write-Host $Text
}

# Ends the check. Every refusal says what is wrong and what to do. If a file is at fault, it
# also gives the name of this file.
# The last part of this script receives the error and shows this message.
function Stop-Check {
    param([string]$Problem, [string]$File, [string[]]$ToDo = $DownloadAgain)

    $script:Refusal = @{ Problem = $Problem; File = $File; ToDo = $ToDo }
    throw $Problem
}

function Write-Refusal {
    Write-Host '  STOP  ' -ForegroundColor Red -NoNewline
    Write-Host ($script:Refusal.Problem -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
    if ($script:Refusal.File) {
        # Show only the name of a file that is in the folder of this script.
        $displayedFile = $script:Refusal.File.Replace("$PSScriptRoot\", '')
        Write-Host ("        File:  $displayedFile" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
    }
    # Write "To do:" before the first sentence and align the next ones below it.
    $label = 'To do:'
    foreach ($sentence in $script:Refusal.ToDo) {
        Write-Host ("        $label $sentence" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
        $label = '      '
    }
    Write-Host ''
    Write-Host 'Nothing was installed.'
}


# ==========================================================================
# Step 1. Make sure that this script can work on this server
# ==========================================================================

# The version becomes part of file names, so it must contain nothing else than a version.
function Assert-VersionIsValid {
    if ($Version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z' -or
        -not (($Version -split '-')[0] -as [version])) {
        Stop-Check -Problem "'$Version' is not a version number" -ToDo @(
            'Use the version you downloaded, for example:'
            '.\verify-agent.ps1 -Version 0.24.0'
        )
    }
}

# App Control and AppLocker are Windows features that let only approved scripts use all of
# PowerShell. Other scripts run in a limited mode and cannot read a certificate.
function Assert-ScriptIsNotRestricted {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Stop-Check -Problem 'A security policy on this server restricts this script' -ToDo @(
            'Ask the person who manages App Control or AppLocker'
            'to allow scripts signed by TokenTimer. Then run the check again.'
        )
    }
}

# Windows includes tar.exe since Windows Server 2019. It extracts the package.
function Assert-TarIsInstalled {
    if (-not (Test-Path -LiteralPath "$env:SystemRoot\System32\tar.exe")) {
        Stop-Check -Problem 'This Windows version has no tar.exe, which extracts the package' `
            -ToDo 'Use 64-bit PowerShell on Windows Server 2019 or later.'
    }
}


# ==========================================================================
# Step 2. Find the package and the files that prove its origin
# ==========================================================================

# TokenTimer publishes two kinds of packages. The generic package uses the Node.js of the
# server. The other one includes Node.js, and its name ends with "-windows-amd64".
function Find-Package {
    $genericName = Join-Path $PSScriptRoot "tokentimer-agent-$Version"
    $nameWithNode = "$genericName-windows-amd64"
    $hasGeneric = Test-Path -LiteralPath "$genericName.tgz"
    $hasNode = Test-Path -LiteralPath "$nameWithNode.tgz"

    if (-not $hasGeneric -and -not $hasNode) {
        Stop-Check -Problem "The package of version $Version is not in the folder of this script" `
            -File "$genericName.tgz" `
            -ToDo "Download it from $ReleasePage", "Save it in $PSScriptRoot"
    }
    if ($hasGeneric -and $hasNode) {
        Stop-Check -Problem 'This folder contains two packages' -File "$nameWithNode.tgz" -ToDo @(
            'Keep only the package that you want to install.'
            'Then run the check again.'
        )
    }

    $packageName = if ($hasNode) { $nameWithNode } else { $genericName }
    # A prerelease such as 0.24.0-rc.1 has the same files as version 0.24.0.
    $versionNumber = [version]($Version -split '-')[0]

    [pscustomobject]@{
        Archive           = "$packageName.tgz"
        Checksum          = $null # Calculated in step 3, when nobody can change the package.
        IncludesNode      = $hasNode

        # The signed list of the packaged files ("inventory"), and its signature.
        HasFileList       = $hasNode -or $versionNumber -gt $LastVersionWithoutFileList
        FileList          = "$packageName.inventory.json"
        FileListSignature = "$packageName.inventory.json.p7"

        # Only the generic package has a separate checksum and receipt.
        HasReceipt        = $hasGeneric
        ChecksumFile      = "$packageName.tgz.sha256"
        Receipt           = Join-Path $PSScriptRoot 'windows-authenticode.json'

        # Only the package with Node.js has a list of its software components. This list is
        # often called SBOM, for "software bill of materials".
        ComponentList     = "$packageName.cdx.json"
    }
}

function Assert-VersionCanBeChecked($Package) {
    if (-not $Package.HasFileList -and -not $PublishedChecksums[$Version]) {
        Stop-Check -Problem "This script cannot check version $Version" `
            -ToDo 'Use a release with a signed file list, or version 0.21.0, 0.21.1, 0.22.0 or 0.23.0.'
    }
}

function Assert-DownloadIsComplete($Package) {
    $requiredFiles = @()
    if ($Package.HasFileList) { $requiredFiles += $Package.FileList, $Package.FileListSignature }
    if ($Package.HasReceipt) { $requiredFiles += $Package.ChecksumFile, $Package.Receipt }
    if ($Package.IncludesNode) { $requiredFiles += $Package.ComponentList }

    $missingFiles = @($requiredFiles | Where-Object { -not (Test-Path -LiteralPath $_) })
    if ($missingFiles) {
        Stop-Check -Problem 'Some files of the release are missing' `
            -File ($missingFiles -join ', ') `
            -ToDo "Download them from $ReleasePage", "Save them in $PSScriptRoot"
    }
}


# ==========================================================================
# Step 3. Protect the package while the script works
# ==========================================================================

# Reserve the name in Program Files, where a standard account cannot preempt it.
function Assert-NoOtherCheckIsRunning {
    try {
        $script:Reservation = [IO.FileStream]::new("$FinalFolder.lock", [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    } catch [UnauthorizedAccessException] {
        Stop-Check -Problem 'This check needs administrator rights' -ToDo @(
            'Open PowerShell with "Run as administrator".'
            'Then run the check again.'
        )
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -in @(32, 33)) {
            Stop-Check -Problem "Another check of version $Version is running on this server" `
                -ToDo 'Wait until it ends, then run the check again.'
        }
        Stop-Check -Problem 'Windows could not reserve the package folder' -File "$FinalFolder.lock" -ToDo $RunAgain
    }
}

# A folder with the final name means "checked". The script never replaces its content.
function Assert-FinalFolderIsFree {
    if (Test-Path -LiteralPath $FinalFolder) {
        Stop-Check -Problem 'The folder for the checked package already exists' `
            -File $FinalFolder `
            -ToDo @(
                'The generic package and the package with Node.js share this folder.'
                'When no installation uses it, remove this extracted folder and check the intended package again.'
            )
    }
}

# Creates a folder that only administrators and Windows itself can change.
function New-ProtectedFolder([string]$Path) {
    try {
        # An earlier check that was interrupted can have left this folder.
        Remove-UncheckedFolder
        $null = New-Item -ItemType Directory -Path $Path
        $script:CreatedFolder = $true
    } catch [UnauthorizedAccessException] {
        Stop-Check -Problem 'This check needs administrator rights' -ToDo @(
            'Open PowerShell with "Run as administrator".'
            'Then run the check again.'
        )
    }

    # Install a fresh access list before copying any package data. Replacing
    # grants for individual accounts can leave other explicit grants in place.
    try {
        $allowed = @('S-1-5-18', 'S-1-5-32-544') # SYSTEM and Administrators
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [Security.AccessControl.InheritanceFlags]'ObjectInherit, ContainerInherit'
        foreach ($sid in $allowed) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', $inherit, 'None', 'Allow'))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        $actual = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $rules = $actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if (!$actual.AreAccessRulesProtected -or $rules.Count -ne $allowed.Count) { throw 'Unexpected access list' }
        foreach ($sid in $allowed) {
            $matchesForSid = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
            if ($matchesForSid.Count -ne 1 -or $matchesForSid[0].IsInherited -or
                $matchesForSid[0].AccessControlType -ne 'Allow' -or $matchesForSid[0].FileSystemRights -ne 'FullControl' -or
                $matchesForSid[0].InheritanceFlags -ne $inherit -or $matchesForSid[0].PropagationFlags -ne 'None') {
                throw 'Unexpected access rule'
            }
        }
    } catch {
        Stop-Check -Problem 'Windows could not protect the folder of the package' `
            -File $Path -ToDo $RunAgain
    }
}

# Runs a program that is part of Windows and returns its messages, instead of mixing them
# with the messages of this script. Afterwards, $LASTEXITCODE is 0 if the program worked.
function Invoke-WindowsTool([string]$Tool, [string[]]$Arguments) {
    # Windows PowerShell 5.1 could otherwise stop at the first message of the program.
    $ErrorActionPreference = 'Continue'
    $messages = & $Tool $Arguments 2>&1
    $messages -join ' '
}

# Deletes the files that did not pass all the checks.
function Remove-UncheckedFolder {
    if (Test-Path -LiteralPath $UncheckedFolder) {
        Assert-NoPackageLinks $UncheckedFolder
        Remove-Item -LiteralPath $UncheckedFolder -Recurse -Force
    }
}

# Keeps the file open until the end of the script. Other programs can still read it, but
# they cannot change, replace or delete it.
function Lock-File([string]$Path) {
    $forReading = 'Read'
    $othersCanOnlyRead = 'Read'
    try {
        [IO.File]::Open($Path, 'Open', $forReading, $othersCanOnlyRead)
    } catch {
        Stop-Check -Problem 'Another program is using the package' -File $Path -ToDo @(
            'Wait until the download is complete, then run the check again.'
        )
    }
}

# Calculates the SHA-256 checksum of a file. The smallest change in the file gives another
# checksum.
function Get-FileSha256([string]$Path) {
    $checksum = Get-FileHash -LiteralPath $Path -Algorithm SHA256
    $checksum.Hash.ToLower()
}


# ==========================================================================
# Step 4. Compare the package with its checksum and its signed file list
# ==========================================================================

# Finds a damaged or incomplete download. This proves nothing about the origin: somebody who
# replaces the package can also replace its checksum file. The next checks cover this risk.
function Test-Checksum($Package) {
    # The checksum file contains the checksum, then the name of the package.
    $checksumLine = Get-Content -LiteralPath $Package.ChecksumFile -Raw
    $publishedChecksum = ($checksumLine -split '\s+')[0]
    if ($publishedChecksum -ne $Package.Checksum) {
        Stop-Check -Problem 'The package does not match its checksum' -File $Package.Archive
    }
    Write-Passed 'The package matches its checksum'
}

# TokenTimer writes the receipt after it has checked the signed package once more before the
# release. The receipt lists each program and script, with the certificate that signed it.
function Read-Receipt($Package) {
    try {
        $receipt = Get-Content -LiteralPath $Package.Receipt -Raw | ConvertFrom-Json
    } catch {
        Stop-Check -Problem 'The signature receipt is damaged' -File $Package.Receipt
    }

    $isForThisPackage = $receipt.status -ceq 'passed' -and
        $receipt.version -ceq $Version -and
        $receipt.archiveSha256 -eq $Package.Checksum
    if (-not $isForThisPackage) {
        Stop-Check -Problem 'The signature receipt belongs to another package' `
            -File $Package.Receipt
    }
    $receipt
}

# Opens the signature of the file list. It is a separate file in a standard format, CMS
# ("cryptographic message syntax"). It works like a sealed envelope that contains a copy of
# the signed list, the signature and the certificate of the signer. PowerShell has no
# command for this format, but .NET can read it.
function Read-FileListSignature($Package) {
    Add-Type -AssemblyName System.Security
    $envelope = New-Object Security.Cryptography.Pkcs.SignedCms
    try {
        $envelope.Decode([IO.File]::ReadAllBytes($Package.FileListSignature))
        # Is the envelope still sealed? "$true" means that this line does not check who
        # sealed it. Steps 5 and 7 bind the signer to the trusted installer and programs.
        $envelope.CheckSignature($true)
    } catch {
        Stop-Check -Problem 'The signature of the file list is damaged' `
            -File $Package.FileListSignature
    }
    if ($envelope.SignerInfos.Count -ne 1) {
        Stop-Check -Problem 'The file list must have exactly one signer' `
            -File $Package.FileListSignature
    }

    @{
        SignedContent = $envelope.ContentInfo.Content
        Certificate   = $envelope.SignerInfos[0].Certificate
    }
}

# Reads the file list, after making sure that it is the signed one and that it describes
# this package.
function Read-FileList($Package, $Signature) {
    # Compare the bytes as text, because PowerShell cannot compare two series of bytes.
    $downloadedList = [Convert]::ToBase64String([IO.File]::ReadAllBytes($Package.FileList))
    $signedList = [Convert]::ToBase64String($Signature.SignedContent)
    if ($downloadedList -cne $signedList) {
        Stop-Check -Problem 'The file list was changed after it was signed' `
            -File $Package.FileList
    }

    # Without this, somebody could give you an older package of TokenTimer, with a known
    # security problem, under the name of the new version.
    $fileList = [Text.Encoding]::UTF8.GetString($Signature.SignedContent) | ConvertFrom-Json
    $architecture = if ($Package.IncludesNode) { 'amd64' } else { 'generic' }
    $isForThisPackage = $fileList.version -ceq $Version -and
        $fileList.architecture -ceq $architecture -and
        $fileList.archive.sha256 -eq $Package.Checksum
    if (-not $isForThisPackage) {
        Stop-Check -Problem 'The file list belongs to another package' -File $Package.FileList
    }
    Write-Passed 'The signed file list belongs to this package'
    $fileList
}

# For the versions without a signed list: compares the package with the table at the top of
# this script. The same checksum means the same package, so all its files are unchanged.
function Test-PublishedChecksum($Package) {
    if ($PublishedChecksums[$Version] -ne $Package.Checksum) {
        Stop-Check -Problem "This is not the package that TokenTimer published as $Version" `
            -File $Package.Archive
    }
    Write-Passed "This is the package that TokenTimer published as $Version"
}

# The list of software components (SBOM) is not in the package, so the signed file list has
# its checksum. You may use it later to search for components with security problems.
function Test-ComponentList($Package, $FileList) {
    if ($FileList.sbom.sha256 -ne (Get-FileSha256 $Package.ComponentList)) {
        Stop-Check -Problem 'The list of software components (SBOM) was changed' `
            -File $Package.ComponentList
    }
    Write-Passed 'The list of software components is unchanged'
}


# ==========================================================================
# Step 5. Extract the package into the protected folder
# ==========================================================================

# Accept the same Windows-safe names and entry types as the inventory builder.
# Read both listings before extracting anything. The verbose one identifies hard
# links and symbolic links, the plain one gives the exact name for each entry.
function Assert-PackageEntries([string[]]$Names, [string[]]$Details) {
    if (!$Names.Count -or $Names.Count -gt 20000 -or $Names.Count -ne $Details.Count) {
        Stop-Check -Problem 'The package file list could not be read safely'
    }
    $seen = @{}
    for ($i = 0; $i -lt $Names.Count; $i++) {
        $name = $Names[$i].TrimEnd('/')
        $directory = $Details[$i].StartsWith('d')
        if ((-not $directory -and -not $Details[$i].StartsWith('-')) -or
            -not $Details[$i].EndsWith(" $($Names[$i])", [StringComparison]::Ordinal) -or
            $Details[$i].Contains(' link to ') -or $Details[$i].Contains(' -> ') -or
            $name.Length -gt 1024 -or $name -cnotmatch '^package(/[a-zA-Z0-9._-]{1,255})*\z' -or
            (-not $directory -and ($name -ceq 'package' -or $name -cne $Names[$i])) -or $seen.ContainsKey($name)) {
            Stop-Check -Problem 'The package contains a link or an unsupported entry'
        }
        foreach ($part in $name.Split('/')) {
            if ($part.EndsWith('.') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
                Stop-Check -Problem 'The package contains an unsafe Windows file name'
            }
        }
        $seen[$name] = $true
    }
    if (!$seen.ContainsKey('package/scripts/install-agent.ps1')) {
        Stop-Check -Problem 'The package contains no program signed by TokenTimer'
    }
}

# The inventory and installer share a certificate, including for the separately
# signed Node.js package. Read just the installer on standard output. No archive
# path selects a destination. Windows checks its timestamp and trust even after
# the short-lived signing certificate expires.
function Assert-InstallerSigner($Package, [string]$Folder, $FileListSignature) {
    $path = 'package/scripts/install-agent.ps1'
    $probe = Join-Path $Folder 'publisher.ps1'
    $process = [Diagnostics.Process]::new()
    try {
        $process.StartInfo.FileName = "$env:SystemRoot\System32\tar.exe"
        $process.StartInfo.WorkingDirectory = $Folder
        $process.StartInfo.Arguments = "-xOzf download.tgz $path"
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        $output = [IO.File]::Open($probe, 'CreateNew', 'Write', 'None')
        try {
            $null = $process.Start()
            $errors = $process.StandardError.ReadToEndAsync()
            $inputStream = $process.StandardOutput.BaseStream
            $buffer = [byte[]]::new(65536)
            while (($count = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                if ($output.Length + $count -gt 16MB) {
                    $process.Kill()
                    Stop-Check -Problem 'The installer in this package is too large'
                }
                $output.Write($buffer, 0, $count)
            }
            $process.WaitForExit()
            if ($process.ExitCode -ne 0 -or $errors.Result -or !$output.Length) {
                Stop-Check -Problem 'The installer in this package could not be read'
            }
        } finally { $output.Dispose() }

        $signature = Get-AuthenticodeSignature -LiteralPath $probe
        Assert-SignatureIsValid $signature $path
        if ((Get-CertificateUsages $signature.SignerCertificate) -cnotcontains $TokenTimerPublisherId) {
            Stop-Check -Problem 'A program or script was not signed by TokenTimer' -File $path
        }
        if ((Get-CertificateSha256 $signature.SignerCertificate) -cne (Get-CertificateSha256 $FileListSignature.Certificate)) {
            Stop-Check -Problem 'The file list and the programs do not have the same signer' `
                -File $Package.FileListSignature
        }
    } finally {
        $process.Dispose()
        if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Force }
    }
}

# Refuse reparse points before traversing a directory, including a staging
# directory left behind by an older or interrupted check.
function Assert-NoPackageLinks([string]$Folder) {
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push($Folder)
    while ($pending.Count) {
        $path = $pending.Pop()
        $attributes = [IO.File]::GetAttributes($path)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            Stop-Check -Problem 'A package folder contains a link. Keep it for administrator review' -ToDo $RunAgain
        }
        if ($attributes -band [IO.FileAttributes]::Directory) {
            foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($path)) { $pending.Push($entry) }
        }
    }
}

function Expand-Package($Package, [string]$Folder, $FileListSignature) {
    # tar.exe cannot represent all Windows download paths. Work with a fixed,
    # relative name under the protected folder and check the copy's digest.
    $copy = Join-Path $Folder 'download.tgz'
    $stream = [IO.File]::Open($copy, 'CreateNew', 'Write', 'None')
    try {
        $script:PackageLock.Position = 0
        $script:PackageLock.CopyTo($stream)
    } finally { $stream.Dispose() }
    $staged = Lock-File $copy
    try {
        if ((Get-FileSha256 $copy) -cne $Package.Checksum) {
            Stop-Check -Problem 'The package changed while it was copied' -File $Package.Archive
        }
        $tar = "$env:SystemRoot\System32\tar.exe"
        Push-Location -LiteralPath $Folder
        try {
            if ($Package.HasFileList) {
                try {
                    $names = @(& $tar -tzf download.tgz 2>$null)
                    if ($LASTEXITCODE) { throw 'Cannot read archive' }
                    $details = @(& $tar -tvzf download.tgz 2>$null)
                    if ($LASTEXITCODE) { throw 'Cannot read archive' }
                } catch { Stop-Check -Problem 'The archive file list is damaged' -File $Package.Archive }
                Assert-PackageEntries $names $details
                Assert-InstallerSigner $Package $Folder $FileListSignature
            }
            $null = Invoke-WindowsTool $tar @('-xzf', 'download.tgz')
            if ($LASTEXITCODE -ne 0) {
                Stop-Check -Problem 'The package could not be extracted' -File $Package.Archive `
                    -ToDo 'Check the available disk space and download the package again.'
            }
        } finally { Pop-Location }
    } finally {
        $staged.Dispose()
        Remove-Item -LiteralPath $copy -Force
    }

    Assert-NoPackageLinks $Folder
    $administrators = '*S-1-5-32-544'
    $null = Invoke-WindowsTool 'icacls' @($Folder, '/setowner', $administrators, '/T', '/L', '/Q')
    if ($LASTEXITCODE -ne 0) {
        Stop-Check -Problem 'Windows could not change the owner of the extracted files' `
            -File $Folder -ToDo $RunAgain
    }
}

# Returns one entry for each extracted file, also for hidden files.
function Get-ExtractedFiles([string]$Folder) {
    foreach ($file in Get-ChildItem -LiteralPath $Folder -Recurse -File -Force) {
        # The lists of TokenTimer use paths such as package/scripts/install-agent.ps1.
        $pathInFolder = $file.FullName.Substring($Folder.Length + 1)
        [pscustomobject]@{
            Path        = $pathInFolder.Replace('\', '/')
            FullName    = $file.FullName
            Sha256      = Get-FileSha256 $file.FullName
            Certificate = $null # Filled in step 7 for the programs and scripts.
        }
    }
}


# ==========================================================================
# Step 6. Compare every extracted file with the signed list
# ==========================================================================

function Test-AllFiles($ExtractedFiles, $FileList) {
    $signedLines = @(foreach ($file in $FileList.files) { "$($file.path)|$($file.sha256)" })
    $actualLines = @(foreach ($file in $ExtractedFiles) { "$($file.Path)|$($file.Sha256)" })
    Assert-SameLines $signedLines $actualLines 'A file in the package differs from the file list'
    Write-Passed "All $($ExtractedFiles.Count) files match the file list"
}

# Stops at the first line that is not in both lists. Each line starts with the path of a
# file, so a changed, an added and a missing file all make a difference. Windows does not
# allow "|" in a file name, so it safely separates the path from the rest.
function Assert-SameLines([string[]]$Expected, [string[]]$Actual, [string]$Problem) {
    $differences = @(Compare-Object $Expected $Actual -CaseSensitive)
    if ($differences.Count -gt 0) {
        $differentFile = $differences[0].InputObject.Split('|')[0]
        Stop-Check -Problem $Problem -File $differentFile
    }
}


# ==========================================================================
# Step 7. Check that TokenTimer signed the programs, the scripts and the file list
# ==========================================================================

# Asks Windows to check each signature: is the file unchanged since it was signed, and does
# Windows trust the certificate?
function Test-WindowsSignatures($Programs) {
    foreach ($program in $Programs) {
        $signature = Get-AuthenticodeSignature -LiteralPath $program.FullName
        Assert-SignatureIsValid $signature $program.Path
        $program.Certificate = $signature.SignerCertificate
    }
    Write-Passed "All $($Programs.Count) programs and scripts have a valid signature"
}

function Assert-SignatureIsValid($Signature, [string]$Path) {
    if ($Signature.Status -eq 'NotSigned') {
        Stop-Check -Problem 'A program or script is not signed' -File $Path
    }
    if ($Signature.Status -eq 'HashMismatch') {
        Stop-Check -Problem 'A program or script was changed after it was signed' -File $Path
    }
    if ($Signature.Status -ne 'Valid') {
        Stop-Check -Problem 'Windows does not trust the signature of a program or script' `
            -File $Path `
            -ToDo @(
                'A server without internet access may lack this root certificate of Microsoft:'
                'Microsoft Identity Verification Root Certificate Authority 2020'
                'Install it, then run the check again.'
                'If the server already has it, contact TokenTimer support.'
            )
    }

    # Windows also accepts a signature that is not in the file itself but in a separate list,
    # a "catalog". TokenTimer does not use catalogs, so the script refuses this signature.
    if ($Signature.SignatureType -ne 'Authenticode') {
        Stop-Check -Problem 'A program or script does not contain its own signature' -File $Path
    }

    # The certificates of TokenTimer expire after a few days. The time stamp comes from an
    # independent service. It proves that the file was signed before the certificate expired.
    if (-not $Signature.TimeStamperCertificate) {
        Stop-Check -Problem 'The signature of a program or script has no time stamp' -File $Path
    }
}

# Makes sure that TokenTimer signed the programs and scripts. Somebody else with a valid
# certificate could otherwise sign a changed package, and Windows would accept it.
function Test-Publisher($Programs) {
    $ourPrograms = @(Select-AllExceptNode $Programs)
    if ($ourPrograms.Count -eq 0) {
        Stop-Check -Problem 'The package contains no program signed by TokenTimer'
    }
    foreach ($program in $ourPrograms) {
        if ((Get-CertificateUsages $program.Certificate) -cnotcontains $TokenTimerPublisherId) {
            Stop-Check -Problem 'A program or script was not signed by TokenTimer' `
                -File $program.Path
        }
    }

    $signer = Get-SignerName $ourPrograms[0].Certificate
    $node = $Programs | Where-Object { $_.Path -ceq $NodeProgram }
    if ($node) {
        $nodeSigner = Get-SignerName $node.Certificate
        Write-Passed "$signer signed them, except node.exe, signed by $nodeSigner"
    } else {
        Write-Passed "$signer signed them"
    }
}

# Returns all programs and scripts except node.exe. The signed file list also covers
# node.exe, so nobody can replace it.
function Select-AllExceptNode($Programs) {
    $Programs | Where-Object { $_.Path -cne $NodeProgram }
}

# Makes sure that TokenTimer also signed the file list. Somebody could otherwise change a
# file, write a new list and sign it with their own certificate.
#
# Windows checks the certificate of a program, but not the certificate of a list. TokenTimer
# signs both with the same certificate in each release. Windows has just accepted this
# certificate for the programs, so the list must have exactly the same one.
function Test-FileListSigner($Package, $Programs, $FileListSignature) {
    $listCertificate = Get-CertificateSha256 $FileListSignature.Certificate
    foreach ($program in Select-AllExceptNode $Programs) {
        if ((Get-CertificateSha256 $program.Certificate) -cne $listCertificate) {
            Stop-Check -Problem 'The file list and the programs do not have the same signer' `
                -File $Package.FileListSignature
        }
    }
    Write-Passed 'The file list has the same signer'
}

# A certificate says what it can be used for, as a series of numbers ("enhanced key usage").
# One of them is the publisher ID that Microsoft gave to the company.
function Get-CertificateUsages($Certificate) {
    foreach ($extension in $Certificate.Extensions) {
        foreach ($usage in $extension.EnhancedKeyUsages) { $usage.Value }
    }
}

# Calculates the SHA-256 checksum of a certificate. It identifies this certificate only, and
# not another certificate with the same name.
function Get-CertificateSha256($Certificate) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    $checksumBytes = $algorithm.ComputeHash($Certificate.RawData)
    # .NET writes the bytes as "A1-B2-C3". The receipt uses "a1b2c3".
    [BitConverter]::ToString($checksumBytes).Replace('-', '').ToLower()
}

# Returns the company name in a certificate.
function Get-SignerName($Certificate) {
    $ofTheIssuer = $false
    $Certificate.GetNameInfo('SimpleName', $ofTheIssuer)
}


# ==========================================================================
# Step 8. Compare the result with the receipt of the release
# ==========================================================================

function Test-Receipt($Programs, $Receipt) {
    $receiptLines = @(foreach ($file in $Receipt.files) {
            "package/$($file.path)|$($file.sha256)|$($file.publisherSha256)"
        })
    $actualLines = @(foreach ($program in $Programs) {
            "$($program.Path)|$($program.Sha256)|$(Get-CertificateSha256 $program.Certificate)"
        })
    $problem = 'A program or script differs from the signature receipt'
    Assert-SameLines $receiptLines $actualLines $problem
    Write-Passed 'The signature receipt matches these programs and scripts'
}


# ==========================================================================
# Step 9. Give the folder its final name
# ==========================================================================

# An antivirus may still be reading the new files, and Windows then refuses the new name.
# The script tries for about 10 seconds before it gives up.
function Rename-CheckedFolder {
    $attemptsLeft = 20
    while ($true) {
        try {
            Rename-Item -LiteralPath $UncheckedFolder -NewName (Split-Path -Leaf $FinalFolder)
            return
        } catch {
            $attemptsLeft--
            if ($attemptsLeft -eq 0) {
                Stop-Check -Problem 'Another program is using the extracted files' `
                    -File $UncheckedFolder -ToDo $RunAgain
            }
            Start-Sleep -Milliseconds 500
        }
    }
}


# ==========================================================================
# Run the steps
# ==========================================================================

$script:Refusal = $null
$script:PackageLock = $null
$script:Reservation = $null
$script:CreatedFolder = $false
Write-Host ("TokenTimer agent $Version" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
try {
    Invoke-AllSteps
} catch {
    # Stop-Check has prepared the message, except for an error that nobody expected.
    if (-not $script:Refusal) {
        $script:Refusal = @{
            Problem = "The check could not finish: $($_.Exception.Message)"
            ToDo    = $RunAgain
        }
    }
    Write-Refusal
    # Tells a script that runs this one that the check failed.
    exit 1
} finally {
    # This also runs after a refusal or Ctrl+C. After a success, the folder has its final
    # name and there is nothing to delete.
    if ($script:PackageLock) { $script:PackageLock.Dispose() }
    try {
        if ($script:CreatedFolder) { Remove-UncheckedFolder }
    } catch {
        Write-Host "Delete this folder, its content is not checked: $UncheckedFolder"
    }
    if ($script:Reservation) { $script:Reservation.Dispose() }
}

Write-Host ''
Write-Host 'Ready to install. Next:'
Write-Host "  cd `"$FinalFolder\package`""
