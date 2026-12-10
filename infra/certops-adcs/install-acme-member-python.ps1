param(
    [Parameter(Mandatory)][string]$RunDirectory,
    [Parameter(Mandatory)][string]$MemberVmId,
    [Parameter(Mandatory)][string]$MemberResourceId,
    [Parameter(Mandatory)][DateTimeOffset]$ExpiresAt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    throw 'ACME Python bootstrap requires the original LocalSystem member'
}
. (Join-Path $PSScriptRoot 'store-acme-member-host.ps1')
. (Join-Path $PSScriptRoot 'store-acme-member-python.ps1')

Confirm-AcmeStoreMemberRunDirectory $RunDirectory
Confirm-AcmeStoreMember $MemberVmId $MemberResourceId $ExpiresAt

$profile = Get-AcmeStoreMemberPythonProfile
# The protected bootstrap supplies the pinned archive before any AGE media is opened.
$archive = Join-Path $RunDirectory "python-$($profile.version)-embed-amd64.zip"
$tools = Join-Path $RunDirectory 'tools'
$stage = Join-Path $tools 'python'
$python = Join-Path $stage 'python.exe'
$guard = [Collections.Generic.List[IDisposable]]::new()
$expanded = $false
$completed = $false
try {
    Confirm-AcmeStoreMemberDirectory $tools
    Confirm-AcmeStoreMemberAcl $archive
    Expand-AcmeStoreMemberPythonArchive -ArchivePath $archive -Stage $stage -ExpiresAt $ExpiresAt
    $expanded = $true
    Open-AcmeStoreMemberPythonImage -Stage $stage -Guard $guard -ExpiresAt $ExpiresAt
    Confirm-AcmeStoreMemberPythonAcl $stage
    if ([DateTimeOffset]::UtcNow -ge $ExpiresAt) { throw 'The original lease expired before CPython readback' }
    $completed = $true
} finally {
    for ($index = $guard.Count - 1; $index -ge 0; $index--) { $guard[$index].Dispose() }
    if ($expanded -and -not $completed) {
        foreach ($name in $profile.entries.Keys) { [IO.File]::Delete((Join-Path $stage $name)) }
        [IO.Directory]::Delete($stage,$false)
    }
}
[ordered]@{archiveSha256=$profile.archiveSha256;executableSha256=$profile.executableSha256;path=$python} |
    ConvertTo-Json -Compress
