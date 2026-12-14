. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
. (Join-Path $PSScriptRoot 'expand-acme-store-private-zip.ps1')

function Get-AcmeStoreMemberPythonProfile {
    Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'store-acme-python-runtime.json') |
        ConvertFrom-Json -AsHashtable
}

function Expand-AcmeStoreMemberPythonArchive {
    param([string]$ArchivePath, [string]$Stage, [DateTimeOffset]$ExpiresAt)
    $profile = Get-AcmeStoreMemberPythonProfile
    $archive = Open-VerifiedStoreCalibrationFile $ArchivePath $profile.archiveSha256 $profile.archiveBytes
    try {
        if ($archive.Stream.Length -ne $profile.archiveBytes) { throw 'Approved CPython archive length differs' }
        $entries = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
        $limits = [Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
        foreach ($name in $profile.entries.Keys) {
            $entries.Add($name, $profile.entries[$name].sha256)
            $limits.Add($name, $profile.entries[$name].bytes)
        }
        Expand-CertOpsAcmeStoreZip -InputStream $archive.Stream -Stage $Stage -Entries $entries -Limits $limits -ExpiresAt $ExpiresAt
    } finally { $archive.Dispose() }
}

function Open-AcmeStoreMemberPythonImage {
    param([string]$Stage, [Collections.Generic.List[IDisposable]]$Guard, [DateTimeOffset]$ExpiresAt)
    $profile = Get-AcmeStoreMemberPythonProfile
    $children = @(Get-ChildItem -LiteralPath $Stage -Force)
    if ($children.Count -ne $profile.entries.Count) { throw 'Unexpected file in the approved CPython image' }
    foreach ($child in $children) {
        $name = $child.Name
        if ([DateTimeOffset]::UtcNow -ge $ExpiresAt -or $name -cnotin $profile.entries.Keys) {
            throw 'The approved CPython image differs or the original lease expired'
        }
        $entry = $profile.entries[$name]
        $held = Open-VerifiedStoreCalibrationFile (Join-Path $Stage $name) $entry.sha256 $entry.bytes
        $Guard.Add($held)
        if ($held.Stream.Length -ne $entry.bytes) { throw 'Approved CPython file length differs' }
        if ($name -ceq 'python.exe') {
            if ($entry.sha256 -cne $profile.executableSha256) { throw 'Approved CPython executable digest differs' }
            Confirm-StoreCalibrationAmd64Program $held.Stream
        }
    }
}

function Confirm-AcmeStoreMemberPythonAcl([string]$Stage) {
    Confirm-AcmeStoreMemberDirectory $Stage
    foreach ($name in (Get-AcmeStoreMemberPythonProfile).entries.Keys) {
        Confirm-AcmeStoreMemberAcl (Join-Path $Stage $name)
    }
}
