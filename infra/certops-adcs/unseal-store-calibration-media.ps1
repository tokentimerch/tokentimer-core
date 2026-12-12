param(
    [Parameter(Mandatory)][string]$MetadataPath,
    [Parameter(Mandatory)][string]$RoleRoot,
    [Parameter(Mandatory)][string]$Ciphertext,
    [Parameter(Mandatory)][string]$Stage
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')

$metadata = Get-Content -LiteralPath $MetadataPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$recipient = Get-Content -LiteralPath (Join-Path $RoleRoot 'recipient.json') -Raw | ConvertFrom-Json -AsHashtable
if ($recipient.scope -cne 'store-calibration-member-recipient-v1' -or $recipient.vmId -cne $metadata.prepared.memberVmId -or
    $recipient.receiverRunId -cne $metadata.approval.runId -or $recipient.manifestSha256 -cne $metadata.approval.manifestSha256) {
    throw 'The private recipient differs from the approved calibration member'
}
$age = Join-Path $RoleRoot 'age.exe'
$identity = Join-Path $RoleRoot 'identity.agekey'
$zip = Join-Path (Split-Path -Parent $Stage) 'handoff.zip'
$lease = [DateTimeOffset]::Parse($metadata.prepared.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
if ([DateTimeOffset]::UtcNow -ge $lease -or (Test-Path -LiteralPath $Stage) -or (Test-Path -LiteralPath $zip)) {
    throw 'A fresh protected media staging directory and live lease are required'
}
$ageHandle = Open-VerifiedStoreCalibrationFile $age $recipient.ageSha256 32MB
try {
    $identityHandle = Open-VerifiedStoreCalibrationFile $identity $recipient.identitySha256 4096
    try {
        & $age '-d' '-i' $identity '-o' $zip $Ciphertext 2>$null
        if ($LASTEXITCODE) { throw 'The sealed media does not belong to the original member recipient' }
    } finally { $identityHandle.Dispose() }
} finally { $ageHandle.Dispose() }

try {
    if ((Get-Item -LiteralPath $zip).Length -gt 256MB) { throw 'Oversized original media bundle' }
    $allowed = [System.Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
    $allowed.Add('launcher-policy.json',1MB)
    $allowed.Add('tokentimer-agent-launcher.exe',32MB)
    $allowed.Add('package-receipt.json',1MB)
    $allowed.Add('launcher-receipt.json',1MB)
    $allowed.Add('store-collector.exe',16MB)
    $allowed.Add('store-process-witness.exe',16MB)
    $allowed.Add('store-process-witness-build.json',4096)
    $allowed.Add('store-scm-controller.exe',16MB)
    $allowed.Add('store-scm-controller-build.json',4096)
    $allowed.Add('security-observer-reader.exe',16MB)
    $allowed.Add('protected-etw-store-reader.exe',32MB)
    $allowed.Add('native-role.json',65536)
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $pattern = '^tokentimer-agent-0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?-windows-amd64(?:-qualification-adcs-proof-only)?\.tgz$'
        $packages = @($archive.Entries | Where-Object FullName -cmatch $pattern)
        if ($packages.Count -ne 1) { throw 'Exactly one signed 0.21 Windows amd64 archive is required' }
        $stem = [IO.Path]::GetFileNameWithoutExtension($packages[0].FullName)
        $allowed.Add("$stem.tgz",128MB)
        $allowed.Add("$stem.inventory.json.p7",8MB)
        $allowed.Add("$stem.cdx.json",16MB)
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if ($archive.Entries.Count -ne $allowed.Count) { throw 'Exact media and helper entry count required' }
        foreach ($entry in $archive.Entries) {
            if (-not $allowed.ContainsKey($entry.FullName) -or -not $seen.Add($entry.FullName) -or
                $entry.Length -le 0 -or $entry.Length -gt $allowed[$entry.FullName]) {
                throw 'Unexpected entry in the scoped sealed media bundle'
            }
        }
        New-Item -ItemType Directory -Path $Stage | Out-Null
        foreach ($entry in $archive.Entries) {
            if ([DateTimeOffset]::UtcNow -ge $lease) { throw 'Store lease expired during media staging' }
            $path = Join-Path $Stage $entry.FullName
            $read = $entry.Open()
            $write = [IO.File]::Open($path,'CreateNew','Write','None')
            try {
                $buffer = [byte[]]::new(65536)
                $total = 0L
                while (($count = $read.Read($buffer,0,$buffer.Length)) -gt 0) {
                    $total += $count
                    if ($total -gt $entry.Length -or [DateTimeOffset]::UtcNow -ge $lease) { throw 'Staged entry exceeded its bound' }
                    $write.Write($buffer,0,$count)
                }
                if ($total -ne $entry.Length) { throw 'Incomplete staged media entry' }
                $write.Flush($true)
            } finally { $write.Dispose(); $read.Dispose() }
        }
    } finally { $archive.Dispose() }
} finally { if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force } }
