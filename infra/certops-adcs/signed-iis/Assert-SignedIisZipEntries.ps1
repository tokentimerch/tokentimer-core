function Get-CertOpsSignedIisZipEntryLimits {
  param(
    [Parameter(Mandatory)][string]$Version
  )

  if ($Version -cnotmatch '\A0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?\z') {
    throw 'Expected the admitted signed IIS package version'
  }

  # The standard IIS runner already requires precisely these staged files.
  $stem = "tokentimer-agent-$Version-windows-amd64"
  $allowed = [Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
  $allowed.Add("$stem.tgz",128MB)
  $allowed.Add("$stem.inventory.json",16MB)
  $allowed.Add("$stem.inventory.json.p7",8MB)
  $allowed.Add("$stem.cdx.json",16MB)
  $allowed.Add('launcher-policy.json',16KB)
  $allowed.Add('tokentimer-agent-launcher.exe',32MB)
  $allowed.Add('package-receipt.json',16KB)
  $allowed.Add('launcher-receipt.json',16KB)
  return ,$allowed
}

function Assert-CertOpsSignedIisZipEntries {
  param(
    [Parameter(Mandatory)][System.IO.Compression.ZipArchive]$Archive,
    [Parameter(Mandatory)][string]$Version
  )

  $allowed = Get-CertOpsSignedIisZipEntryLimits $Version
  if ($Archive.Entries.Count -ne $allowed.Count) {
    throw 'Expected exactly the signed IIS media entries'
  }
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($entry in $Archive.Entries) {
    if (-not $allowed.ContainsKey($entry.FullName) -or -not $seen.Add($entry.FullName) -or
        $entry.Length -lt 1 -or $entry.Length -gt $allowed[$entry.FullName]) {
      throw 'Unexpected entry in the signed IIS media bundle'
    }
  }
}
