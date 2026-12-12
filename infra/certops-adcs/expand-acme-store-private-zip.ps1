# Shared by the ACME member intake and the offline ZIP boundary test.
function Expand-CertOpsAcmeStoreZip {
    param(
        [Parameter(Mandatory)][IO.Stream]$InputStream,
        [Parameter(Mandatory)][string]$Stage,
        [Parameter(Mandatory)][Collections.IDictionary]$Entries,
        [Parameter(Mandatory)][Collections.IDictionary]$Limits,
        [Parameter(Mandatory)][DateTimeOffset]$ExpiresAt
    )
    if ($InputStream.Length -lt 22 -or $InputStream.Length -gt 256MB -or
        $Entries.Count -ne $Limits.Count -or (Test-Path -LiteralPath $Stage) -or
        [DateTimeOffset]::UtcNow -ge $ExpiresAt) {
        throw 'An original bounded ACME ZIP, new stage and live lease are required'
    }
    $allowed = [Collections.Generic.Dictionary[string,long]]::new([StringComparer]::Ordinal)
    foreach ($name in $Limits.Keys) {
        if ($name -cnotmatch '^[a-zA-Z0-9_][a-zA-Z0-9._-]*[a-zA-Z0-9_]$' -or $Entries[$name] -cnotmatch '^[a-f0-9]{64}$' -or
            $Limits[$name] -lt 1 -or $Limits[$name] -gt 128MB) {
            throw 'Unexpected exact ACME media plan'
        }
        $allowed.Add($name, $Limits[$name])
    }
    $archive = [IO.Compression.ZipArchive]::new($InputStream,[IO.Compression.ZipArchiveMode]::Read,$true)
    $created = [Collections.Generic.List[string]]::new()
    $stageCreated = $false
    $complete = $false
    try {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if ($archive.Entries.Count -ne $allowed.Count) { throw 'Exact ACME ZIP inventory required' }
        foreach ($entry in $archive.Entries) {
            $attributes = $entry.ExternalAttributes
            if (-not $allowed.ContainsKey($entry.FullName) -or -not $seen.Add($entry.FullName) -or
                $entry.Length -lt 1 -or $entry.Length -gt $allowed[$entry.FullName] -or
                ($attributes -band [int][IO.FileAttributes]::ReparsePoint) -or
                (($attributes -shr 16) -band 0xf000) -eq 0xa000) {
                throw 'Unreviewed, duplicated or unbounded ACME ZIP entry'
            }
        }
        New-Item -ItemType Directory -Path $Stage -ErrorAction Stop | Out-Null
        $stageCreated = $true
        $buffer = [byte[]]::new(65536)
        foreach ($entry in $archive.Entries) {
            if ([DateTimeOffset]::UtcNow -ge $ExpiresAt) { throw 'ACME lease expired during staging' }
            $file = Join-Path $Stage $entry.FullName
            $read = $entry.Open()
            try {
                $write = [IO.File]::Open($file,'CreateNew','Write','None')
                $created.Add($file)
                try {
                    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
                    try {
                        $total = 0L
                        while (($count = $read.Read($buffer,0,$buffer.Length)) -gt 0) {
                            $total += $count
                            if ($total -gt $entry.Length -or [DateTimeOffset]::UtcNow -ge $ExpiresAt) {
                                throw 'ACME entry exceeded its approved bound'
                            }
                            $hash.AppendData($buffer,0,$count)
                            $write.Write($buffer,0,$count)
                        }
                        $digest = [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
                        if ($total -ne $entry.Length -or $digest -cne $Entries[$entry.FullName]) {
                            throw 'Original ACME entry does not match its approved bytes'
                        }
                        $write.Flush($true)
                    } finally { $hash.Dispose() }
                } finally { $write.Dispose() }
            } finally { $read.Dispose() }
        }
        $complete = $true
    } finally {
        $archive.Dispose()
        if ($stageCreated -and -not $complete) {
            foreach ($file in $created) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($Stage,$false)
        }
    }
}
