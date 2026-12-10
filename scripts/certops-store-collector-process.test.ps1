$ErrorActionPreference = 'Stop'
$observer = Join-Path $PSScriptRoot '../infra/certops-adcs/hold-store-collector-process.ps1'
$source = Get-Content -LiteralPath $observer -Raw
$delimiter = [char]39
$definition = [regex]::Match($source, ('(?s)Add-Type -TypeDefinition @' + $delimiter + '\r?\n(.*?)\r?\n' + $delimiter + '@')).Groups[1].Value
if (!$definition) { throw 'Original Win32 reader source unavailable' }
Add-Type -TypeDefinition $definition

function Assert-Refused([scriptblock]$Action) {
    try { $null = & $Action } catch { return }
    throw 'Unexpected positive native observation'
}

# Only the native query implementation is exercised here. The protected guest
# entry point always passes the literal LocalSystem SID to this implementation.
$shell = (Get-Process -Id $PID).Path
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$held = [TokenTimer.CertOps.Qualification.HeldStoreCollectorProcess]::new([uint32]$PID, $shell)
try {
    $first = $held.Read($sid)
    $second = $held.Read($sid)
    if ($first.pid -ne $PID -or $first.createdFileTime -cnotmatch '^[0-7][a-f0-9]{15}$' -or
        ($first | ConvertTo-Json -Compress) -cne ($second | ConvertTo-Json -Compress)) {
        throw 'Two native samples did not bind the same live process frame'
    }
    $otherSid = if ($sid -ceq 'S-1-5-18') { 'S-1-5-19' } else { 'S-1-5-18' }
    Assert-Refused { $held.Read($otherSid) }
} finally { $held.Dispose() }

$wrongImage = [TokenTimer.CertOps.Qualification.HeldStoreCollectorProcess]::new([uint32]$PID, (Join-Path $env:SystemRoot 'System32/notepad.exe'))
try { Assert-Refused { $wrongImage.Read($sid) } } finally { $wrongImage.Dispose() }

$child = Start-Process -FilePath $shell -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 2' -WindowStyle Hidden -PassThru
try {
    $original = [TokenTimer.CertOps.Qualification.HeldStoreCollectorProcess]::new([uint32]$child.Id, $shell)
    try {
        $null = $original.Read($sid)
        if (!$child.WaitForExit(10000)) { throw 'Owned test child did not exit naturally within its bound' }
        Assert-Refused { $original.Read($sid) }
    } finally { $original.Dispose() }
} finally { $child.Dispose() }

Write-Output 'Native same-handle recheck passed. Wrong SID, wrong image and exited handle refused.'
