#Requires -Version 7.4
param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot '../infra/certops-adcs/OriginalStoreProcesses.cs')
$image = (Get-Process -Id $PID).Path

function Start-StockProcess([int]$Milliseconds) {
    $start = [Diagnostics.ProcessStartInfo]::new($image)
    foreach ($arg in @('-NoProfile', '-NonInteractive', '-Command', "Start-Sleep -Milliseconds $Milliseconds")) {
        $start.ArgumentList.Add($arg)
    }
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    [Diagnostics.Process]::Start($start)
}

function Start-Witness {
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    [Diagnostics.Process]::Start($start)
}

function Get-WitnessFrame($Process) {
    $line = $Process.StandardOutput.ReadLineAsync()
    if (!$line.Wait(12000) -or !$line.Result) { throw 'No bounded witness reply' }
    $line.Result | ConvertFrom-Json
}

function Get-OriginalFacts($Process) {
    [ordered]@{ pid = $Process.Id; createdFileTime = $Process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString('x16'); image = $image }
}

$hostProcess = $null
$worker = $null
$witness = $null
$invalid = $null
try {
    $hostProcess = Start-StockProcess 5500
    $worker = Start-StockProcess 6000
    $bind = [ordered]@{
        type = 'bind'
        candidateArchiveSha256 = 'c' * 64
        captureId = 'b' * 32
        observationRunId = 'a' * 32
        host = Get-OriginalFacts $hostProcess
        worker = Get-OriginalFacts $worker
    }

    $invalid = Start-Witness
    $wrong = [ordered]@{} + $bind
    $wrong.host = [ordered]@{} + $bind.host
    $birth = [Convert]::ToInt64($bind.host.createdFileTime, 16)
    $wrong.host.createdFileTime = ($birth - 1).ToString('x16')
    $invalid.StandardInput.WriteLine(($wrong | ConvertTo-Json -Compress -Depth 4))
    $invalid.StandardInput.Close()
    if (!$invalid.WaitForExit(5000) -or $invalid.ExitCode -ne 1 -or $invalid.StandardOutput.ReadToEnd()) {
        throw 'Witness accepted the wrong process lifetime'
    }

    $witness = Start-Witness
    $witness.StandardInput.WriteLine(($bind | ConvertTo-Json -Compress -Depth 4))
    $armed = Get-WitnessFrame $witness
    if ($armed.type -cne 'armed' -or $armed.captureId -cne $bind.captureId -or
        $armed.candidateArchiveSha256 -cne $bind.candidateArchiveSha256 -or $armed.observationRunId -cne $bind.observationRunId) {
        throw 'Witness arming changed the exact capture binding'
    }
    $interruption = [TokenTimer.CertOps.Qualification.OriginalStoreProcesses]::CurrentFileTime().ToString('x16')
    $witness.StandardInput.WriteLine((@{type='wait';interruptionFileTime=$interruption;timeoutMs=15000} | ConvertTo-Json -Compress))
    $witness.StandardInput.Close()
    $exits = Get-WitnessFrame $witness
    if (!$witness.WaitForExit(5000) -or $witness.ExitCode -ne 0 -or $witness.StandardOutput.ReadToEnd() -or
        $exits.type -cne 'exits' -or $exits.interruptionFileTime -cne $interruption -or
        $exits.handles.host.pid -ne $bind.host.pid -or $exits.handles.worker.pid -ne $bind.worker.pid -or
        $exits.handles.host.createdFileTime -cne $bind.host.createdFileTime -or
        $exits.handles.worker.createdFileTime -cne $bind.worker.createdFileTime) {
        throw 'Witness readback did not match both original stock processes'
    }
    [ordered]@{
        witness = $exits
        serviceProcess = @{ pid = $hostProcess.Id; created = $hostProcess.StartTime.ToUniversalTime().ToString('o') }
    } | ConvertTo-Json -Compress -Depth 7
} finally {
    foreach ($process in @($invalid, $witness, $worker, $hostProcess)) {
        if (!$process) { continue }
        if (!$process.WaitForExit(18000)) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}
