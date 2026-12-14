#Requires -Version 7.4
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

$hostProcess = Start-StockProcess 3800
try {
    $worker = Start-StockProcess 4200
    try {
        $hostCreation = $hostProcess.StartTime.ToUniversalTime().ToFileTimeUtc()
        $workerCreation = $worker.StartTime.ToUniversalTime().ToFileTimeUtc()
        $type = [TokenTimer.CertOps.Qualification.OriginalStoreProcesses]
        try {
            $type::new($hostProcess.Id, $hostCreation - 1, $image, $worker.Id, $workerCreation, $image).Dispose()
            throw 'Mismatched creation time was accepted'
        } catch [System.Management.Automation.MethodInvocationException] {
            if ($_.Exception.InnerException.Message -ne 'Original process lifetime is absent or differs') { throw }
        }
        $witness = $type::new($hostProcess.Id, $hostCreation, $image, $worker.Id, $workerCreation, $image)
        try {
            $observed = $type::CurrentFileTime()
            $proof = $witness.WaitForExit($observed, 15000)
            if ($proof.Host.Pid -ne $hostProcess.Id -or $proof.Worker.Pid -ne $worker.Id -or
                $proof.Host.CreationFileTime -ne $hostCreation -or $proof.Worker.CreationFileTime -ne $workerCreation -or
                $proof.HostExitFileTime -lt $observed -or $proof.WorkerExitFileTime -lt $observed) {
                throw 'Native original-process exit witness differs'
            }
            try {
                $null = $witness.WaitForExit($observed, 1)
                throw 'Consumed native witness was reused'
            } catch [System.Management.Automation.MethodInvocationException] {
                if ($_.Exception.InnerException -isnot [ObjectDisposedException]) { throw }
            }
        } finally { $witness.Dispose() }
    } finally { $null = $worker.WaitForExit(10000); $worker.Dispose() }
} finally { $null = $hostProcess.WaitForExit(10000); $hostProcess.Dispose() }
