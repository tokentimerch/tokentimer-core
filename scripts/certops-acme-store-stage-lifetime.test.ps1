param([switch]$Child, [string]$File, [int]$DurationMs = 2000)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$infra = Join-Path $PSScriptRoot '../infra/certops-adcs'

if ($Child) {
    $tokens = $null
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $infra 'stage-acme-store-private-member.ps1'),[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw 'Original ACME stager cannot be parsed' }
    $definition = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Wait-AcmeStoreStageRelease'
    },$false)
    . ([scriptblock]::Create($definition.Extent.Text))
    . (Join-Path $infra 'store-calibration-file-guard.ps1')
    $hash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    $guard = Open-VerifiedStoreCalibrationFile $File $hash 4096
    try {
        [Console]::Out.WriteLine('held')
        [Console]::Out.Flush()
        Wait-AcmeStoreStageRelease ([DateTimeOffset]::UtcNow.AddMilliseconds($DurationMs))
        [Console]::Out.WriteLine('released')
    } catch {
        [Console]::Out.WriteLine($_.Exception.Message)
        exit 1
    } finally { $guard.Dispose() }
    exit 0
}

function Confirm-Lifetime([string]$Mode, [int]$Code, [string]$Expected) {
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    foreach ($argument in @('-NoProfile','-NonInteractive','-File',$PSCommandPath,'-Child','-File',$File)) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $ready = $process.StandardOutput.ReadLineAsync()
        if (-not $ready.Wait(10000) -or $ready.Result -cne 'held') { throw 'Native stage guard did not start' }
        $contender = $null
        try { $contender = [IO.File]::Open($File,'Open','Write','ReadWrite') } catch [IO.IOException] {}
        if ($null -ne $contender) { $contender.Dispose(); throw 'Stage file write succeeded while runtime held custody' }
        if ($Mode -ceq 'eof') { $process.StandardInput.Dispose() }
        if ($Mode -ceq 'input') { $process.StandardInput.WriteLine('unexpected'); $process.StandardInput.Flush() }
        if (-not $process.WaitForExit(6000) -or $process.ExitCode -ne $Code -or
            $process.StandardOutput.ReadLine() -cne $Expected) {
            throw "Unexpected native stage guard result for $Mode"
        }
        [IO.File]::Open($File,'Open','Write','ReadWrite').Dispose()
        Write-Output "PASS $Mode"
    } finally {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

$File = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($File,'disposable native stage test bytes')
    Confirm-Lifetime 'eof' 0 'released'
    Confirm-Lifetime 'input' 1 'Unexpected input during ACME runtime custody'
    Confirm-Lifetime 'lease-expiry' 1 'ACME lease expired while the runtime held the stage'
} finally {
    [IO.File]::Delete($File)
}
