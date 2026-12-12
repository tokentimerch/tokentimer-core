$script:RoleRoot = 'C:\ProgramData\TokenTimer\CertOpsSignedIis\ca'
$script:BridgeSource = Join-Path $script:RoleRoot 'source\infra\certops-adcs\signed-iis'
. (Join-Path $script:BridgeSource 'signed-iis-ca-jea-identity.ps1')
$script:Observation = $null

function Close-IisCaBridge {
    $state = $script:Observation
    $script:Observation = $null
    if (!$state) { return }
    try {
        if ($state.Process) {
            try {
                $state.Process.StandardInput.Close()
                if (!$state.Process.WaitForExit(4000)) {
                    $state.Process.Kill()
                    if (!$state.Process.WaitForExit(4000)) { throw 'Original IIS CA worker did not exit' }
                }
            } finally { $state.Process.Dispose() }
        }
    } finally {
        if ($state.RuntimeFile) { $state.RuntimeFile.Dispose() }
        $state.Identity.ModuleFile.Dispose()
    }
}

function Send-IisCaBridge([string]$Action, [string]$LifetimeId, $Request) {
    $state = $script:Observation
    if (!$state -or $state.LifetimeId -cne $LifetimeId) { throw 'Original IIS CA role lifetime required' }
    $endpoint = Read-SignedIisCaEndpointIdentity $state.Identity
    $state.Process.StandardInput.WriteLine((ConvertTo-Json -Depth 8 -Compress -InputObject @{
        action=$Action; endpoint=$endpoint; request=$Request
    }))
    $state.Process.StandardInput.Flush()
    $task = $state.Process.StandardOutput.ReadLineAsync()
    $limit = if ($Action -ceq 'start') { 16000 } else { 3500 }
    if (!$task.Wait($limit)) { throw 'Original IIS CA worker response expired' }
    $response = $task.GetAwaiter().GetResult()
    if (!$response -or $response.Length -gt 33400) { throw 'Original IIS CA worker response unavailable' }
    $verified = Read-SignedIisCaEndpointIdentity $state.Identity
    if ($Action -ceq 'stop') { return $response }
    return ConvertTo-Json -Depth 8 -Compress -InputObject @{
        endpoint=$verified; payload=(ConvertFrom-Json -InputObject $response)
    }
}

function Start-SignedIisCaObservation {
    param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$LifetimeId,
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovalSpkiSha256)
    $ErrorActionPreference = 'Stop'
    if ($script:Observation -or ![Environment]::Is64BitProcess) { throw 'Original IIS CA observation cannot start' }
    $descriptor = Get-Item -LiteralPath (Join-Path $script:RoleRoot 'bridge-role.json') -Force
    if ($descriptor -isnot [IO.FileInfo] -or $descriptor.Length -gt 16384 -or
        ($descriptor.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Original IIS CA bridge role required' }
    $role = [IO.File]::ReadAllText($descriptor.FullName) | ConvertFrom-Json
    if ($role.scope -cne 'signed-iis-ca-bridge-role-v1' -or $role.lifetimeId -cne $LifetimeId) {
        throw 'Original IIS CA bridge role differs'
    }
    $anchorPath = 'C:\ProgramData\TokenTimer\CertOpsSignedIis\ca-trust\ca-trust.json'
    $anchor = Get-Item -LiteralPath $anchorPath -Force
    if ($anchor -isnot [IO.FileInfo] -or $anchor.FullName -cne $anchorPath -or $anchor.Length -lt 1 -or $anchor.Length -gt 65536 -or
        ($anchor.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $anchor.LinkType) {
        throw 'Independent IIS CA trust anchor required before observation'
    }
    $anchorDir = Get-Item -LiteralPath 'C:\ProgramData\TokenTimer\CertOpsSignedIis\ca-trust' -Force
    if ($anchorDir.FullName -cne 'C:\ProgramData\TokenTimer\CertOpsSignedIis\ca-trust' -or
        ($anchorDir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Independent IIS CA trust directory required before observation'
    }
    $identity = Open-SignedIisCaEndpointIdentity $role.endpoint
    $script:Observation = @{ Identity=$identity; LifetimeId=$LifetimeId; Process=$null; RuntimeFile=$null }
    try {
        $node = Join-Path $script:RoleRoot 'runtime\node.exe'
        $program = Join-Path $script:BridgeSource 'run-signed-iis-ca-bridge.cjs'
        $script:Observation.RuntimeFile = [IO.File]::Open($node, 'Open', 'Read', 'Read')
        $runtimeSha = [Security.Cryptography.SHA256]::Create()
        try {
            $held = $script:Observation.RuntimeFile
            if ($held.Length -gt 128MB -or
                [BitConverter]::ToString($runtimeSha.ComputeHash($held)).Replace('-', '').ToLowerInvariant() -cne
                '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6') { throw 'Original IIS CA Node runtime differs' }
        } finally { $runtimeSha.Dispose() }
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = $node
        $info.Arguments = '"' + $program + '" "' + $ApprovalSpkiSha256 + '"'
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false, $true)
        $info.WorkingDirectory = $script:RoleRoot
        $info.EnvironmentVariables.Clear()
        $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
        $info.EnvironmentVariables['WINDIR'] = $env:SystemRoot
        $info.EnvironmentVariables['PATH'] = (Join-Path $script:RoleRoot 'runtime\pwsh') + ';' + (Join-Path $env:SystemRoot 'System32')
        $info.EnvironmentVariables['TEMP'] = $env:TEMP
        $info.EnvironmentVariables['TMP'] = $env:TEMP
        $script:Observation.Process = [Diagnostics.Process]::Start($info)
        return Send-IisCaBridge 'start' $LifetimeId $null
    } catch { Close-IisCaBridge; throw }
}

function Read-SignedIisCaObservation {
    param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$LifetimeId,
        [Parameter(Mandatory)][ValidateLength(2, 256)][string]$Frame)
    $ErrorActionPreference = 'Stop'
    try { return Send-IisCaBridge 'read' $LifetimeId (ConvertFrom-Json -InputObject $Frame) }
    catch { Close-IisCaBridge; throw }
}

function Stop-SignedIisCaObservation {
    param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$LifetimeId)
    $ErrorActionPreference = 'Stop'
    try {
        $result = (Send-IisCaBridge 'stop' $LifetimeId $null) | ConvertFrom-Json
        if ($result.stopped -cne 'CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED' -or
            !$script:Observation.Process.WaitForExit(4000) -or $script:Observation.Process.ExitCode -ne 0) {
            throw 'Original IIS CA observation stop unverified'
        }
    } finally { Close-IisCaBridge }
    return 'CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED'
}

Export-ModuleMember -Function Start-SignedIisCaObservation, Read-SignedIisCaObservation, Stop-SignedIisCaObservation
