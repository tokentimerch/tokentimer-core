param(
    [Parameter(Mandatory)][ValidatePattern('^TokenTimerSignedIisCa-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$')][string]$EndpointName,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$LifetimeId,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovalSpkiSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false, $true)
$session = $null
$opened = $false

function Invoke-IisCaCommand([ValidateSet('Start','Read','Stop')][string]$Action, [string]$Frame) {
    if ($session.State -ne 'Opened') { throw 'The original IIS CA session is not open' }
    $pipeline = [PowerShell]::Create()
    try {
        $pipeline.Runspace = $session.Runspace
        [void]$pipeline.AddCommand("$Action-SignedIisCaObservation").AddParameter('LifetimeId', $LifetimeId)
        if ($Action -ceq 'Start') { [void]$pipeline.AddParameter('ApprovalSpkiSha256', $ApprovalSpkiSha256) }
        if ($Action -ceq 'Read') { [void]$pipeline.AddParameter('Frame', $Frame) }
        $result = @($pipeline.Invoke())
        if ($pipeline.HadErrors -or $result.Count -ne 1 -or $result[0].PSObject.BaseObject -isnot [string]) {
            throw 'The original restricted IIS CA command failed'
        }
        $line = [string]$result[0].PSObject.BaseObject
        if ($line.Length -lt 2 -or $line.Length -gt 33400 -or $line -match '[\r\n]') {
            throw 'Invalid original IIS CA response'
        }
        return $line
    } finally { $pipeline.Dispose() }
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if ($identity.User.Value -cne 'S-1-5-18' -or [Environment]::MachineName -ine 'tt-agent') {
            throw 'The original IIS LocalSystem member is required'
        }
    } finally { $identity.Dispose() }
    $session = New-PSSession -ComputerName 'tt-ca.lab.certops.test' -Authentication Kerberos -ConfigurationName $EndpointName `
        -SessionOption (New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 4000 -IdleTimeout 300000)
    $opened = $true
    $ready = Invoke-IisCaCommand Start ''
    [Console]::WriteLine($ready)
    [Console]::Out.Flush()
    while ($null -ne ($frame = [Console]::ReadLine())) {
        if ($frame.Length -lt 2 -or $frame.Length -gt 256 -or $frame[0] -cne '{') { throw 'Bounded IIS CA challenge required' }
        [Console]::WriteLine((Invoke-IisCaCommand Read $frame))
        [Console]::Out.Flush()
    }
} catch {
    [Console]::Error.WriteLine('CERTOPS_SIGNED_IIS_CA_CHANNEL_FAILED')
    exit 1
} finally {
    if ($session) {
        try {
            if ($opened) {
                $stop = Invoke-IisCaCommand Stop ''
                if ($stop -cne 'CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED') { throw 'Original IIS CA did not stop' }
                [Console]::WriteLine('{"stopped":"CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED"}')
                [Console]::Out.Flush()
            }
        } finally { Remove-PSSession -Session $session }
    }
}
