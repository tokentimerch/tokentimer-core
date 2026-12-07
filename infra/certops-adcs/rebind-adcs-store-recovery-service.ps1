param(
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}\z')][string]$PreviousRunId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}\z')][string]$NextRunId,
  [Parameter(Mandatory)][string]$ServiceCommandBase64
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
    $PreviousRunId -ceq $NextRunId) {
  throw 'Protected AD CS LocalSystem restart required'
}
$utf8 = New-Object Text.UTF8Encoding($false, $true)
$command = $utf8.GetString([Convert]::FromBase64String($ServiceCommandBase64))
$computer = Get-CimInstance Win32_ComputerSystem
if (-not $computer.PartOfDomain -or $computer.Domain -ine 'lab.certops.test' -or $computer.DomainRole -ne 3) {
  throw 'Original disposable domain member required'
}
function Assert-StoppedStoreService {
  $s = Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'"
  if ($null -eq $s -or $s.PathName -cne $command -or $s.StartName -ine 'LocalSystem' -or
      $s.State -cne 'Stopped' -or $s.StartMode -cne 'Disabled' -or $s.ProcessId -ne 0) {
    throw 'Expected the exact disabled and stopped AD CS service'
  }
}
$base = [Microsoft.Win32.Registry]::LocalMachine
$servicePath = 'SYSTEM\CurrentControlSet\Services\TokenTimerAgent'
$name = 'TOKENTIMER_AGENT_HOST_OBSERVATION_RUN'
$entry = "$name=$PreviousRunId"
Assert-StoppedStoreService
$key = $base.OpenSubKey($servicePath, $true)
if ($null -eq $key) { throw 'Original agent service registry key missing' }
try {
  $used = $key.OpenSubKey("ObservationRuns\$PreviousRunId")
  if ($null -eq $used) { throw 'Original observation run was not reserved by the host' }
  $used.Dispose()
  $used = $key.OpenSubKey("ObservationRuns\$NextRunId")
  if ($null -ne $used) {
    $used.Dispose()
    throw 'Next observation run is already reserved'
  }
  if ($key.GetValueKind('Environment') -ne [Microsoft.Win32.RegistryValueKind]::MultiString) {
    throw 'Original service environment type changed'
  }
  [string[]]$environment = $key.GetValue('Environment')
  [string[]]$updated = $environment.Clone()
  $index = -1
  for ($i = 0; $i -lt $environment.Length; $i++) {
    $variable = $environment[$i].Split('=', 2)[0]
    if ($variable -in @('NODE_OPTIONS', 'NODE_PATH')) { throw 'Native runtime overrides are prohibited' }
    if ($variable -ieq $name) {
      if ($index -ne -1 -or $environment[$i] -cne $entry) { throw 'Original observation binding changed' }
      $index = $i
    }
  }
  if ($index -lt 0) { throw 'Original observation binding missing' }
  $updated[$index] = "$name=$NextRunId"
  Assert-StoppedStoreService
  $key.SetValue('Environment', $updated, [Microsoft.Win32.RegistryValueKind]::MultiString)
  $key.Flush()
} finally { $key.Dispose() }

$key = $base.OpenSubKey($servicePath)
try {
  [string[]]$reopened = $key.GetValue('Environment')
  if ($key.GetValueKind('Environment') -ne [Microsoft.Win32.RegistryValueKind]::MultiString -or
      $reopened.Length -ne $updated.Length) { throw 'Restart environment readback changed' }
  for ($i = 0; $i -lt $updated.Length; $i++) {
    if ($reopened[$i] -cne $updated[$i]) { throw 'Restart environment readback changed' }
  }
} finally { if ($null -ne $key) { $key.Dispose() } }
Assert-StoppedStoreService
Write-Output $NextRunId
