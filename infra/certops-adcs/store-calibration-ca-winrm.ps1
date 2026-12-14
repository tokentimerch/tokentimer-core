param(
  [Parameter(Mandatory)][guid]$ExpectedCaVmId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedEntrySha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false,$true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false,$true)
$root = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test') {
  throw 'Original isolated qualification member required'
}
$credential = Import-Clixml -LiteralPath (Join-Path $root 'ca-role-credential.xml')
if ($credential -isnot [PSCredential]) { throw 'Original protected CA reader credential required' }
$session = $null
try {
  $session = New-PSSession -ComputerName 'tt-ca.lab.certops.test' -Authentication Kerberos -Credential $credential `
    -SessionOption (New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 5000 -IdleTimeout 300000)
  $ready = @(Invoke-Command -Session $session -ArgumentList $ExpectedCaVmId.ToString(),$ExpectedEntrySha256 -ScriptBlock {
    param([string]$ExpectedVm,[string]$EntrySha256)
    $ErrorActionPreference = 'Stop'
    $vm = Invoke-RestMethod -TimeoutSec 4 -UseBasicParsing -Headers @{Metadata='true'} `
      -Uri 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text'
    if ($vm -ine $ExpectedVm -or (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test') {
      throw 'Original dedicated CA VM required'
    }
    $role = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration\ca'
    $node = Join-Path $role 'node.exe'
    $entry = Join-Path $role 'source\infra\certops-adcs\run-store-calibration-ca-role.cjs'
    if ((Get-FileHash -LiteralPath $node).Hash -ine '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6' -or
        (Get-FileHash -LiteralPath $entry).Hash -ine $EntrySha256) { throw 'Unknown CA role entry or Node binary' }
    if (Get-Variable -Name CertOpsStoreCaRole -Scope Global -ErrorAction SilentlyContinue) { throw 'Original CA role already armed' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $node
    $start.Arguments = '"' + $entry + '"'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $global:CertOpsStoreCaRole = [Diagnostics.Process]::Start($start)
    $line = $global:CertOpsStoreCaRole.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(6500) -or [string]::IsNullOrEmpty($line.Result) -or $line.Result.Length -gt 2048) {
      throw 'Original CA reader did not arm'
    }
    $line.Result
  })
  if ($ready.Count -ne 1 -or $ready[0] -isnot [string]) { throw 'Original CA role readiness refused' }
  [Console]::WriteLine($ready[0])
  [Console]::Out.Flush()
  while ($null -ne ($request = [Console]::ReadLine())) {
    if ($request.Length -lt 1 -or $request.Length -ge 4096) { throw 'Invalid original CA challenge' }
    $cut = @(Invoke-Command -Session $session -ArgumentList $request -ScriptBlock {
      param([string]$Challenge)
      $ErrorActionPreference = 'Stop'
      if ($global:CertOpsStoreCaRole.HasExited) { throw 'Original CA reader ended' }
      $global:CertOpsStoreCaRole.StandardInput.WriteLine($Challenge)
      $global:CertOpsStoreCaRole.StandardInput.Flush()
      $response = $global:CertOpsStoreCaRole.StandardOutput.ReadLineAsync()
      if (-not $response.Wait(220) -or [string]::IsNullOrEmpty($response.Result) -or $response.Result.Length -gt 45000) {
        throw 'Original native CA cut deadline elapsed'
      }
      $response.Result
    })
    if ($cut.Count -ne 1 -or $cut[0] -isnot [string]) { throw 'Original CA cut refused' }
    [Console]::WriteLine($cut[0])
    [Console]::Out.Flush()
  }
} catch {
  [Console]::Error.WriteLine('CERTOPS_STORE_CA_CHANNEL_FAILED')
  exit 1
} finally {
  if ($session) {
    try {
      Invoke-Command -Session $session -ScriptBlock {
        if (Get-Variable -Name CertOpsStoreCaRole -Scope Global -ErrorAction SilentlyContinue) {
          $original = $global:CertOpsStoreCaRole
          try {
            if (-not $original.HasExited) {
              $original.StandardInput.Close()
              if (-not $original.WaitForExit(3000)) {
                $original.Kill()
                if (-not $original.WaitForExit(2000)) { throw 'Original CA process did not release' }
              }
            }
          } finally { $original.Dispose(); Remove-Variable -Name CertOpsStoreCaRole -Scope Global }
        }
      } -ErrorAction Stop | Out-Null
    } finally { Remove-PSSession -Session $session }
  }
}
