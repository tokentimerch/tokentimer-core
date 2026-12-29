$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REF -ne 'refs/heads/test/windows-generic-trust-024') { throw 'Hosted trial only' }
$destination = "$env:ProgramFiles\TokenTimerAgentPackage-0.23.0"
if (Test-Path -LiteralPath $destination) { throw 'Not a clean host' }
$checks = @{
  'tokentimer-agent-0.23.0.tgz' = '18bb4dd1f8ed6580ecc4fcef4e7809aaacbbe1bb69f6c117367e36dc9dedaa1f'
  'tokentimer-agent-0.23.0.tgz.sha256' = '052ab8acdee5e32882368f2234d2e94a36be3eaf505c000adcf32181e9a9a2b7'
  'windows-authenticode.json' = '7fc519a9d79ac01a65de94f77a56f96694cac5675d4336b896dcaef201a7675c'
}
foreach ($file in $checks.Keys) {
  if ((Get-FileHash -LiteralPath "historical/$file").Hash -ne $checks[$file]) { throw 'Unexpected published file' }
}
function Confirm-Publisher([string]$Path) {
  if ((Get-FileHash -LiteralPath $Path).Hash -ne 'AAB54B365BAC6B05C9227A84781E91FFE5D084BFC5E57550D546EC605B90ED75') { throw 'Unexpected verifier' }
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  $usage = foreach ($ext in $sig.SignerCertificate.Extensions) { foreach ($use in $ext.EnhancedKeyUsages) { $use.Value } }
  if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or $sig.SignerCertificate.Subject -notmatch '^CN=Tokentimer S\u00e0rl(,|$)' -or '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730' -notin $usage) { throw "Publisher refused: $($sig.Status) $($sig.SignerCertificate.Subject)" }
}
Confirm-Publisher 'rehearsal/verify-agent.ps1'
Copy-Item -LiteralPath 'rehearsal/verify-agent.ps1' -Destination 'historical/verify-agent.ps1'
Copy-Item -LiteralPath 'scripts/verify-agent.ps1' -Destination 'historical/source-test.ps1'
$scriptHash = (Get-FileHash 'scripts/verify-agent.ps1').Hash
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
function Test-ArchiveGuide([string]$Mode) {
  Confirm-Publisher 'historical/verify-agent.ps1'
  Confirm-Publisher 'rehearsal/verify-agent.ps1'
  # The rehearsal still identifies itself as 0.23.0. The published bytes are immutable.
  $refusal = & $ps -NoProfile -NonInteractive -File .\rehearsal\verify-agent.ps1 -Version 0.23.0
  if ($LASTEXITCODE -ne 1 -or !($refusal -match 'This is not the package that TokenTimer published as 0\.23\.0') -or (Test-Path -LiteralPath $destination)) {
    $refusal
    throw 'The repack must not replace the public release'
  }
  foreach ($scriptName in @('verify-agent.ps1','source-test.ps1')) {
    # The second case exercises repository source only, never the distribution path.
    if ($scriptName -eq 'source-test.ps1' -and (Get-FileHash "historical/$scriptName").Hash -ne $scriptHash) { throw 'Source changed' }
    $check = & $ps -NoProfile -NonInteractive -File "historical/$scriptName" -Version 0.23.0
    $rc = $LASTEXITCODE
    $check
    if ($rc -or !($check -match 'Ready to install')) { throw "No installation instructions for $scriptName" }
    if ($rc -or !(Test-Path -LiteralPath "$destination\package\package.json")) { throw "Verification failed for $scriptName" }
    $dir = Get-Item -LiteralPath $destination
    if ($dir.LinkType -or $dir.FullName -ne $destination) { throw 'Unexpected destination' }
    Rename-Item -LiteralPath $destination -NewName "$($dir.Name)-$Mode-$scriptName-checked"
    Write-Host "$Mode $scriptName verified published 0.23.0"
  }
}
Test-ArchiveGuide 'online'
$ip = [Net.Dns]::GetHostAddresses('api.github.com') | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
function Test-TrialConnection {
  $c = [Net.Sockets.TcpClient]::new()
  try { return $c.ConnectAsync($ip,443).Wait(2000) -and $c.Connected } catch { return $false } finally { $c.Dispose() }
}
if (!$ip -or !(Test-TrialConnection)) { throw 'No online control' }
if (!(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -Match 'Microsoft Identity Verification Root Certificate Authority 2020')) { throw 'Required offline trust root is missing' }
# Only on the ephemeral hosted VM, after every input has been staged.
$rule = "TrialOffline-$([guid]::NewGuid())"
try {
  New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Profile Any -RemoteAddress Any | Out-Null
  if (Test-TrialConnection) { throw 'Host is not offline' }
  Write-Host 'Offline control verified after the online run on the same host'
  Test-ArchiveGuide 'offline'
  if (Test-TrialConnection) { throw 'Connection returned too early' }
} finally {
  Remove-NetFirewallRule -Name $rule -ErrorAction Stop
}
if (!(Test-TrialConnection)) { throw 'Connection not restored' }
Write-Host 'Online control restored'
