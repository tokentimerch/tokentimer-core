param([Parameter(Mandatory=$true)][string]$InputFile)
$ErrorActionPreference = 'Stop'
try {
  # Load the built-in modules from Windows itself. Automatic loading searches all
  # installed modules and can take longer than the time limit of this connector.
  $PSModuleAutoLoadingPreference = 'None'
  foreach ($module in 'Management', 'Security', 'Utility') {
    $module = 'Microsoft.PowerShell.' + $module
    Import-Module ($PSHOME + '\Modules\' + $module + '\' + $module + '.psd1') -ErrorAction Stop
  }
  $d = Get-Content -LiteralPath $InputFile -Raw | ConvertFrom-Json
  $names = @($d.PSObject.Properties.Name)
  $allowed = @('operation','store','thumbprint','fingerprint','serviceAccountSids','pfx','password','certificate')
  if (@($names | Where-Object { $_ -cnotin $allowed }).Count -ne 0) { throw 'input' }
  if ($d.operation -cnotin @('import','verify','absent') -or $d.store -cne 'My') { throw 'input' }
  if ($d.thumbprint -cnotmatch '^[A-F0-9]{40}$' -or $d.fingerprint -cnotmatch '^[a-f0-9]{64}$') { throw 'input' }
  if ($null -eq $d.serviceAccountSids -or $d.serviceAccountSids -isnot [array]) { throw 'input' }
  if ($d.operation -ceq 'import' -and ($d.pfx -isnot [string] -or $d.password -isnot [string])) { throw 'input' }
  if ($d.operation -cne 'import' -and ($names -ccontains 'pfx' -or $names -ccontains 'password')) { throw 'input' }
  if (($d.operation -ceq 'absent') -ne ($d.certificate -is [string])) { throw 'input' }
  Add-Type -Path (Join-Path $PSScriptRoot 'MaterialImport.cs')
  if ($d.operation -ceq 'absent') {
    # The helper of an agent that crashed could still be importing.
    $helpers = ([wmisearcher]"SELECT CommandLine FROM Win32_Process WHERE Name='powershell.exe' AND ProcessId<>$PID").Get()
    foreach ($helper in $helpers) {
      if (-not $helper.CommandLine -or $helper.CommandLine -like '*\windows-material\*connector.ps1*') { throw 'busy' }
    }
    [TokenTimer.MaterialImport]::Absent('My',[string]$d.thumbprint,[Convert]::FromBase64String($d.certificate))
    '{"ok":true}'
    exit 0
  }
  if ($d.operation -ceq 'import') {
    $bytes = [Convert]::FromBase64String($d.pfx)
    try { [TokenTimer.MaterialImport]::Install($bytes,[string]$d.password,'My',[string]$d.thumbprint,[string[]]$d.serviceAccountSids) }
    finally { [Array]::Clear($bytes,0,$bytes.Length) }
  }
  [TokenTimer.MaterialImport]::Verify('My',[string]$d.thumbprint,[string]$d.fingerprint,[string[]]$d.serviceAccountSids)
  '{"ok":true}'
} catch {
  [Console]::Error.WriteLine('material_windows_store_connector_failed')
  exit 1
}
