function Read-StoreCalibrationProcessAuditValue([Microsoft.Win32.RegistryKey]$Key,[string]$Name) {
  if ($Key.GetValueNames() -notcontains $Name) { return $null }
  if ($Key.GetValueKind($Name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
    throw 'Unexpected Store process audit policy value kind'
  }
  $value = $Key.GetValue($Name)
  if ($value -notin 0,1) { throw 'Unexpected Store process audit policy value' }
  return $value
}

function Restore-StoreCalibrationProcessAudit($State) {
  $name = 'ProcessCreationIncludeCmdLine_Enabled'
  $key = $State.Key
  try {
    $current = Read-StoreCalibrationProcessAuditValue $key $name
    if ($State.Prior -ne 1 -and $current -eq 1) {
      if ($null -eq $State.Prior) { $key.DeleteValue($name) }
      else { $key.SetValue($name,$State.Prior,[Microsoft.Win32.RegistryValueKind]::DWord) }
    }
    if ((Read-StoreCalibrationProcessAuditValue $key $name) -ne $State.Prior) {
      throw 'Original Store process audit policy restoration is unverified'
    }
    if ($State.CreatedKey) {
      if ($key.ValueCount -ne 0 -or $key.SubKeyCount -ne 0) { throw 'The temporary audit key contains another setting' }
      $key.Dispose()
      $State.Key = $null
      $State.Parent.DeleteSubKey('Audit')
      $reopened = $State.Parent.OpenSubKey('Audit')
      if ($reopened) { $reopened.Dispose(); throw 'The temporary Store audit key remains' }
    }
  } finally {
    if ($State.Key) { $State.Key.Dispose(); $State.Key = $null }
  }
}

function Enable-StoreCalibrationProcessAudit([Microsoft.Win32.RegistryKey]$Parent) {
  if (!$Parent) { throw 'Original Store process audit policy parent is unavailable' }
  $name = 'ProcessCreationIncludeCmdLine_Enabled'
  $key = $Parent.OpenSubKey('Audit',$true)
  $created = !$key
  if ($created) {
    $key = $Parent.CreateSubKey('Audit',[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,[Microsoft.Win32.RegistryOptions]::Volatile)
  }
  try { $prior = Read-StoreCalibrationProcessAuditValue $key $name }
  catch {
    $key.Dispose()
    throw
  }
  $state = @{Parent=$Parent;Key=$key;CreatedKey=$created;Prior=$prior}
  try {
    if ($prior -ne 1) { $key.SetValue($name,1,[Microsoft.Win32.RegistryValueKind]::DWord) }
    if ((Read-StoreCalibrationProcessAuditValue $key $name) -ne 1) {
      throw 'Store process command-line auditing could not be enabled'
    }
    return $state
  } catch {
    Restore-StoreCalibrationProcessAudit $state
    throw
  }
}
