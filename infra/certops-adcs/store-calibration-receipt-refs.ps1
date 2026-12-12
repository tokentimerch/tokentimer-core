function Get-StoreReceiptFields($Value) {
  if ($Value -is [System.Collections.IDictionary]) { return $Value.Keys }
  if ($Value -is [pscustomobject]) { return $Value.PSObject.Properties.Name }
  throw 'Original receipt object required'
}

function Read-StoreNativeReceiptRefs($References, $DrainageReceiptId, $DrainageSha256) {
  $digest = '\A[a-f0-9]{64}\z'
  foreach ($value in @($DrainageReceiptId, $DrainageSha256)) {
    if ($value -isnot [string] -or $value -cnotmatch $digest) { throw 'Original drainage coordinates required' }
  }
  $roles = @(Get-StoreReceiptFields $References)
  if ($roles.Count -ne 2 -or $roles -cnotcontains 'lossSignal' -or $roles -cnotcontains 'runtime') {
    throw 'Original loss and runtime receipt references required'
  }
  $clean = [ordered]@{}
  $ids = @($DrainageReceiptId)
  $hashes = @($DrainageSha256)
  foreach ($role in @('lossSignal', 'runtime')) {
    $pair = $References.$role
    $fields = @(Get-StoreReceiptFields $pair)
    if ($fields.Count -ne 2 -or $fields -cnotcontains 'receiptId' -or $fields -cnotcontains 'contentSha256') {
      throw 'Exact original native receipt coordinates required'
    }
    $id = $pair.receiptId
    $sha = $pair.contentSha256
    if ($id -isnot [string] -or $id -cnotmatch $digest -or $ids -ccontains $id -or
        $sha -isnot [string] -or $sha -cnotmatch $digest -or $hashes -ccontains $sha) {
      throw 'Distinct original native receipt coordinates required'
    }
    $clean[$role] = [ordered]@{receiptId=$id;contentSha256=$sha}
    $ids += $id
    $hashes += $sha
  }
  return $clean
}

function Read-StoreNativeObservationReadback($Value, $NativeReceiptRefs, $DrainageReceiptId, $DrainageSha256) {
  $fields = @(Get-StoreReceiptFields $Value)
  if ($fields.Count -ne 3 -or $fields -cnotcontains 'etwStartup' -or
      $fields -cnotcontains 'lossDetectedUnixMs' -or $fields -cnotcontains 'drainageVerifiedUnixMs') {
    throw 'Exact original native observation readback required'
  }
  $startup = $Value.etwStartup
  $pair = @(Get-StoreReceiptFields $startup)
  if ($pair.Count -ne 2 -or $pair -cnotcontains 'receiptId' -or $pair -cnotcontains 'contentSha256') {
    throw 'Exact original ETW startup coordinates required'
  }
  $id = $startup.receiptId
  $sha = $startup.contentSha256
  $digest = '\A[a-f0-9]{64}\z'
  if ($id -isnot [string] -or $id -cnotmatch $digest -or
      @($DrainageReceiptId, $NativeReceiptRefs.lossSignal.receiptId, $NativeReceiptRefs.runtime.receiptId) -ccontains $id -or
      $sha -isnot [string] -or $sha -cnotmatch $digest -or
      @($DrainageSha256, $NativeReceiptRefs.lossSignal.contentSha256, $NativeReceiptRefs.runtime.contentSha256) -ccontains $sha) {
    throw 'Distinct original ETW startup coordinates required'
  }
  $loss = $Value.lossDetectedUnixMs
  $verified = $Value.drainageVerifiedUnixMs
  if ($loss -isnot [long] -or $verified -isnot [long] -or $loss -le 0 -or $verified -le $loss) {
    throw 'Drainage verification must follow original loss'
  }
  $null = [DateTimeOffset]::FromUnixTimeMilliseconds($verified)
  return [ordered]@{etwStartup=[ordered]@{receiptId=$id;contentSha256=$sha};lossDetectedUnixMs=$loss;drainageVerifiedUnixMs=$verified}
}
