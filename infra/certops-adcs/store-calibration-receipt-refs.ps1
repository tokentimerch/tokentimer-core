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
