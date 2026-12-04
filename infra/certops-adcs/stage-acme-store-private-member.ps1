param(
    [Parameter(Mandatory)][string]$HandoffPath,
    [Parameter(Mandatory)][string]$ApprovedHandoffSha256,
    [Parameter(Mandatory)][string]$CiphertextPath,
    [Parameter(Mandatory)][string]$NodePath,
    [Parameter(Mandatory)][string]$NodeSha256,
    [Parameter(Mandatory)][string]$PythonPath,
    [Parameter(Mandatory)][string]$PythonSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'store-acme-member-host.ps1')
. (Join-Path $PSScriptRoot 'store-acme-member-python.ps1')

if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    throw 'ACME staging requires the original LocalSystem member'
}

$run = Split-Path -Parent $HandoffPath
Confirm-AcmeStoreMemberRunDirectory $run
if ($run -cne (Split-Path -Parent $CiphertextPath)) {
    throw 'Original protected ACME run directory required'
}
$tools = Join-Path $run 'tools'
$pythonStage = Join-Path $tools 'python'
if ($PythonPath -cne (Join-Path $pythonStage 'python.exe') -or
    $PythonSha256 -cne (Get-AcmeStoreMemberPythonProfile).executableSha256) {
    throw 'Original protected CPython image path or digest differs'
}
Confirm-AcmeStoreMemberDirectory $tools
Confirm-AcmeStoreMemberDirectory $pythonStage

$guard = [Collections.Generic.List[IDisposable]]::new()
$stage = Join-Path $run 'acme-media'
$zip = Join-Path $run 'acme-handoff.zip'
$here = @($stage,$zip) | Where-Object { Test-Path -LiteralPath $_ }
if (@($here).Count) { throw 'ACME member scratch is not fresh' }
$staged = $false
$verified = $false
$oldHost = $env:CERTOPS_WINDOWS_DISPOSABLE_HOST
$oldPython = $env:PYTHONNOUSERSITE
try {
    $metadata = Open-VerifiedStoreCalibrationFile $HandoffPath $ApprovedHandoffSha256 49152
    $guard.Add($metadata)
    $bytes = [byte[]]::new($metadata.Stream.Length)
    $metadata.Stream.ReadExactly($bytes)
    $payload = [Convert]::ToBase64String($bytes)
    $guard.Add((Open-VerifiedStoreCalibrationFile $NodePath $NodeSha256 256MB))
    $intake = Join-Path $PSScriptRoot '../../scripts/certops-acme-store-member-intake.cjs'
    $reply = @($payload | & $NodePath $intake '--plan' $ApprovedHandoffSha256 2>$null)
    if ($LASTEXITCODE -ne 0 -or $reply.Count -ne 1) { throw 'The protected ACME media plan was refused' }
    $plan = $reply[0] | ConvertFrom-Json -AsHashtable -DateKind String
    $expiry = [DateTimeOffset]::Parse($plan.receiver.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
    Confirm-AcmeStoreMember $plan.receiver.memberVmId $plan.memberResourceId $expiry
    Open-AcmeStoreMemberPythonImage -Stage $pythonStage -Guard $guard -ExpiresAt $expiry
    Confirm-AcmeStoreMemberPythonAcl $pythonStage

    $recipientRecord = Open-VerifiedStoreCalibrationFile (Join-Path $run 'age\recipient.json') $plan.recipientRecordSha256 4096
    $guard.Add($recipientRecord)
    $reader = [IO.StreamReader]::new($recipientRecord.Stream,[Text.UTF8Encoding]::new($false,$true),$false,1024,$true)
    try { $recipient = $reader.ReadToEnd() | ConvertFrom-Json -AsHashtable -DateKind String } finally { $reader.Dispose() }
    if ($recipient.scope -cne 'acme-store-member-recipient-v1' -or $recipient.vmId -cne $plan.receiver.memberVmId -or
        $recipient.receiverRunId -cne $plan.receiver.receiverRunId -or $recipient.receiverAttempt -cne $plan.receiver.receiverAttempt -or
        $recipient.manifestSha256 -cne $plan.manifestSha256 -or $recipient.recipientSha256 -cne $plan.receiver.recipientSha256 -or
        $recipient.expiresAt -cne $plan.receiver.expiresAt) { throw 'Original ACME private recipient differs' }

    $age = Join-Path $run 'age\age\age.exe'
    $identity = Join-Path $run 'age\identity.agekey'
    Confirm-AcmeStoreMemberDirectory (Join-Path $run 'age')
    Confirm-AcmeStoreMemberAcl $identity
    $guard.Add((Open-VerifiedStoreCalibrationFile $age $recipient.ageSha256 32MB))
    $guard.Add((Open-VerifiedStoreCalibrationFile $identity $recipient.identitySha256 4096))
    $guard.Add((Open-VerifiedStoreCalibrationFile $CiphertextPath $plan.ciphertextSha256 256MB))
    if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'ACME lease expired before unseal' }
    & $age '-d' '-i' $identity '-o' $zip $CiphertextPath 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Sealed ACME media does not belong to the original member recipient' }

    $zipItem = Get-Item -LiteralPath $zip
    if ($zipItem.PSIsContainer -or ($zipItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Original decrypted ACME ZIP is not a regular file'
    }
    $stream = [IO.File]::Open($zip,'Open','Read','Read')
    try { Expand-CertOpsAcmeStoreZip -InputStream $stream -Stage $stage -Entries $plan.entries -Limits $plan.limits -ExpiresAt $expiry }
    finally { $stream.Dispose() }
    $staged = $true

    foreach ($name in $plan.entries.Keys) {
        $guard.Add((Open-VerifiedStoreCalibrationFile (Join-Path $stage $name) $plan.entries[$name] $plan.limits[$name]))
    }
    $env:CERTOPS_WINDOWS_DISPOSABLE_HOST = '1'
    $env:PYTHONNOUSERSITE = '1'
    $result = @($payload | & $NodePath $intake '--verify-staged' $ApprovedHandoffSha256 $stage $PythonPath (Join-Path $PSHOME 'pwsh.exe') 2>$null)
    if ($LASTEXITCODE -ne 0 -or $result.Count -ne 1) { throw 'Native ACME media and tool custody readback failed' }
    $proof = $result[0] | ConvertFrom-Json -AsHashtable -DateKind String
    if ($proof.scope -cne 'acme-store-member-staged-readback-v1' -or $proof.qualificationPassed -cne $false) {
        throw 'Unexpected ACME staged evidence scope'
    }
    $verified = $true
} finally {
    $env:CERTOPS_WINDOWS_DISPOSABLE_HOST = $oldHost
    $env:PYTHONNOUSERSITE = $oldPython
    for ($index = $guard.Count - 1; $index -ge 0; $index--) { $guard[$index].Dispose() }
    if (Test-Path -LiteralPath $zip) { [IO.File]::Delete($zip) }
    if ($staged -and -not $verified) {
        foreach ($name in $plan.entries.Keys) { [IO.File]::Delete((Join-Path $stage $name)) }
        [IO.Directory]::Delete($stage,$false)
    }
}
if ($verified) { $result[0] }
