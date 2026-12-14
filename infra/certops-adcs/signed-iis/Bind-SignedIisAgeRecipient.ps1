#Requires -Version 7.5
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BindingPath,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$BindingSha256,
    [Parameter(Mandatory)][string]$CoreRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Hash-Bytes([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Assert-PrivateAcl([string]$Path, [switch]$ProtectedDirectory) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $approved = @('S-1-5-18','S-1-5-32-544')
    if ($owner -notin $approved -or ($ProtectedDirectory -and !$acl.AreAccessRulesProtected)) {
        throw 'Original protected recipient ownership required'
    }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $approved) {
            throw 'Unexpected recipient material access'
        }
    }
}

$file = Get-Item -LiteralPath $BindingPath -Force
if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $file.Length -lt 2 -or $file.Length -gt 4096) { throw 'Bounded private IIS recipient binding required' }
$raw = [IO.File]::ReadAllBytes($file.FullName)
if ($raw.Length -ne $file.Length -or (Hash-Bytes $raw) -cne $BindingSha256) { throw 'Approved IIS recipient binding differs' }
$binding = [Text.UTF8Encoding]::new($false,$true).GetString($raw) | ConvertFrom-Json -AsHashtable -DateKind String
$fields = @('scope','subscriptionId','receiverRunId','receiverAttempt','receiverWorkflowCommit','receiverReadbackSha256',
    'prepareRunId','prepareAttempt','expiresAt','resourceGroupSha256','memberVmIdSha256','preparationSha256',
    'manifestSha256','bootstrapReceiptSha256','ageSha256','ageKeygenSha256','fileGuardSha256','recipientSha256')
if ($binding.Count -ne $fields.Count -or @($fields | Where-Object { !$binding.Contains($_) }).Count -or
    $binding.scope -cne 'signed-iis-member-recipient-binding-v1' -or $binding.receiverAttempt -cne '1' -or
    $binding.receiverWorkflowCommit -cnotmatch '^[a-f0-9]{40}$' -or
    $binding.subscriptionId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') {
    throw 'Original approved IIS recipient tuple required'
}
foreach ($part in @($binding.receiverRunId,$binding.prepareRunId,$binding.prepareAttempt)) {
    if ($part -cnotmatch '^[1-9][0-9]{0,15}$') { throw 'Invalid IIS original attempt' }
}
foreach ($name in ($fields | Where-Object { $_ -clike '*Sha256' })) {
    if ($binding[$name] -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid IIS recipient digest' }
}
if ($binding.ageSha256 -cne '2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0' -or
    $binding.ageKeygenSha256 -cne '1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c') {
    throw 'IIS recipient tools differ from the pinned bootstrap'
}
$expiry = [DateTimeOffset]::ParseExact($binding.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
$now = [DateTimeOffset]::UtcNow
$group = "/subscriptions/$($binding.subscriptionId)/resourceGroups/tt-certops-$($binding.prepareRunId)-$($binding.prepareAttempt)"
if ($expiry.Offset -ne [TimeSpan]::Zero -or $expiry -le $now.AddMinutes(5) -or $expiry -gt $now.AddHours(8) -or
    (Hash-Bytes ([Text.Encoding]::UTF8.GetBytes($group))) -cne $binding.resourceGroupSha256 -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    throw 'Original live IIS member and LocalSystem context required'
}
$handler = [Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [Net.Http.HttpClient]::new($handler)
try {
    $client.Timeout = [TimeSpan]::FromSeconds(4)
    $client.MaxResponseContentBufferSize = 16384
    $client.DefaultRequestHeaders.Add('Metadata','true')
    $uri = 'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01'
    $vm = $client.GetStringAsync($uri).GetAwaiter().GetResult() | ConvertFrom-Json
} finally { $client.Dispose() }
$vmId = ([string]$vm.vmId).ToLowerInvariant()
if ($vm.resourceId -ine "$group/providers/Microsoft.Compute/virtualMachines/windows-agent" -or
    $vmId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
    (Hash-Bytes ([Text.Encoding]::UTF8.GetBytes($vmId))) -cne $binding.memberVmIdSha256) {
    throw 'Original IIS recipient belongs to another member'
}

$root = 'C:\ProgramData\TokenTimer\CertOpsSignedIis'
$role = Get-Item -LiteralPath $root -Force
if (!$role.PSIsContainer -or ($role.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Original protected recipient directory required' }
Assert-PrivateAcl -Path $root -ProtectedDirectory
$guard = [IO.File]::ReadAllBytes((Join-Path $CoreRoot 'infra/certops-adcs/store-calibration-file-guard.ps1'))
if ($guard.Length -gt 32768 -or (Hash-Bytes $guard) -cne $binding.fileGuardSha256) { throw 'Reviewed file guard differs' }
. ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($guard)))

$age = Join-Path $root 'age.exe'
$keygen = Join-Path $root 'age-keygen.exe'
$identity = Join-Path $root 'identity.agekey'
$destination = Join-Path $root 'recipient.json'
if (Test-Path -LiteralPath $destination) { throw 'An original recipient descriptor already exists' }
$holds = [System.Collections.Generic.List[IDisposable]]::new()
$child = $null
try {
    $holds.Add((Open-VerifiedStoreCalibrationFile $age $binding.ageSha256 32MB))
    $holds.Add((Open-VerifiedStoreCalibrationFile $keygen $binding.ageKeygenSha256 32MB))
    $identityItem = Get-Item -LiteralPath $identity -Force
    if ($identityItem.PSIsContainer -or ($identityItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $identityItem.Length -le 0 -or $identityItem.Length -gt 4096) { throw 'Bounded original age identity required' }
    Assert-PrivateAcl -Path $identity
    $identitySha256 = (Get-FileHash -LiteralPath $identity -Algorithm SHA256).Hash.ToLowerInvariant()
    $holds.Add((Open-VerifiedStoreCalibrationFile $identity $identitySha256 4096))
    $command = [Diagnostics.ProcessStartInfo]::new($keygen)
    $command.UseShellExecute = $false
    $command.CreateNoWindow = $true
    $command.RedirectStandardOutput = $true
    $command.RedirectStandardError = $true
    $command.ArgumentList.Add('-y')
    $command.ArgumentList.Add($identity)
    $child = [Diagnostics.Process]::Start($command)
    $stdout = $child.StandardOutput.ReadToEndAsync()
    $stderr = $child.StandardError.ReadToEndAsync()
    if (!$child.WaitForExit(5000) -or $child.ExitCode -ne 0) { throw 'Original age identity possession could not be verified' }
    $recipient = $stdout.GetAwaiter().GetResult().Trim()
    $null = $stderr.GetAwaiter().GetResult()
    if ($recipient -cnotmatch '^age1[0-9a-z]{58}$' -or
        (Hash-Bytes ([Text.Encoding]::UTF8.GetBytes($recipient))) -cne $binding.recipientSha256) {
        throw 'Original IIS AGE identity does not reproduce the bootstrapped recipient'
    }
} finally {
    if ($child) {
        if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
        $child.Dispose()
    }
    for ($index = $holds.Count - 1; $index -ge 0; $index--) { $holds[$index].Dispose() }
}
if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original Store recipient lease expired' }
$descriptor = [ordered]@{
    scope = 'signed-iis-member-recipient-v1'
    bindingSha256 = $BindingSha256
    memberVmIdSha256 = $binding.memberVmIdSha256
    receiverRunId = $binding.receiverRunId
    receiverAttempt = $binding.receiverAttempt
    manifestSha256 = $binding.manifestSha256
    ageSha256 = $binding.ageSha256
    identitySha256 = $identitySha256
    recipient = $recipient
    recipientSha256 = Hash-Bytes ([Text.Encoding]::UTF8.GetBytes($recipient))
}
$bytes = [Text.Encoding]::UTF8.GetBytes(($descriptor | ConvertTo-Json -Compress))
$temp = Join-Path $root ('recipient-' + [Guid]::NewGuid().ToString('N') + '.tmp')
$written = $false
try {
    $stream = [IO.File]::Open($temp,'CreateNew','Write','None')
    $written = $true
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    [IO.File]::Move($temp,$destination,$false)
    $written = $false
} finally {
    if ($written) { Remove-Item -LiteralPath $temp -Force }
}
$confirmed = Open-VerifiedStoreCalibrationFile $destination (Hash-Bytes $bytes) 16384
$confirmed.Dispose()
[ordered]@{
    scope = 'signed-iis-member-recipient-readback-v1'
    descriptorSha256 = Hash-Bytes $bytes
    descriptorBase64 = [Convert]::ToBase64String($bytes)
} | ConvertTo-Json -Compress
