[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Bootstrap','Bind',IgnoreCase=$false)][string]$Action,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$MemberVmIdSha256,
    [Parameter(Mandatory)][string]$ExpiresAt,
    [Parameter(Mandatory)][string]$ReceiverReadbackSha256,
    [Parameter(Mandatory)][string]$ToolkitSha256,
    [Parameter(Mandatory)][string]$ToolkitBase64,
    [Parameter(Mandatory)][string]$InputBase64,
    [Parameter(Mandatory)][string]$InputSha256,
    [Parameter(Mandatory)][string]$PayloadBase64,
    [Parameter(Mandatory)][string]$PayloadSha256,
    [Parameter(Mandatory)][string]$FileGuardBase64
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
function Get-IisGuestSha256([byte[]]$Bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($algorithm.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $algorithm.Dispose() }
}
function Read-IisGuestPayload([string]$Encoded,[string]$Digest,[int]$Limit) {
    if ($Digest -cnotmatch '^[a-f0-9]{64}$' -or $Encoded.Length -gt 4 * [Math]::Ceiling($Limit / 3)) { throw 'Invalid IIS guest payload bound' }
    $bytes = [Convert]::FromBase64String($Encoded)
    if ($bytes.Length -lt 2 -or $bytes.Length -gt $Limit -or [Convert]::ToBase64String($bytes) -cne $Encoded -or
        (Get-IisGuestSha256 $bytes) -cne $Digest) { throw 'Pinned IIS guest payload differs' }
    return ,$bytes
}
function Assert-IisGuestDirectory([string]$Path,[switch]$Protected) {
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or $item.FullName -cne $Path -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected IIS guest directory'
    }
    if ($Protected) {
        $acl = Get-Acl -LiteralPath $Path
        if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or
            @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
            }).Count) { throw 'Original protected IIS directory required' }
    }
}

$kit = $utf8.GetString((Read-IisGuestPayload $ToolkitBase64 $ToolkitSha256 4096)) | ConvertFrom-Json
$payload = Read-IisGuestPayload $PayloadBase64 $PayloadSha256 32768
$inputBytes = Read-IisGuestPayload $InputBase64 $InputSha256 4096
$guard = Read-IisGuestPayload $FileGuardBase64 $kit.fileGuardSha256 32768
$inputReceipt = $utf8.GetString($inputBytes) | ConvertFrom-Json
$expectedInputScope = if ($Action -ceq 'Bootstrap') { 'signed-iis-receiver-bootstrap-readback-v1' } else { 'signed-iis-member-recipient-binding-v1' }
$expectedScriptSha = if ($Action -ceq 'Bootstrap') { $kit.bootstrapSha256 } else { $kit.binderSha256 }
if ($kit.scope -cne 'signed-iis-age-guest-toolkit-v1' -or $PayloadSha256 -cne $expectedScriptSha -or
    $kit.pwshArchiveSha256 -cne 'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d' -or
    $kit.pwshExeSha256 -cnotmatch '^[a-f0-9]{64}$' -or
    (Get-IisGuestSha256 ($utf8.GetBytes([IO.File]::ReadAllText($PSCommandPath)))) -cne $kit.guestSha256 -or
    $inputReceipt.scope -cne $expectedInputScope -or $inputReceipt.memberVmIdSha256 -cne $MemberVmIdSha256 -or
    $MemberVmIdSha256 -cnotmatch '^[a-f0-9]{64}$' -or $ReceiverReadbackSha256 -cnotmatch '^[a-f0-9]{64}$' -or
    $ResourceGroup -cnotmatch '^tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$' -or
    $SubscriptionId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
    $ExpiresAt -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}\+00:00$') { throw 'Original IIS guest kit or input differs' }
if ($Action -ceq 'Bootstrap' -and ($InputSha256 -cne $ReceiverReadbackSha256 -or
    $inputReceipt.workflowCommit -cne $kit.receiverWorkflowCommit)) { throw 'IIS bootstrap lacks original receiver bytes' }
if ($Action -ceq 'Bind' -and ($inputReceipt.receiverReadbackSha256 -cne $ReceiverReadbackSha256 -or
    $inputReceipt.receiverWorkflowCommit -cne $kit.receiverWorkflowCommit -or
    $inputReceipt.fileGuardSha256 -cne $kit.fileGuardSha256)) { throw 'IIS binder lacks original receiver binding' }
$expiry = [DateTimeOffset]::ParseExact($ExpiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
$principal = [Security.Principal.WindowsIdentity]::GetCurrent()
try { if ($principal.User.Value -cne 'S-1-5-18') { throw 'Original IIS guest requires LocalSystem' } }
finally { $principal.Dispose() }
Add-Type -AssemblyName System.Net.Http
$handler = [Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [Net.Http.HttpClient]::new($handler)
try {
    $client.Timeout = [TimeSpan]::FromSeconds(4)
    $client.MaxResponseContentBufferSize = 16384
    $client.DefaultRequestHeaders.Add('Metadata','true')
    $vm = $client.GetStringAsync('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01').GetAwaiter().GetResult() | ConvertFrom-Json
} finally { $client.Dispose() }
$groupId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
$observedVm = ([string]$vm.vmId).ToLowerInvariant()
if ($vm.name -cne 'windows-agent' -or $vm.resourceId -ine "$groupId/providers/Microsoft.Compute/virtualMachines/windows-agent" -or
    (Get-IisGuestSha256 ($utf8.GetBytes($observedVm))) -cne $MemberVmIdSha256 -or
    (Get-IisGuestSha256 ($utf8.GetBytes($groupId))) -cne $inputReceipt.resourceGroupSha256 -or
    [DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original IIS member identity or lease changed' }

$root = 'C:\ProgramData\TokenTimer\CertOpsSignedIis'
$sids = @('S-1-5-18','S-1-5-32-544')
Assert-IisGuestDirectory 'C:\ProgramData'
$parent = Split-Path -Parent $root
$null = [IO.Directory]::CreateDirectory($parent)
Assert-IisGuestDirectory $parent
if (!(Test-Path -LiteralPath $root)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($sids[0]))
    foreach ($sid in $sids) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
          [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    $null = [IO.Directory]::CreateDirectory($root,$acl)
}
Assert-IisGuestDirectory $root -Protected
$work = Join-Path $root ('.age-guest-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $work) { throw 'IIS private guest scratch already exists' }
$null = New-Item -Path $work -ItemType Directory
try {
    $payloadPath = Join-Path $work 'payload.ps1'
    $inputPath = Join-Path $work 'input.json'
    [IO.File]::WriteAllBytes($payloadPath,$payload)
    [IO.File]::WriteAllBytes($inputPath,$inputBytes)
    if ($Action -ceq 'Bootstrap') {
        $reply = & $payloadPath -ReadbackPath $inputPath -ApprovedReadbackSha256 $InputSha256 -SubscriptionId $SubscriptionId
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = Join-Path $work 'pwsh.zip'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/PowerShell/PowerShell/releases/download/v7.6.9/PowerShell-7.6.9-win-x64.zip' `
          -MaximumRedirection 2 -TimeoutSec 130 -OutFile $zip
        if ((Get-FileHash -LiteralPath $zip).Hash -ine $kit.pwshArchiveSha256) { throw 'Reviewed IIS PowerShell archive differs' }
        $runtime = Join-Path $work 'pwsh'
        [IO.Compression.ZipFile]::ExtractToDirectory($zip,$runtime)
        $pwsh = Join-Path $runtime 'pwsh.exe'
        Assert-IisGuestDirectory $runtime
        $exe = Get-Item -LiteralPath $pwsh -Force
        if ($exe.PSIsContainer -or ($exe.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Reviewed IIS PowerShell executable differs' }
        $core = Join-Path $work 'core'
        $guardPath = Join-Path $core 'infra/certops-adcs/store-calibration-file-guard.ps1'
        $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $guardPath))
        [IO.File]::WriteAllBytes($guardPath,$guard)
        $held = [IO.File]::Open($pwsh,'Open','Read','Read')
        try {
            if ((Get-FileHash -InputStream $held).Hash -ine $kit.pwshExeSha256 -or [DateTimeOffset]::UtcNow -ge $expiry) {
                throw 'Reviewed IIS PowerShell image or lease differs'
            }
            $reply = & $pwsh -NoProfile -NonInteractive -File $payloadPath -BindingPath $inputPath -BindingSha256 $InputSha256 -CoreRoot $core
            if ($LASTEXITCODE -ne 0) { throw 'Verified IIS recipient binder failed' }
        } finally { $held.Dispose() }
    }
    if (@($reply).Count -ne 1 -or $reply -isnot [string] -or [DateTimeOffset]::UtcNow -ge $expiry) {
        throw 'IIS guest result did not close inside its lease'
    }
    $receiptBytes = $utf8.GetBytes($reply)
    if ($receiptBytes.Length -gt 2700) { throw 'IIS guest receipt exceeds its bounded output' }
} finally {
    if ((Resolve-Path -LiteralPath $work).Path -cne $work -or (Split-Path -Parent $work) -cne $root -or
        (Split-Path -Leaf $work) -cnotmatch '^\.age-guest-[a-f0-9]{32}$' -or
        ((Get-Item -LiteralPath $work -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        @(Get-ChildItem -LiteralPath $work -Recurse -Force -Attributes ReparsePoint).Count) { throw 'Private IIS guest scratch changed' }
    Remove-Item -LiteralPath $work -Recurse -Force
}
'CERTOPS_SIGNED_IIS_AGE=' + [Convert]::ToBase64String($receiptBytes)
