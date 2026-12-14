#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Receipt,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovedReceiptSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovedKeySha256,
    [string]$CustodyRecord = (Join-Path $env:LOCALAPPDATA 'TokenTimer\CollectorCustody\core-816\custodian-key.json')
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows DPAPI custody is required' }
$repo = 'tokentimerch/tokentimer-core'
$environment = 'certops-adcs-lab'
$variable = 'CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY'
$custodyFile = Get-Item -LiteralPath $CustodyRecord
if ($custodyFile -isnot [IO.FileInfo] -or $custodyFile.Length -gt 16384 -or
    ($custodyFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected a bounded custodian key file'
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = Get-Acl -LiteralPath $custodyFile.FullName
$rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid -or $rules.Count -ne 1 -or
    $rules[0].IdentityReference.Value -cne $sid -or $rules[0].AccessControlType -ne 'Allow') {
    throw 'Custody key file access must be restricted to the current Windows user'
}

$record = [IO.File]::ReadAllText($custodyFile.FullName) | ConvertFrom-Json
if ($record.schema -cne 'tokentimer-collector-custody-key-v1' -or $record.custodian -cne 'tokentimerch' -or
    $record.repository -cne $repo -or $record.environment -cne $environment -or $record.variable -cne $variable -or
    $record.encryption -cne 'Windows DPAPI CurrentUser' -or $record.spkiSha256 -cne $ApprovedKeySha256) {
    throw 'Custody record differs from the approved lab role and key'
}
$receiptFile = Get-Item -LiteralPath $Receipt
if ($receiptFile -isnot [IO.FileInfo] -or $receiptFile.Length -lt 1 -or $receiptFile.Length -gt 8192) {
    throw 'Expected a bounded collector receipt'
}
$receiptBytes = [IO.File]::ReadAllBytes($receiptFile.FullName)
$digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($receiptBytes)).ToLowerInvariant()
if ($digest -cne $ApprovedReceiptSha256) { throw 'Receipt differs from the exact bytes approved for signing' }

# Private material travels in memory to the local signing process. Its only
# output is the public-safe receipt and detached signature. This command has
# no job dispatch, Azure access or collector execution.
$program = @'
const { readFileSync } = require("node:fs");
const { signApprovedCollectorReview } = require(process.argv[1]);
const input = JSON.parse(readFileSync(0, "utf8"));
const privateKeyDer = Buffer.from(input.pkcs8, "base64");
try {
  const review = signApprovedCollectorReview({
    receipt: Buffer.from(input.receipt, "base64"), expectedReceiptSha256: input.receiptSha256,
    privateKeyDer, publicKey: input.publicPem, expectedKeySha256: input.keySha256,
  });
  process.stdout.write(JSON.stringify(review) + "\n");
} catch {
  process.exitCode = 1;
} finally { privateKeyDer.fill(0); }
'@
$node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
$helper = (Resolve-Path (Join-Path $PSScriptRoot '../infra/certops-adcs/store-collector-review.cjs')).Path
$start = [Diagnostics.ProcessStartInfo]::new($node)
foreach ($arg in @('-e', $program, $helper)) { $start.ArgumentList.Add($arg) }
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardInput = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
$null = $start.Environment.Remove('NODE_OPTIONS')
$null = $start.Environment.Remove('NODE_PATH')

$privateBytes = $null
$child = $null
$stage = 'DPAPI recovery'
try {
    $entropy = [Text.Encoding]::UTF8.GetBytes("$repo/$environment/$variable/v1")
    $protectedBytes = [Convert]::FromBase64String($record.encryptedPkcs8Base64)
    $privateBytes = [Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $entropy,
        [Security.Cryptography.DataProtectionScope]::CurrentUser)
    $payload = @{
        pkcs8 = [Convert]::ToBase64String($privateBytes)
        receipt = [Convert]::ToBase64String($receiptBytes)
        receiptSha256 = $ApprovedReceiptSha256
        keySha256 = $ApprovedKeySha256
        publicPem = $record.publicPem
    } | ConvertTo-Json -Compress
    $stage = 'local signer startup'
    $child = [Diagnostics.Process]::Start($start)
    $stage = 'receipt validation and signing'
    $child.StandardInput.WriteLine($payload)
    $child.StandardInput.Close()
    $output = $child.StandardOutput.ReadToEndAsync()
    $diagnostic = $child.StandardError.ReadToEndAsync()
    if (!$child.WaitForExit(15000)) {
        $child.Kill()
        throw 'Collector signing subprocess timed out'
    }
    if ($child.ExitCode -ne 0 -or $diagnostic.Result -or !$output.Result) { throw 'Collector receipt signing refused' }
    $output.Result.TrimEnd()
} catch {
    throw "Collector receipt signing refused during $stage. Check the exact approval, custodian and original lease."
} finally {
    if ($null -ne $privateBytes) { [Security.Cryptography.CryptographicOperations]::ZeroMemory($privateBytes) }
    if ($null -ne $child) { $child.Dispose() }
    $payload = $null
}
