#Requires -Version 7.5
param([Parameter(Mandatory)][string]$AgePath,[Parameter(Mandatory)][string]$AgeKeygenPath)
$ErrorActionPreference='Stop'

$ageHash='2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0'
$keygenHash='1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c'
if ((Get-FileHash -LiteralPath $AgePath).Hash.ToLowerInvariant() -cne $ageHash -or
    (Get-FileHash -LiteralPath $AgeKeygenPath).Hash.ToLowerInvariant() -cne $keygenHash) { throw 'Expected the stock pinned AGE tools' }

$syntax=@{}
foreach ($leaf in 'Receive-SignedIisPrivateMedia.ps1','Invoke-SignedIisIntakeGuest.ps1','Run-SignedIisIntakeOnOriginalMember.ps1') {
  $errors=$null
  $tokens=$null
  $file=Join-Path $PSScriptRoot $leaf
  $syntax[$leaf]=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
  if ($errors.Count) { throw "Could not parse $leaf" }
}
$payload=$syntax['Receive-SignedIisPrivateMedia.ps1']
$tlsSource=$payload.Find({param($node) $node -is [Management.Automation.Language.StringConstantExpressionAst] -and
  $node.Value -match 'class IisBlobConnection'},$true)
Add-Type -TypeDefinition $tlsSource.Value
$handler=[TokenTimer.CertOps.IisBlobConnection]::Create('fixture.blob.core.windows.net',[Net.IPAddress]::Parse('10.64.0.15'))
try {
  if ($handler.UseProxy -or $handler.AllowAutoRedirect -or !$handler.ConnectCallback) { throw 'Unexpected Blob TLS policy' }
} finally { $handler.Dispose() }

. (Join-Path (Split-Path -Parent $PSScriptRoot) 'store-calibration-file-guard.ps1')
. (Join-Path $PSScriptRoot 'Assert-SignedIisZipEntries.ps1')
foreach ($name in 'Unseal-SignedIisCiphertext','Assert-SignedIisLiveIntake','Get-SignedIisIntakeSha',
    'Read-SignedIisIntakeMemberSid','Get-VerifiedSignedIisIntakeSidSha256') {
  $body=$payload.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
  . ([scriptblock]::Create($body.Extent.Text))
}
function Assert-SignedIisPrivatePath([string]$File) {
  # The fixture creates a fresh test-only key in this directory. The actual
  # guest retains its separate LocalSystem and ACL checks.
  if ((Split-Path -Parent $File) -cne $roleRoot -or !(Test-Path -LiteralPath $File -PathType Leaf)) {
    throw 'Fixture file escaped its role'
  }
}
function Expect-Refusal([scriptblock]$Try,[string]$Reason) {
  $message=$null
  try { $null=& $Try } catch { $message=$_.Exception.Message }
  if (!$message -or $message -notmatch $Reason) { throw "Expected intake refusal $Reason; received $message" }
}

$localComputer=$env:COMPUTERNAME
try {
  $env:COMPUTERNAME='fixture-foreign-member'
  Expect-Refusal { Read-SignedIisIntakeMemberSid } 'original IIS member secure channel'
} finally { $env:COMPUTERNAME=$localComputer }

$script:account = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1006')
$script:accountReads = 0
function Read-SignedIisIntakeMemberSid { $script:accountReads++; $script:account }
$accountProof=Get-SignedIisIntakeSha ([Text.Encoding]::ASCII.GetBytes($script:account.Value))
if ($null -ne (Get-VerifiedSignedIisIntakeSidSha256 @{}) -or $script:accountReads -ne 0) {
  throw 'The historical intake plan should not need a supplemental member account read'
}
Expect-Refusal { Get-VerifiedSignedIisIntakeSidSha256 @{memberMachineSidSha256=@($accountProof)} } 'account digest'
if ($script:accountReads -ne 0) { throw 'An invalid digest reached account resolution' }
$accountPlan=@{memberMachineSidSha256=$accountProof}
$created=[DateTimeOffset]::UtcNow.AddMinutes(-5)
$expiry=[DateTimeOffset]::UtcNow.AddSeconds(-1)
Expect-Refusal { Get-VerifiedSignedIisIntakeSidSha256 $accountPlan } 'lease expired'
if ($script:accountReads -ne 0) { throw 'An expired identity proof reached account resolution' }
$expiry=$created.AddHours(4)
if ((Get-VerifiedSignedIisIntakeSidSha256 $accountPlan) -cne $accountProof) {
  throw 'The original member account hash was not retained'
}
$script:account=[Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1007')
Expect-Refusal { Get-VerifiedSignedIisIntakeSidSha256 $accountPlan } 'member AD account differs'
$script:account=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
Expect-Refusal { Get-VerifiedSignedIisIntakeSidSha256 $accountPlan } 'member account SID is unavailable'

$roleRoot=[IO.Directory]::CreateTempSubdirectory('signed-iis-intake-tests-').FullName
try {
  $age=Join-Path $roleRoot 'age.exe'
  Copy-Item -LiteralPath $AgePath -Destination $age
  $kitIdentity=Join-Path $roleRoot 'identity.agekey'
  $null=& $AgeKeygenPath -o $kitIdentity 2>$null
  if ($LASTEXITCODE) { throw 'Fixture AGE identity could not be created' }
  $public=& $AgeKeygenPath -y $kitIdentity 2>$null
  if ($LASTEXITCODE -or $public -cnotmatch '^age1[0-9a-z]{58}$') { throw 'Fixture AGE recipient unavailable' }
  $limits=Get-CertOpsSignedIisZipEntryLimits '0.21.0-rc.2'
  $inputZip=Join-Path $roleRoot 'input.zip'
  $input=[IO.File]::Open($inputZip,'CreateNew','Write','None')
  try {
    $archive=[IO.Compression.ZipArchive]::new($input,'Create',$true)
    try {
      foreach ($name in $limits.Keys) {
        $entry=$archive.CreateEntry($name).Open()
        try { $entry.Write([Text.Encoding]::UTF8.GetBytes("IIS fixture $name")) } finally { $entry.Dispose() }
      }
    } finally { $archive.Dispose() }
  } finally { $input.Dispose() }
  $cipher=Join-Path $roleRoot 'handoff.age'
  $null=& $age -r $public -o $cipher $inputZip 2>$null
  if ($LASTEXITCODE) { throw 'Fixture ciphertext could not be created' }
  $plan=@{ciphertextSha256=(Get-FileHash -LiteralPath $cipher).Hash.ToLowerInvariant()}
  $recipient=@{ageSha256=$ageHash;identitySha256=(Get-FileHash -LiteralPath $kitIdentity).Hash.ToLowerInvariant()}
  $created=[DateTimeOffset]::UtcNow.AddMinutes(-5)
  $expiry=$created.AddHours(4)
  $unsealed=Join-Path $roleRoot 'unsealed.zip'
  Unseal-SignedIisCiphertext $cipher $unsealed $recipient
  if ((Get-FileHash -LiteralPath $unsealed).Hash -cne (Get-FileHash -LiteralPath $inputZip).Hash) { throw 'Intake changed the unsealed fixture bytes' }
  $stage=Join-Path $roleRoot 'stage'
  & (Join-Path $PSScriptRoot 'Stage-SignedIisZip.ps1') -ZipPath $unsealed -Stage $stage -Version '0.21.0-rc.2'
  if (@(Get-ChildItem -LiteralPath $stage -File).Count -ne 8) { throw 'Unexpected staged fixture inventory' }
  foreach ($name in $limits.Keys) {
    if ((Get-Content -LiteralPath (Join-Path $stage $name) -Raw) -cne "IIS fixture $name") { throw 'Staged IIS fixture bytes differ' }
  }

  $badZip=Join-Path $roleRoot 'bad.zip'
  $plan.ciphertextSha256='b'*64
  Expect-Refusal { Unseal-SignedIisCiphertext $cipher $badZip $recipient } 'digest'
  $plan.ciphertextSha256=(Get-FileHash -LiteralPath $cipher).Hash.ToLowerInvariant()
  $wrong=@{ageSha256=$ageHash;identitySha256=('c'*64)}
  Expect-Refusal { Unseal-SignedIisCiphertext $cipher $badZip $wrong } 'digest'
  $expiry=[DateTimeOffset]::UtcNow.AddSeconds(-1)
  Expect-Refusal { Unseal-SignedIisCiphertext $cipher $badZip $recipient } 'lease expired'
  if (Test-Path -LiteralPath $badZip) { throw 'A refused intake left staged bytes' }
  Write-Output 'IIS toolkit syntax, member account binding, pinned Blob TLS handler, native file guard and AGE fixture passed.'
} finally {
  $temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
  $absolute=[IO.Path]::GetFullPath($roleRoot)
  if ($absolute.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -and (Split-Path -Leaf $absolute) -like 'signed-iis-intake-tests-*') {
    Remove-Item -LiteralPath $absolute -Recurse -Force
  }
}
