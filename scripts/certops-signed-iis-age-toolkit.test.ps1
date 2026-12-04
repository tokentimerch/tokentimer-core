#Requires -Version 7.5

[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$CoreRoot,
  [Parameter(Mandatory)][string]$GitRepository,
  [Parameter(Mandatory)][string]$SourceTree,
  [Parameter(Mandatory)][string]$PowerShellArchivePath,
  [Parameter(Mandatory)][string]$FixtureParent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$measure = Join-Path $PSScriptRoot 'measure-signed-iis-age-toolkit.ps1'
$pin = '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
$scope = 'signed-iis-age-guest-toolkit-local-measurements-v1'
$fixtureName = 'tt-iis-toolkit-' + [guid]::NewGuid().ToString('N')
$temp = (New-Item -ItemType Directory -Path (Join-Path $FixtureParent $fixtureName)).FullName
$files = @('toolkit.json','unwritten.json','bad.zip','receiver.json')
$fakeRoot = Join-Path $temp 'unreviewed'
$fakeWorkflows = Join-Path $fakeRoot '.github/workflows'
$fakeWorkflow = Join-Path $fakeWorkflows 'certops-adcs-signed-iis-private-receiver.yml'

function Assert-Refusal([scriptblock]$Action,[string]$Reason) {
  try { $null = & $Action }
  catch { if ($_.Exception.Message -like "*$Reason*") { return }; throw }
  throw "Expected refusal: $Reason"
}

try {
  $out = Join-Path $temp 'toolkit.json'
  $measureArgs = @{CoreRoot=$CoreRoot;GitRepository=$GitRepository;SourceObject=$SourceTree;
    PowerShellArchivePath=$PowerShellArchivePath;OutputPath=$out}
  $review = & $measure @measureArgs
  $toolkit = Get-Content -LiteralPath $out -Raw | ConvertFrom-Json -AsHashtable
  if ($review.scope -cne $scope -or $toolkit.scope -cne $scope -or $toolkit.Count -ne 9 -or
      $toolkit.sourceTree -cne $SourceTree -or $toolkit.Contains('receiverWorkflowCommit') -or
      $toolkit.pwshExeSha256 -cne $pin -or
      $review.sha256 -cne (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()) {
    throw 'The composed Git tree must emit a measured but inadmissible toolkit'
  }
  $capture = $review.sha256
  Assert-Refusal { & $measure @measureArgs } 'already exists'
  if ((Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() -cne $capture) {
    throw 'Existing review evidence was overwritten'
  }

  $bad = Join-Path $temp 'bad.zip'
  [IO.File]::WriteAllBytes($bad, [byte[]]@(80,75,3,4))
  $measureArgs.OutputPath = Join-Path $temp 'unwritten.json'
  $measureArgs.PowerShellArchivePath = $bad
  Assert-Refusal { & $measure @measureArgs } 'Official IIS PowerShell archive differs'
  $null = [IO.Directory]::CreateDirectory($fakeWorkflows)
  [IO.File]::WriteAllText($fakeWorkflow, 'name: wrong', $utf8)
  $measureArgs.PowerShellArchivePath = $PowerShellArchivePath
  $measureArgs.CoreRoot = $fakeRoot
  Assert-Refusal { & $measure @measureArgs } 'IIS toolkit file bytes differ from the exact Git source'
  if (Test-Path -LiteralPath $measureArgs.OutputPath) { throw 'A refused toolkit was written' }

  # The existing guest caller must reject local measurements before authenticating to ARM.
  . (Join-Path $CoreRoot 'infra/certops-adcs/signed-iis/Invoke-SignedIisAgeGuest.ps1')
  $receiver = [ordered]@{scope='signed-iis-receiver-bootstrap-readback-v1';reviewer='tokentimerch';attempt='1';runId='200';
    prepareRunId='100';prepareAttempt='1';workflowCommit=('a'*40);prepareWorkflowCommit=('b'*40);
    manifestSha256=('c'*64);originReceiptSha256=('d'*64);memberVmIdSha256=('e'*64);caVmIdSha256=('f'*64)}
  $receiverPath = Join-Path $temp 'receiver.json'
  [IO.File]::WriteAllText($receiverPath, ($receiver | ConvertTo-Json -Compress), $utf8)
  $receiverSha = (Get-FileHash -LiteralPath $receiverPath -Algorithm SHA256).Hash.ToLowerInvariant()
  Assert-Refusal { Invoke-CertOpsSignedIisAgeGuest -Action Bootstrap -CoreRoot $CoreRoot -ReceiverReadbackPath $receiverPath `
    -ReceiverReadbackSha256 $receiverSha -ToolkitPath $out -ToolkitSha256 $capture `
    -SubscriptionId '11111111-1111-1111-1111-111111111111' -RefreshAuthentication { throw 'ARM must not run' } } `
    'Original IIS workflow, receiver and reviewed AGE toolkit required'
} finally {
  foreach ($name in $files) {
    $file = Join-Path $temp $name
    if (Test-Path -LiteralPath $file -PathType Leaf) { [IO.File]::Delete($file) }
  }
  if (Test-Path -LiteralPath $fakeWorkflow -PathType Leaf) { [IO.File]::Delete($fakeWorkflow) }
  foreach ($directory in @($fakeWorkflows,(Join-Path $fakeRoot '.github'),$fakeRoot,$temp)) {
    if (Test-Path -LiteralPath $directory -PathType Container) { [IO.Directory]::Delete($directory) }
  }
}
'SIGNED_IIS_AGE_TOOLKIT_TESTS_PASSED'
