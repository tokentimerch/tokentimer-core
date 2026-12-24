<#
Trusted workflow entry point for a disposable enterprise AD CS forest/control plane/member. Uses the
dedicated lab OIDC identity, bounded TTL and owned teardown receipts; explicit selectors separate
full, hierarchy, elapsed and experimental scopes. Raw guest output/credentials are not artifacts.
#>
param([Parameter(Mandatory)][ValidatePattern('^tt-certops-[0-9]+-[0-9]+$')][string]$ResourceGroup,
  [ValidateSet(4,8)][int]$Hours = 4,
  [ValidateSet('2019','2022','2025')][string]$WindowsVersion = '2022',
  [ValidateSet('en-US','de-DE','fr-FR')][string]$Language = 'en-US',
  [ValidateSet('comprehensive','operator-acceptance','signed-iis-prepare')][string]$QualificationScope = 'comprehensive',
  [ValidateSet('0','1')][string]$DebugMode = '0',
  [ValidateSet('0','1')][string]$ContinueOnFailure = '1',
  [ValidateSet('0','1')][string]$ResponseLossExperiment = '0',
  [ValidateSet('0','1')][string]$PendingElapsedQualification = '0',
  [ValidateSet('0','1')][string]$IssuerReassignment = '0',
  [ValidateSet('0','1')][string]$Retention24hPrepare = '0',
  [string]$Retention24hNonce,
  [ValidateSet('0','1')][string]$AdcsTtl24hPrepare = '0',
  [string]$AdcsTtl24hNonce,
  [ValidateSet('0','1')][string]$RetentionCadencePrepare = '0',
  [string]$RetentionCadenceNonce,
  [ValidateSet('none','keygen_intent','prepared','submitting','issued','installing','accepted-before-bind','bound-before-complete')][string]$JournalPhaseExperiment='none',
  [ValidateSet('root','subordinate')][string]$HierarchyRole='root',
  [ValidateSet('all','issuance','renewals','pending-and-ca','templates-and-uncertain','uncertain-recovery')][string]$Shard='all',
  [ValidateSet('0','1')][string]$BundledWindowsRuntime='0',
  [ValidateSet('0','1')][string]$StoreNoIisPrepare='0',
  [ValidateSet('0','1')][string]$StoreRecoveryInfrastructure='0',
  [string]$StoreRegistrationReceipt,
  [string]$StoreRegistrationSha256,
  [ValidateSet('Standard_D2s_v5','Standard_D2as_v5')][string]$VmSize = 'Standard_D2s_v5',
  [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9]{1,49}$')][string]$Location)
$ErrorActionPreference = 'Stop'
if($JournalPhaseExperiment -in @('accepted-before-bind','bound-before-complete')){throw 'Accepted-install experiment is disabled: active observation-loss interruption and atomic descendant containment are not qualified'}
. (Join-Path $PSScriptRoot 'arm-operation.ps1')
. (Join-Path $PSScriptRoot 'report-error.ps1')
$prepareSignedIis = $QualificationScope -ceq 'signed-iis-prepare'
if ($prepareSignedIis) {
  if ($HierarchyRole -ne 'root' -or $Shard -ne 'all' -or $JournalPhaseExperiment -ne 'none' -or
      '1' -in @($ResponseLossExperiment,$PendingElapsedQualification,$IssuerReassignment,$Retention24hPrepare,
        $AdcsTtl24hPrepare,$RetentionCadencePrepare,$BundledWindowsRuntime,$StoreNoIisPrepare,$StoreRecoveryInfrastructure,$DebugMode)) {
    throw 'Signed IIS preparation requires the isolated plain root CA and member'
  }
  . (Join-Path $PSScriptRoot 'signed-iis-preparation.ps1')
  . (Join-Path $PSScriptRoot 'store-noiis-prepare-guard.ps1')
  . (Join-Path $PSScriptRoot 'Invoke-SignedIisOrigin.ps1')
  $null = Read-CertOpsIisJanitorProof $ResourceGroup
}
if($QualificationScope -eq 'operator-acceptance' -and ($ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none')){throw 'Operator acceptance cannot include fault experiments'}
# A diagnostic shard runs a subset of the plain comprehensive journeys in its own lab. It is never release evidence.
if($Shard -ne 'all' -and ($QualificationScope -ne 'comprehensive' -or $HierarchyRole -ne 'root' -or $PendingElapsedQualification -ne '0' -or $IssuerReassignment -ne '0' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none' -or $Retention24hPrepare -ne '0' -or $AdcsTtl24hPrepare -ne '0' -or $RetentionCadencePrepare -ne '0')){throw 'A diagnostic shard only applies to the plain comprehensive scope'}
if($BundledWindowsRuntime -eq '1' -and $QualificationScope -ne 'operator-acceptance' -and ($Shard -ne 'renewals' -or $QualificationScope -ne 'comprehensive' -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US')){throw 'The bundled Windows package requires operator acceptance or the diagnostic Server 2022 en-US renewals shard'}
# Production worker and package acceptance are scope-independent; exactly one shard (issuance) carries them.
$runAcceptance=($Shard -in @('all','issuance') -or $BundledWindowsRuntime -eq '1')
if($IssuerReassignment -eq '1' -and ($Hours -ne 4 -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US' -or $HierarchyRole -ne 'root' -or $PendingElapsedQualification -ne '0' -or $Retention24hPrepare -ne '0' -or $AdcsTtl24hPrepare -ne '0' -or $RetentionCadencePrepare -ne '0' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none')){throw 'Issuer reassignment requires its isolated four-hour two-CA Server2022 en-US profile'}
if($RetentionCadencePrepare -eq '1' -and ($Hours -ne 4 -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US' -or $HierarchyRole -ne 'root' -or $Retention24hPrepare -ne '0' -or $AdcsTtl24hPrepare -ne '0' -or $PendingElapsedQualification -ne '0' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none' -or $RetentionCadenceNonce -cnotmatch '^[a-f0-9]{64}$' -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]*$' -or $ResourceGroup -cne "tt-certops-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT")){throw 'Installed retention cadence requires its isolated four-hour Server2022 en-US preparation'}
if($HierarchyRole -eq 'subordinate' -and ($ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none')){throw 'Hierarchy and experimental fault profiles cannot be combined'}
if($ResponseLossExperiment -ne '0' -and $JournalPhaseExperiment -ne 'none'){throw 'Only one native fault experiment may own a lab'}
if($PendingElapsedQualification -eq '1' -and ($Hours -ne 4 -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US' -or $HierarchyRole -ne 'root' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none')){throw 'Elapsed pending qualification requires its isolated four-hour Server2022 en-US profile'}
if($Retention24hPrepare -eq '1' -and ($Hours -ne 4 -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US' -or $HierarchyRole -ne 'root' -or $PendingElapsedQualification -ne '0' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none' -or $Retention24hNonce -cnotmatch '^[a-f0-9]{64}$' -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]*$' -or $ResourceGroup -cne "tt-certops-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT")){throw 'Retention24h requires explicit isolated four-hour Server2022 en-US preparation'}
if($AdcsTtl24hPrepare -eq '1' -and ($Hours -ne 4 -or $WindowsVersion -ne '2022' -or $Language -ne 'en-US' -or $HierarchyRole -ne 'root' -or $Retention24hPrepare -ne '0' -or $PendingElapsedQualification -ne '0' -or $ResponseLossExperiment -ne '0' -or $JournalPhaseExperiment -ne 'none' -or $AdcsTtl24hNonce -cnotmatch '^[a-f0-9]{64}$' -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$' -or $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]*$' -or $ResourceGroup -cne "tt-certops-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT")){throw 'Default ADCS TTL requires explicit isolated four-hour Server2022 en-US preparation'}
$storeRegistration = $null
$storeMemberVmId = $null
$storeGuestReceipt = $null
$storeControllerTlsSha256 = $null
$storeController = $null
$storeControllerPin = $null
$storeAcmeControllerSource = $null
$storeAcmeMeasurement = $env:STORE_ACME_CONTROLLER_MEASUREMENT -ceq '1'
if($storeAcmeMeasurement -and ($StoreNoIisPrepare -ne '1' -or $StoreRecoveryInfrastructure -ne '1')){
  throw 'ACME controller measurement requires the isolated Store recovery preparation'
}
$storeCalibrationControllerSource = $null
$storeDeploymentScope = @()
if($StoreNoIisPrepare -eq '1'){
  if($Language -cne 'en-US' -or
    $QualificationScope -ne 'comprehensive' -or $HierarchyRole -ne 'root' -or $Shard -ne 'all' -or
    $JournalPhaseExperiment -ne 'none' -or
    '1' -in @($IssuerReassignment,$PendingElapsedQualification,$Retention24hPrepare,$AdcsTtl24hPrepare,
      $RetentionCadencePrepare,$ResponseLossExperiment,$BundledWindowsRuntime,$DebugMode)){
    throw 'Store preparation requires the isolated Windows Server AMD64 en-US profile'
  }
  . (Join-Path $PSScriptRoot 'store-noiis-prepare-guard.ps1')
  $storePlatform = Get-CertOpsStorePlatform -WindowsVersion $WindowsVersion
  $storeRegistration = Read-CertOpsStoreRegistration -Path $StoreRegistrationReceipt -ExpectedSha256 $StoreRegistrationSha256 -ResourceGroup $ResourceGroup -Location $Location -WindowsVersion $WindowsVersion
  $storeLeaseHours = ([DateTimeOffset]$storeRegistration.expiresAt - [DateTimeOffset]$storeRegistration.createdAt).TotalHours
  if($PSBoundParameters.ContainsKey('Hours') -and $Hours -ne $storeLeaseHours){
    throw 'Store preparation must use the original registered lease duration'
  }
  $Hours = [int]$storeLeaseHours
  $controllerPins = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'store-noiis-controller-pins.json') -Raw | ConvertFrom-Json -AsHashtable
  $storeControllerPin = $controllerPins[$storeRegistration.mediaSourceCommit]
  if($storeControllerPin -and $storeControllerPin['preparationRejected']){
    throw 'Superseded checkpoint source is not admitted for Store preparation'
  }
  $acmePin = $storeControllerPin -and $storeControllerPin.Contains('acmeMeasurement')
  if($storeAcmeMeasurement -ne $acmePin){throw 'Exact reviewed ACME measurement pin and explicit mode are required'}
  if($storeAcmeMeasurement){
    $approved = $storeControllerPin.acmeMeasurement.receiptSha256
    if($storeControllerPin.schema -cne 'certops-adcs-store-controller-v2' -or
      $storeControllerPin.preparationOnly -isnot [bool] -or !$storeControllerPin.preparationOnly -or
      $storeControllerPin.Contains('calibrationMediaReceiptSha256') -or
      $storeRegistration.mediaSourceCommit -cnotmatch '^[a-f0-9]{40}$' -or
      $approved -cnotmatch '^[a-f0-9]{64}$' -or
      $approved -cne $storeRegistration.mediaReceiptSha256 -or
      $approved -cne $env:STORE_ACME_VERIFIED_CUSTODY_SHA256){
      throw 'ACME controller measurement requires the approved pair from the protected registration'
    }
    $storeAcmeControllerSource = $storeRegistration.mediaSourceCommit
  }
  $sourcePolicy = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'store-controller-source-review-pins.json') -Raw | ConvertFrom-Json -AsHashtable
  $calibrationPin = $sourcePolicy.calibrationSources[$storeRegistration.mediaSourceCommit]
  $hasFinalPin = $storeControllerPin -and $storeControllerPin.Contains('calibrationMediaReceiptSha256')
  if($calibrationPin -or $hasFinalPin){
    if(!$calibrationPin -or !$hasFinalPin -or $storeControllerPin.schema -cne 'certops-adcs-store-controller-v2' -or
      $storeControllerPin.preparationOnly -isnot [bool] -or !$storeControllerPin.preparationOnly -or
      $storeControllerPin.calibrationMediaReceiptSha256 -cnotmatch '^[a-f0-9]{64}$' -or
      $storeControllerPin.calibrationMediaReceiptSha256 -cne $storeRegistration.mediaReceiptSha256 -or
      $storeControllerPin.apiTree -cne $calibrationPin.apiTree -or $storeControllerPin.packagesTree -cne $calibrationPin.packagesTree){
      throw 'Calibration controller requires its final repository pin and exact media custody'
    }
    $storeCalibrationControllerSource = $storeRegistration.mediaSourceCommit
    if($storeCalibrationControllerSource -cnotmatch '^[a-f0-9]{40}$'){throw 'Invalid pinned calibration controller source'}
  }
  if($storeControllerPin -and $StoreRecoveryInfrastructure -ne '1'){
    throw 'Exact candidate requires recovery infrastructure for controller measurement'
  }
  $admittedController = $null
  $admittedFile = Join-Path $PSScriptRoot 'store-admitted-main-candidate.json'
  if(Test-Path -LiteralPath $admittedFile){
    $admitted = Get-Content -LiteralPath $admittedFile -Raw | ConvertFrom-Json
    if($admitted.admission -ceq 'ready' -and $admitted.candidateCommit -ceq $storeRegistration.mediaSourceCommit -and
      $admitted.calibrationMediaReceiptSha256 -ceq $storeRegistration.mediaReceiptSha256){
      if($storeControllerPin){throw 'Admitted main candidate cannot replace a historical controller pin'}
      $admittedController = $admitted
    }
  }
  if($WindowsVersion -cne '2022' -and ($storeControllerPin -or $calibrationPin -or $admittedController)){
    throw 'Pinned diagnostic Store preparation requires the original Windows Server 2022 member'
  }
  $storeDeploymentScope = @('--subscription',$env:AZURE_SUBSCRIPTION_ID)
} elseif($StoreRecoveryInfrastructure -eq '1' -or $PSBoundParameters.ContainsKey('StoreRegistrationReceipt') -or $PSBoundParameters.ContainsKey('StoreRegistrationSha256')){
  throw 'Store registration is only accepted for explicit no-IIS preparation'
}
& (Join-Path $PSScriptRoot 'assert-lab-capacity.ps1') -Location $Location -VmSize $VmSize
$password = 'Tt!' + [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) + 'a1'
Write-Output "::add-mask::$password"
$createdAt = [DateTimeOffset]::UtcNow
$expiresAt = if($storeRegistration){$storeRegistration.expiresAt}else{$createdAt.AddHours($Hours).ToString('o')}
$parameterPath = Join-Path $env:RUNNER_TEMP 'certops-adcs-parameters.json'
$candidateSha = $env:GITHUB_SHA
if ($candidateSha -notmatch '^[a-f0-9]{40}$') { throw 'Qualification candidate must be a Git commit SHA' }
$languageAssets=$null
if($Language -ne 'en-US'){
  $languageAssets=$env:CERTOPS_WINDOWS_LANGUAGE_ASSETS | ConvertFrom-Json -AsHashtable
  foreach($version in @('2022',$WindowsVersion)|Select-Object -Unique){
    $asset=$languageAssets["$version/$Language"]
    if(-not $asset -or $asset.sha256 -notmatch '^[a-fA-F0-9]{64}$'){throw 'Configure official language CAB URI and SHA256 for each selected OS before provisioning'}
    $assetUri=[Uri]$asset.uri
    if($assetUri.Scheme -ne 'https' -or $assetUri.Host -notmatch '^[a-z0-9-]+\.blob\.core\.windows\.net$'){throw 'Language fixture must use owned HTTPS Azure Blob'}
    Write-Output "::add-mask::$($asset.uri)"
  }
}
$receipts = [Collections.Generic.List[string]]::new()
$reportStatus = 'failed'
$publicStageData=@{}
function Refresh-LabAuthentication {
  if($env:GITHUB_ACTIONS -eq 'true'){& (Join-Path $PSScriptRoot 'login-oidc.ps1')}
}
function New-TemplateStageScript([string]$TemplatePath, [string]$DescriptorPath, [string]$Destination) {
  # The public descriptor already exceeds 8 KiB as base64. Ship it in the
  # Run Command script body, not in the guest's Windows command-line arguments.
  # The temporary forest password remains a parameter; it is never baked in.
  $payload=[Convert]::ToBase64String([IO.File]::ReadAllBytes($DescriptorPath))
  $body=[IO.File]::ReadAllText($TemplatePath)
  $source='param([Parameter(Mandatory)][string]$DomainPassword)' + "`n& {`n" + $body + "`n} -DomainPassword `$DomainPassword -SafetyCasesBase64 '$payload'`n"
  [IO.File]::WriteAllText($Destination,$source,[Text.UTF8Encoding]::new($false))
}
function Get-StoreBoundedStageTimeout([int]$TimeoutSeconds) {
  $expiry = [DateTimeOffset]::Parse($storeRegistration.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
  $remaining = [Math]::Floor(($expiry - [DateTimeOffset]::UtcNow).TotalSeconds)
  if($remaining -lt 1){throw 'The Store recovery preparation lease expired'}
  return [int][Math]::Min($TimeoutSeconds,$remaining)
}
function Get-SignedIisPreparationStageTimeout([int]$TimeoutSeconds) {
  $expiry=[DateTimeOffset]::ParseExact($expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
  $remaining=[Math]::Floor(($expiry.AddMinutes(-30)-[DateTimeOffset]::UtcNow).TotalSeconds)
  if($remaining -lt 60){throw 'No time in the original IIS preparation lease before its acceptance reserve'}
  return [int][Math]::Min($TimeoutSeconds,$remaining)
}
function Invoke-Stage([string]$Machine, [string]$Script, [string]$Marker, [string[]]$Parameters = @()) {
  $stageTimeout=if([IO.Path]::GetFileName($Script) -ceq 'domain-ca.ps1'){900}else{3600}
  if($StoreRecoveryInfrastructure -eq '1'){$stageTimeout=Get-StoreBoundedStageTimeout $stageTimeout}
  if($prepareSignedIis){$stageTimeout=Get-SignedIisPreparationStageTimeout $stageTimeout}
  if($Marker -eq 'CERTOPS_STAGE=real-enterprise-adcs-tests-passed' -and $Shard -eq 'all'){
    . (Join-Path $PSScriptRoot 'managed-campaign.ps1')
    $response=Invoke-CertOpsManagedCampaign -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup -Location $Location -Script ([IO.File]::ReadAllText($Script)) -Parameters $Parameters -RefreshAuthentication ${function:Refresh-LabAuthentication}
  }else{
  $response=Invoke-CertOpsVmRunCommand -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup -Machine $Machine -Script ([IO.File]::ReadAllText($Script)) -Parameters $Parameters -TimeoutSeconds $stageTimeout -RefreshAuthentication ${function:Refresh-LabAuthentication}
  }
  $message = ($response.value | ForEach-Object message) -join "`n"
  if (-not $message.Contains($Marker)) {
    $toolsDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_TOOLS_FAILURE=(membership|workspace|node-metadata|node-checksum-metadata|node-download|node-verify|node-extract|go-metadata|go-download|go-verify|go-extract|pnpm-install|source-download|source-extract|source-layout|dependencies|service-host|chain-helper|cmc-helper|verifier-helper|helper-readiness|capability-build|api-trust|package-build|package-verify|runtime-receipt):(RuntimeException|WebException|IOException|UnauthorizedAccessException|ArgumentException|InvalidOperationException|MethodInvocationException|FileNotFoundException|HttpResponseException|TaskCanceledException|TimeoutException|ParameterBindingException|ActionPreferenceStopException|Exception):(WebCmdletWebResponseException|WebCmdletIEDomNotSupportedException|NameResolutionFailure|ConnectFailure|RequestCanceled|Timeout|CommandNotFoundException|NamedParameterNotFound|ParameterArgumentValidationError|PathNotFound|InvokeMethodOnNull|InvalidArchiveFile|ExpandArchiveInvalidParameterSet|InvalidArgument|Unclassified):(0|[1-5][0-9]{2})[\t ]*\r?$')
    if($toolsDiagnostic.Success){Write-Output $toolsDiagnostic.Value.Trim()}
    $caDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_CA_FAILED_STAGE=(membership|directory-ready|remoting-setup|directory-officer|role-install|ca-configure|service-check)[\t ]*\r?$')
    if($caDiagnostic.Success){Write-Output $caDiagnostic.Value.Trim()}
    foreach($exportDiagnostic in [regex]::Matches($message,'(?m)^CERTOPS_CA_EXPORT_(?:EXIT=-?[0-9]{1,11}|HRESULT=0X[0-9A-F]{8})\s*$')){
      Write-Output $exportDiagnostic.Value.Trim()
    }
    $diagnostic=[regex]::Match($message,'(?m)^CERTOPS_TEMPLATE_FAILURE=(descriptor|remoting|definitions|directory|create-oid|create-template|commit-template|template-acl|publish-template|ca-hardening):[0-9]{1,5}:-?[0-9]{1,11}\s*$')
    if($diagnostic.Success){Write-Output $diagnostic.Value.Trim()}
    $languageDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_LANGUAGE_FAILURE=(membership|asset-input|download|digest|package-install|temporary-cleanup|system-ui-policy|user-language-list|ui-language|system-locale|culture|system-settings-copy|resource-verification):[0-9]{1,5}:-?[0-9]{1,11}:(RuntimeException|WebException|InvalidOperationException|ArgumentException|COMException|IOException|UnauthorizedAccessException|ParameterBindingException|ActionPreferenceStopException|PSInvalidOperationException|Exception):(WebCmdletWebResponseException|WebCmdletIEDomNotSupportedException|DISMAPI_Error__Failed_To_Add_Package|DISMAPI_Error__Not_Applicable|NamedParameterNotFound|CommandNotFoundException|ParameterArgumentValidationError|PathNotFound|InvokeMethodOnNull|AddWindowsPackageError|Unclassified)\s*$')
    if($languageDiagnostic.Success){Write-Output $languageDiagnostic.Value.Trim()}
    $languageVerifyDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_LANGUAGE_VERIFY_FAILURE=(membership|ui-language|system-locale|resource-verification):[0-9]{1,5}:-?[0-9]{1,11}:[0-9]{1,6}:[0-9]{1,6}\s*$')
    if($languageVerifyDiagnostic.Success){Write-Output $languageVerifyDiagnostic.Value.Trim()}
    $memberDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_MEMBER_FAILURE=(membership|dns-config|dns-lookup|iis-install|iis-check|domain-join):[0-9]{1,5}:-?[0-9]{1,11}\s*$')
    if($memberDiagnostic.Success){Write-Output $memberDiagnostic.Value.Trim()}
    $verifyDiagnostic=[regex]::Match($message,'(?m)^CERTOPS_MEMBER_VERIFY_FAILURE=(membership|secure-channel|ca-rpc|ca-export|ca-identity|root-trust):[0-9]{1,5}:-?[0-9]{1,11}\s*$')
    if($verifyDiagnostic.Success){Write-Output $verifyDiagnostic.Value.Trim()}
    throw "Expected stage receipt $Marker absent for $Machine ($([IO.Path]::GetFileName($Script)))"
  }
  foreach($field in @('CERTOPS_ROOT_CERT','CERTOPS_SUBORDINATE_REQUEST','CERTOPS_SUBORDINATE_CERT','CERTOPS_STORE_NOIIS_RECEIPT')){
    $match=[regex]::Match($message,"(?m)^$field=([A-Za-z0-9+/=]+)\s*$")
    if($match.Success){$publicStageData[$field]=$match.Groups[1].Value}
  }
  if($prepareSignedIis -and $Marker -ceq 'CERTOPS_STAGE=protected-signed-iis-acceptance-runtime'){
    $runtimeReceipts=[regex]::Matches($message,'(?m)^CERTOPS_IIS_RUNTIME=([A-Za-z0-9+/=]{4,2048})[\t ]*\r?$')
    if($runtimeReceipts.Count -ne 1){throw 'The bounded IIS runtime receipt is missing or ambiguous'}
    $publicStageData.CERTOPS_IIS_RUNTIME=$runtimeReceipts[0].Groups[1].Value
  }
  # Only allowlisted stage receipts are emitted; raw guest output is excluded.
  Write-Output $Marker
  $receipts.Add($Marker)
}
function Wait-Agent([string]$Machine) {
  for ($attempt=0; $attempt -lt 30; $attempt++) {
    Refresh-LabAuthentication
    $state = az vm get-instance-view -g $ResourceGroup -n $Machine --query "instanceView.vmAgent.statuses[0].code" -o tsv
    if ($LASTEXITCODE -eq 0 -and $state -eq 'ProvisioningState/succeeded') { return }
    Start-Sleep -Seconds 10
  }
  throw "Guest agent did not become ready after reboot: $Machine"
}
function Wait-GuestCommandChannel([string]$Machine) {
  # After a reboot Azure can hold the first run-command for ~15 minutes while the
  # agent already reports ready; a new extension operation releases it. Nudge with a
  # read-only managed run command, which is safe to repeat. Real stages are never resubmitted.
  for ($attempt=1; $attempt -le 6; $attempt++) {
    $name='ttready'+[Guid]::NewGuid().ToString('N').Substring(0,12)
    $uri="https://management.azure.com/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$ResourceGroup/providers/Microsoft.Compute/virtualMachines/$Machine/runCommands/${name}?api-version=2024-07-01"
    $body=@{location=$Location;properties=@{source=@{script='Write-Output CERTOPS_GUEST_COMMAND_CHANNEL_READY'};timeoutInSeconds=60;asyncExecution=$false}}|ConvertTo-Json -Depth 6 -Compress
    try {
      $null=Invoke-CertOpsArmOperation -Uri $uri -Method PUT -Body $body -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -RefreshAuthentication ${function:Refresh-LabAuthentication} -TimeoutSeconds 120
      Write-Output 'CERTOPS_GUEST_COMMAND_CHANNEL_READY';return
    } catch { Write-Output ("CERTOPS_GUEST_COMMAND_CHANNEL_RETRY="+$attempt) }
    Start-Sleep -Seconds 10
  }
  throw "Guest command channel did not recover after reboot: $Machine"
}
function Restart-LabMachine([string]$Machine) {
  $uri="https://management.azure.com/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$ResourceGroup/providers/Microsoft.Compute/virtualMachines/$Machine/restart?api-version=2024-07-01"
  $null=Invoke-CertOpsArmOperation -Uri $uri -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -RefreshAuthentication ${function:Refresh-LabAuthentication} -TimeoutSeconds 900
  Wait-Agent $Machine
  Wait-GuestCommandChannel $Machine
}
function Wait-LabDeployment {
  $deadline=[DateTimeOffset]::UtcNow.AddMinutes(30)
  do {
    Refresh-LabAuthentication
    $state=az deployment group show -g $ResourceGroup --name qualification --query properties.provisioningState -o tsv
    if($LASTEXITCODE -ne 0){throw 'Could not inspect owned lab deployment'}
    if($state -eq 'Succeeded'){return}
    if($state -in 'Failed','Canceled','Cancelled'){throw 'Owned lab deployment failed'}
    Start-Sleep -Seconds 15
  }while([DateTimeOffset]::UtcNow -lt $deadline)
  throw 'Owned lab deployment timed out'
}
function Start-ControlPlane() {
  Refresh-LabAuthentication
  $timeout=3600
  if($StoreRecoveryInfrastructure -eq '1'){$timeout=Get-StoreBoundedStageTimeout $timeout}
  if($prepareSignedIis){$timeout=Get-SignedIisPreparationStageTimeout $timeout}
  $measureController=$storeRegistration -and $StoreRecoveryInfrastructure -eq '1' -and ($storeControllerPin -or $admittedController)
  $controllerSource=if($measureController){$storeRegistration.mediaSourceCommit}else{$candidateSha}
  $parameters=@("candidate=$controllerSource","journal_phase=$JournalPhaseExperiment","adcs_ttl24h=$AdcsTtl24hPrepare")
  if($measureController){$parameters+='controller_measure=1'}
  $controllerScript = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'control-plane.sh'))
  if($storeCalibrationControllerSource){
    $marker = '__TT_PINNED_STORE_CALIBRATION_SOURCE__'
    if(!$measureController -or $controllerSource -cne $storeCalibrationControllerSource -or
      [regex]::Matches($controllerScript, [regex]::Escape($marker)).Count -ne 1){
      throw 'Approved calibration controller script binding is missing or ambiguous'
    }
    $controllerScript = $controllerScript.Replace($marker, $storeCalibrationControllerSource)
  } elseif($admittedController){
    $marker = '__TT_PINNED_STORE_CALIBRATION_SOURCE__'
    if(!$measureController -or $controllerSource -cne $admittedController.candidateCommit -or
      [regex]::Matches($controllerScript, [regex]::Escape($marker)).Count -ne 1){
      throw 'Approved admitted controller script binding is missing or ambiguous'
    }
    $controllerScript = $controllerScript.Replace($marker, $admittedController.candidateCommit)
  } elseif($storeAcmeControllerSource){
    $marker = '__TT_PINNED_STORE_CALIBRATION_SOURCE__'
    if(!$measureController -or $controllerSource -cne $storeAcmeControllerSource -or
      [regex]::Matches($controllerScript, [regex]::Escape($marker)).Count -ne 1){
      throw 'Approved ACME controller script binding is missing or ambiguous'
    }
    $controllerScript = $controllerScript.Replace($marker, $storeAcmeControllerSource)
  }
  $response=Invoke-CertOpsVmRunCommand -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup -Machine control-plane -Script $controllerScript -Parameters $parameters -TimeoutSeconds $timeout -RefreshAuthentication ${function:Refresh-LabAuthentication}
  $message = ($response.value | ForEach-Object message) -join "`n"
  if (-not $message.Contains('CERTOPS_STAGE=private-https-control-plane-running')) {
    if($measureController){
      $diagnostic=[regex]::Match($message,'(?m)^CERTOPS_CONTROLLER_FAILURE=(arguments|package-setup|checkout|compose|api-health|tls|controller-measurement):([0-9]{1,3})[\t ]*\r?$')
      if($diagnostic.Success -and [int]$diagnostic.Groups[2].Value -le 255){Write-Output $diagnostic.Value.Trim()}
    }
    throw 'Private HTTPS control plane receipt absent'
  }
  if($measureController){
    $controllerMatches=[regex]::Matches($message,'(?m)^CERTOPS_CONTROLLER=([A-Za-z0-9+/=]+)\s*$')
    if($controllerMatches.Count -ne 1 -or $controllerMatches[0].Groups[1].Value.Length -gt 2048){throw 'Exact controller measurement missing or ambiguous'}
    try {
      $controllerBytes=[Convert]::FromBase64String($controllerMatches[0].Groups[1].Value)
      $controller=[Text.UTF8Encoding]::new($false,$true).GetString($controllerBytes) | ConvertFrom-Json -AsHashtable -DateKind String
    } catch { throw 'Invalid controller measurement' }
    $expectedSchema = if($admittedController){$admittedController.controllerSchema}else{$storeControllerPin.schema}
    $expectedApiTree = if($admittedController){$admittedController.apiTree}else{$storeControllerPin.apiTree}
    $expectedPackagesTree = if($admittedController){$admittedController.packagesTree}else{$storeControllerPin.packagesTree}
    $requireContainer = [bool]$admittedController -or [bool]$storeControllerPin['preparationOnly']
    $controllerKeys=@('schema','sourceCommit','apiTree','packagesTree','apiImageId')
    if($requireContainer){$controllerKeys+='apiContainerId'}
    if($controller -isnot [System.Collections.IDictionary] -or (Compare-Object $controllerKeys @($controller.Keys) -CaseSensitive) -or
      ($controllerKeys | Where-Object { $controller[$_] -isnot [string] }) -or
      $controller.schema -cne $expectedSchema -or $controller.sourceCommit -cne $controllerSource -or
      $controller.apiTree -cne $expectedApiTree -or $controller.packagesTree -cne $expectedPackagesTree -or
      ($requireContainer -and $controller.apiContainerId -cnotmatch '^[a-f0-9]{64}$') -or
      $controller.apiImageId -cnotmatch '^sha256:[a-f0-9]{64}$'){throw 'Controller measurement does not match the approved source'}
    $script:storeController=$controller
  }
  $match = [regex]::Match($message,'-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----')
  if (-not $match.Success) { throw 'Public API TLS trust bundle absent' }
  [IO.File]::WriteAllText((Join-Path $env:RUNNER_TEMP 'certops-api-public.pem'),$match.Value)
  $receipts.Add('CERTOPS_STAGE=private-https-control-plane-running')
}
try {
  if(-not $storeRegistration){
    $existing = az group exists --name $ResourceGroup
    if ($LASTEXITCODE -ne 0 -or $existing -ne 'false') { throw 'Qualification resource group must not already exist' }
    $initialTags=@('purpose=certops-adcs-qualification',"expiresAt=$expiresAt","createdAt=$($createdAt.ToString('o'))","candidateSha=$candidateSha")
    if($Retention24hPrepare -eq '1'){
      # Initial ownership permits only exact failed-prepare cleanup. It does not
      # grant the extended lease; that requires independent artifact/task readback.
      $initialTags+=@('retentionPrepareKind=certops-native-retention24h',"retentionPrepareNonce=$Retention24hNonce","retentionPrepareRunId=$env:GITHUB_RUN_ID","retentionPrepareRunAttempt=$env:GITHUB_RUN_ATTEMPT")
    }
    if($AdcsTtl24hPrepare -eq '1'){$initialTags+=@('ttl24hPrepareKind=certops-native-adcs-ttl24h',"ttl24hPrepareNonce=$AdcsTtl24hNonce","ttl24hPrepareRunId=$env:GITHUB_RUN_ID","ttl24hPrepareRunAttempt=$env:GITHUB_RUN_ATTEMPT")}
    if($RetentionCadencePrepare -eq '1'){$initialTags+=@('cadencePrepareKind=certops-native-installed-retention-cadence',"cadencePrepareNonce=$RetentionCadenceNonce","cadencePrepareRunId=$env:GITHUB_RUN_ID","cadencePrepareRunAttempt=$env:GITHUB_RUN_ATTEMPT")}
    az group create --name $ResourceGroup --location $Location --tags $initialTags -o none
    if ($LASTEXITCODE -ne 0) { throw 'Could not create isolated lab group' }
  }
  @{ vmSize=@{value=$VmSize}; expiresAt=@{value=$expiresAt}; candidateSha=@{value=$candidateSha}; windowsVersion=@{value=$WindowsVersion}; hierarchy=@{value=($HierarchyRole -eq 'subordinate')}; issuerSwitch=@{value=($IssuerReassignment -eq '1')}; adminPassword=@{value=$password} } | ConvertTo-Json -Depth 5 | Set-Content $parameterPath
  if($storeRegistration){
    Assert-CertOpsStoreRegistrationScope -Registration $storeRegistration
    $receipts.Add('CERTOPS_STAGE=protected-store-registration-and-expiry-read-back')
    if([string]::IsNullOrWhiteSpace($env:GITHUB_OUTPUT)){throw 'Protected preparation step output is required'}
    Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value "cleanup_activation=$StoreRegistrationSha256"
  }
  az deployment group create -g $ResourceGroup --name qualification --template-file (Join-Path $PSScriptRoot 'main.bicep') --parameters "@$parameterPath" --no-wait -o none @storeDeploymentScope
  if ($LASTEXITCODE -ne 0) { throw 'Private lab deployment failed' }
  Wait-LabDeployment
  if($Language -ne 'en-US'){
    foreach($node in @('domain-ca','windows-agent')){
      $version=if($node -eq 'domain-ca'){'2022'}else{$WindowsVersion}
      $asset=$languageAssets["$version/$Language"]
      Invoke-Stage $node (Join-Path $PSScriptRoot 'language-pack.ps1') 'CERTOPS_STAGE=language-installed-reboot-required' @("Language=$Language","PackageUri=$($asset.uri)","PackageSha256=$($asset.sha256)")
      Restart-LabMachine $node
    }
  }
  Invoke-Stage 'domain-ca' (Join-Path $PSScriptRoot 'domain-forest.ps1') 'CERTOPS_STAGE=forest-created-reboot-required' @("DirectoryRecoveryPassword=$password")
  Restart-LabMachine 'domain-ca'
  if($HierarchyRole -eq 'subordinate'){
    Invoke-Stage 'offline-root' (Join-Path $PSScriptRoot 'hierarchy-root.ps1') 'CERTOPS_STAGE=offline-root-prepared' @('Action=prepare')
    Invoke-Stage 'domain-ca' (Join-Path $PSScriptRoot 'domain-ca.ps1') 'CERTOPS_STAGE=enterprise-subordinate-request-created' @("DomainPassword=$password",'HierarchyRole=subordinate')
    if(-not $publicStageData.CERTOPS_ROOT_CERT -or -not $publicStageData.CERTOPS_SUBORDINATE_REQUEST){throw 'Public hierarchy bootstrap data missing'}
    Invoke-Stage 'offline-root' (Join-Path $PSScriptRoot 'hierarchy-root.ps1') 'CERTOPS_STAGE=subordinate-signed-root-offline' @('Action=sign',"RequestBase64=$($publicStageData.CERTOPS_SUBORDINATE_REQUEST)")
    if(-not $publicStageData.CERTOPS_SUBORDINATE_CERT){throw 'Signed subordinate public certificate missing'}
    Invoke-Stage 'domain-ca' (Join-Path $PSScriptRoot 'hierarchy-subordinate.ps1') 'CERTOPS_STAGE=enterprise-subordinate-service-running' @("DomainPassword=$password","RootCertificateBase64=$($publicStageData.CERTOPS_ROOT_CERT)","SubordinateCertificateBase64=$($publicStageData.CERTOPS_SUBORDINATE_CERT)")
  }else{
    $caParameters=@("DomainPassword=$password")
    if($storeRegistration -and $StoreRecoveryInfrastructure -eq '1'){$caParameters+='StoreAudit=1'}
    Invoke-Stage 'domain-ca' (Join-Path $PSScriptRoot 'domain-ca.ps1') 'CERTOPS_STAGE=enterprise-ca-service-running' $caParameters
  }
  if ($prepareSignedIis) {
    $created = $createdAt.ToString('o')
    Assert-CertOpsIisPreparationGroup $ResourceGroup $Location $created $expiresAt
    $caVmId = Read-CertOpsOwnedLabVmId -Machine domain-ca -ResourceGroup $ResourceGroup -CandidateSha $candidateSha -ExpiresAt $expiresAt
    $memberVmId = Read-CertOpsOwnedLabVmId -Machine windows-agent -ResourceGroup $ResourceGroup -CandidateSha $candidateSha -ExpiresAt $expiresAt
    if ([guid]$caVmId -eq [guid]::Empty -or [guid]$memberVmId -eq [guid]::Empty -or $caVmId -ceq $memberVmId) {
      throw 'Signed IIS preparation requires the two distinct immutable VM identities'
    }
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'domain-member.ps1') 'CERTOPS_STAGE=member-joined-reboot-required' @("DomainPassword=$password",'IisMode=required')
    Restart-LabMachine 'windows-agent'
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'domain-verify.ps1') 'CERTOPS_STAGE=domain-member-ca-rpc-verified' @('HierarchyRole=root')
    foreach ($node in @('domain-ca','windows-agent')) {
      Invoke-Stage $node (Join-Path $PSScriptRoot 'language-verify.ps1') 'CERTOPS_STAGE=installed-language-verified' @("Language=$Language")
    }
    $iisTemplatePath=Join-Path $env:RUNNER_TEMP ("certops-iis-templates-{0}.ps1" -f [Guid]::NewGuid().ToString('N'))
    try {
      New-TemplateStageScript (Join-Path $PSScriptRoot 'templates.ps1') (Join-Path $PSScriptRoot 'safety-cases.json') $iisTemplatePath
      Invoke-Stage 'domain-ca' $iisTemplatePath 'CERTOPS_STAGE=isolated-template-matrix-published' @("DomainPassword=$password")
    } finally { Remove-Item -LiteralPath $iisTemplatePath -Force -ErrorAction SilentlyContinue }
    Start-ControlPlane
    Refresh-LabAuthentication
    $browserResponse=Invoke-CertOpsVmRunCommand -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup -Machine control-plane -Script ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'browser-control-plane.sh'))) -Parameters @("candidate=$candidateSha") -TimeoutSeconds (Get-SignedIisPreparationStageTimeout 3600) -RefreshAuthentication ${function:Refresh-LabAuthentication}
    if(-not (($browserResponse.value | ForEach-Object message) -join [Environment]::NewLine).Contains('CERTOPS_STAGE=private-same-origin-dashboard-ready')){throw 'Private IIS browser dashboard bootstrap failed'}
    $receipts.Add('CERTOPS_STAGE=private-same-origin-dashboard-ready')
    $apiPublic=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $env:RUNNER_TEMP 'certops-api-public.pem')))
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'windows-tools.ps1') 'CERTOPS_STAGE=isolated-candidate-windows-tools-built' @("CandidateSha=$candidateSha","ApiPublicPemBase64=$apiPublic","WindowsVersion=$WindowsVersion",'SignedIisRuntimeOnly=1')
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'browser-windows-tools.ps1') 'CERTOPS_STAGE=locked-domain-browser-ready' @("CandidateSha=$candidateSha",'SignedIisRuntimeOnly=1')
    $iisRuntimeParameters=@("DomainPassword=$password","ResourceGroup=$ResourceGroup","SubscriptionId=$env:AZURE_SUBSCRIPTION_ID",
      "CandidateSha=$candidateSha","MemberVmId=$memberVmId","LeaseCreatedAt=$created","LeaseExpiresAt=$expiresAt")
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'signed-iis/Protect-SignedIisAcceptanceRuntime.ps1') 'CERTOPS_STAGE=protected-signed-iis-acceptance-runtime' $iisRuntimeParameters
    $runtimeProof=[Convert]::FromBase64String($publicStageData.CERTOPS_IIS_RUNTIME)
    $runtimeReceipt=[Text.UTF8Encoding]::new($false,$true).GetString($runtimeProof) | ConvertFrom-Json -AsHashtable -DateKind String
    $expectedGroup="/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$ResourceGroup"
    $proofFields=@('scope','resourceGroupSha256','memberVmIdSha256','workflowCommit','expiresAt','tlsSha256',
      'runtimeSha256','browserRuntimeSha256','serviceAbsent','officerProtected')
    if($runtimeReceipt -isnot [System.Collections.IDictionary] -or $runtimeReceipt.Count -ne $proofFields.Count -or
       @($runtimeReceipt.Keys | Where-Object { $_ -cnotin $proofFields }).Count -or
       $runtimeReceipt.scope -cne 'signed-iis-acceptance-runtime-v1' -or $runtimeReceipt.workflowCommit -cne $candidateSha -or
       $runtimeReceipt.expiresAt -cne $expiresAt -or $runtimeReceipt.serviceAbsent -isnot [bool] -or !$runtimeReceipt.serviceAbsent -or
       $runtimeReceipt.officerProtected -isnot [bool] -or !$runtimeReceipt.officerProtected -or
       $runtimeReceipt.resourceGroupSha256 -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($expectedGroup))).ToLowerInvariant() -or
       $runtimeReceipt.memberVmIdSha256 -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($memberVmId))).ToLowerInvariant() -or
       @('tlsSha256','runtimeSha256','browserRuntimeSha256').Where({$runtimeReceipt[$_] -cnotmatch '^[a-f0-9]{64}$'}).Count){
      throw 'Public IIS runtime receipt differs from the original member, controller or lease'
    }
    $controllerTls=[Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem([IO.File]::ReadAllText((Join-Path $env:RUNNER_TEMP 'certops-api-public.pem')))
    try {
      if($runtimeReceipt.tlsSha256 -cne $controllerTls.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant()){
        throw 'Public IIS runtime receipt does not bind the prepared controller TLS certificate'
      }
    } finally { $controllerTls.Dispose() }
    if((Read-CertOpsOwnedLabVmId -Machine windows-agent -ResourceGroup $ResourceGroup -CandidateSha $candidateSha -ExpiresAt $expiresAt) -cne $memberVmId){
      throw 'The original IIS member was replaced during runtime preparation'
    }
    $origin = Invoke-CertOpsSignedIisOrigin -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup `
      -PrepareRunId $env:GITHUB_RUN_ID -PrepareAttempt $env:GITHUB_RUN_ATTEMPT -CandidateSha $candidateSha `
      -CaVmId $caVmId -MemberVmId $memberVmId -LeaseCreatedAt $created -LeaseExpiresAt $expiresAt `
      -RefreshAuthentication ${function:Refresh-LabAuthentication}
    Assert-CertOpsIisPreparationGroup $ResourceGroup $Location $created $expiresAt
    Write-CertOpsIisPreparationReceipt $ResourceGroup $Location $created $expiresAt $origin
    Write-Output ('CERTOPS_IIS_RUNTIME_SHA256=' + [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($runtimeProof)).ToLowerInvariant())
    return
  }
  if($storeRegistration){
    $originalVmId = Read-CertOpsStoreMemberVmId -Registration $storeRegistration
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'domain-member.ps1') 'CERTOPS_STAGE=member-joined-reboot-required' @("DomainPassword=$password",'IisMode=absent')
    Restart-LabMachine 'windows-agent'
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'store-noiis-clean-member.ps1') 'CERTOPS_STAGE=store-noiis-clean-member-ready' @(('ExpectedWindowsBuild=' + $storePlatform.windowsBuild))
    $preparedVmId = Read-CertOpsStoreMemberVmId -Registration $storeRegistration
    if($preparedVmId -cne $originalVmId){throw 'Prepared Store member was replaced during guest readiness readback'}
    $storeGuestReceipt = Read-CertOpsStoreGuestReceipt -Encoded $publicStageData.CERTOPS_STORE_NOIIS_RECEIPT -Platform $storePlatform
    $storeMemberVmId = $preparedVmId
    if($StoreRecoveryInfrastructure -eq '0'){
      $reportStatus = 'store-noiis-infrastructure-prepared'
      return
    }
  }
  $templateStagePath=Join-Path $env:RUNNER_TEMP ("certops-templates-{0}.ps1" -f [Guid]::NewGuid().ToString('N'))
  try {
    New-TemplateStageScript (Join-Path $PSScriptRoot 'templates.ps1') (Join-Path $PSScriptRoot 'safety-cases.json') $templateStagePath
    Invoke-Stage 'domain-ca' $templateStagePath 'CERTOPS_STAGE=isolated-template-matrix-published' @("DomainPassword=$password")
  } finally { Remove-Item -LiteralPath $templateStagePath -Force -ErrorAction SilentlyContinue }
  Start-ControlPlane
  if($storeRegistration){
    $storeGuestReceipt = $null
    $publicStageData.Remove('CERTOPS_STORE_NOIIS_RECEIPT')
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'store-noiis-clean-member.ps1') 'CERTOPS_STAGE=store-noiis-clean-member-ready' @(('ExpectedWindowsBuild=' + $storePlatform.windowsBuild))
    if((Read-CertOpsStoreMemberVmId -Registration $storeRegistration) -cne $storeMemberVmId){
      throw 'Prepared Store member was replaced during recovery infrastructure setup'
    }
    $storeGuestReceipt = Read-CertOpsStoreGuestReceipt -Encoded $publicStageData.CERTOPS_STORE_NOIIS_RECEIPT -Platform $storePlatform
    $pem = [IO.File]::ReadAllText((Join-Path $env:RUNNER_TEMP 'certops-api-public.pem'))
    $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($pem)
    try {
      $storeControllerTlsSha256 = $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant()
    } finally { $leaf.Dispose() }
    $null=Get-StoreBoundedStageTimeout 1
    $reportStatus = 'store-noiis-recovery-infrastructure-prepared'
    return
  }
  if($IssuerReassignment -ne '1' -and $PendingElapsedQualification -ne '1' -and $Retention24hPrepare -ne '1' -and $AdcsTtl24hPrepare -ne '1' -and $RetentionCadencePrepare -ne '1'){
    Refresh-LabAuthentication
    $browserResponse=Invoke-CertOpsVmRunCommand -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $ResourceGroup -Machine control-plane -Script ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'browser-control-plane.sh'))) -Parameters @("candidate=$candidateSha") -RefreshAuthentication ${function:Refresh-LabAuthentication}
    if($LASTEXITCODE -ne 0 -or -not (($browserResponse.value | ForEach-Object message) -join "`n").Contains('CERTOPS_STAGE=private-same-origin-dashboard-ready')){throw 'Private browser dashboard bootstrap failed'}
    $receipts.Add('CERTOPS_STAGE=private-same-origin-dashboard-ready')
  }
  Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'domain-member.ps1') 'CERTOPS_STAGE=member-joined-reboot-required' @("DomainPassword=$password")
  Restart-LabMachine 'windows-agent'
  if($IssuerReassignment -eq '1'){
    Invoke-Stage 'destination-ca' (Join-Path $PSScriptRoot 'issuer-destination.ps1') 'CERTOPS_STAGE=destination-ca-joined-reboot-required' @("DomainPassword=$password",'Action=join')
    Restart-LabMachine 'destination-ca'
    Invoke-Stage 'destination-ca' (Join-Path $PSScriptRoot 'issuer-destination.ps1') 'CERTOPS_STAGE=destination-enterprise-ca-running' @("DomainPassword=$password",'Action=install')
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'issuer-destination.ps1') 'CERTOPS_STAGE=destination-ca-trusted-by-member' @("DomainPassword=$password",'Action=trust')
  }
  $verifyParameters=@("HierarchyRole=$HierarchyRole");if($HierarchyRole -eq 'subordinate'){$verifyParameters+="RootCertificateBase64=$($publicStageData.CERTOPS_ROOT_CERT)"}
  Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'domain-verify.ps1') 'CERTOPS_STAGE=domain-member-ca-rpc-verified' $verifyParameters
  foreach($node in @('domain-ca','windows-agent')){Invoke-Stage $node (Join-Path $PSScriptRoot 'language-verify.ps1') 'CERTOPS_STAGE=installed-language-verified' @("Language=$Language")}
  $apiPublic=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $env:RUNNER_TEMP 'certops-api-public.pem')))
  Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'windows-tools.ps1') 'CERTOPS_STAGE=isolated-candidate-windows-tools-built' @("CandidateSha=$candidateSha","ApiPublicPemBase64=$apiPublic","WindowsVersion=$WindowsVersion","BundledWindowsRuntime=$BundledWindowsRuntime")
  if($IssuerReassignment -ne '1' -and $PendingElapsedQualification -ne '1' -and $Retention24hPrepare -ne '1' -and $AdcsTtl24hPrepare -ne '1' -and $RetentionCadencePrepare -ne '1'){Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'browser-windows-tools.ps1') 'CERTOPS_STAGE=locked-domain-browser-ready' @("CandidateSha=$candidateSha")}
  if($RetentionCadencePrepare -eq '1'){
    # This producer leaves the original service running. Its separate immutable
    # owner handoff, never this guest stage, authorizes the bounded timer wait.
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'run-retention-cadence-prepare.ps1') 'CERTOPS_STAGE=retention-cadence-prepared' @("DomainPassword=$password","Nonce=$RetentionCadenceNonce","CreatedAt=$($createdAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))","RunId=$env:GITHUB_RUN_ID","RunAttempt=$env:GITHUB_RUN_ATTEMPT")
    $reportStatus='prepared-actual-service-timer-awaiting-independent-handoff'
  }elseif($AdcsTtl24hPrepare -eq '1'){
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'run-ttl24h-prepare.ps1') 'CERTOPS_STAGE=adcs-ttl24h-prepared' @("DomainPassword=$password","AdcsTtl24hNonce=$AdcsTtl24hNonce","AdcsTtl24hCreatedAt=$($createdAt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ"))","AdcsTtl24hRunId=$env:GITHUB_RUN_ID","AdcsTtl24hRunAttempt=$env:GITHUB_RUN_ATTEMPT")
    $reportStatus='prepared'
  }elseif($Retention24hPrepare -eq '1'){
    # Keep the forest credential in this process only. The dedicated producer
    # freezes actual cutover before the external controller may extend TTL.
    Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'run-windows-tests.ps1') 'CERTOPS_STAGE=retention24h-prepared' @("DomainPassword=$password","Retention24hPrepare=1","Retention24hNonce=$Retention24hNonce","Retention24hCreatedAt=$($createdAt.ToString('o'))","Retention24hRunId=$env:GITHUB_RUN_ID","Retention24hRunAttempt=$env:GITHUB_RUN_ATTEMPT")
    $reportStatus='prepared-actual-cutover-awaiting-independent-handoff'
  }else{
  $testParameters=@("DomainPassword=$password","Language=$Language","ResponseLossExperiment=$ResponseLossExperiment","JournalPhaseExperiment=$JournalPhaseExperiment","PendingElapsedQualification=$PendingElapsedQualification","IssuerReassignment=$IssuerReassignment","HierarchyRole=$HierarchyRole","ContinueOnFailure=$ContinueOnFailure","DebugDetail=$DebugMode","Shard=$Shard");if($HierarchyRole -eq 'subordinate'){$testParameters+="RootCertificateBase64=$($publicStageData.CERTOPS_ROOT_CERT)"}
  $nativeExecutionFailure=$null
  try {
    # The focused CA oracle requires an isolated request set. Package acceptance
    # issues its own certificate and therefore runs afterward on the same member.
    if($QualificationScope -eq 'comprehensive'){
      Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'run-windows-tests.ps1') 'CERTOPS_STAGE=real-enterprise-adcs-tests-passed' $testParameters
    }
    $workerExecutionFailure=$null
    if($runAcceptance){
    try {
      Invoke-Stage 'control-plane' (Join-Path $PSScriptRoot 'acceptance-worker.sh') 'CERTOPS_STAGE=acceptance-worker-started' @('action=start')
      # Package acceptance always runs without fault injection.
      Invoke-Stage 'windows-agent' (Join-Path $PSScriptRoot 'run-windows-tests.ps1') 'CERTOPS_STAGE=operator-package-acceptance-passed' @("DomainPassword=$password","Language=$Language",'Scope=acceptance',"BundledWindowsRuntime=$BundledWindowsRuntime")
    } catch {
      $workerExecutionFailure=$_
      throw
    } finally {
      try { Invoke-Stage 'control-plane' (Join-Path $PSScriptRoot 'acceptance-worker.sh') 'CERTOPS_STAGE=acceptance-worker-stopped' @('action=stop') }
      catch { if($workerExecutionFailure){Write-Warning 'Production acceptance worker teardown also failed; preserve the original execution failure' -WarningAction Continue}else{throw} }
    }
    }
  } catch {
    $nativeExecutionFailure=$_
    throw
  } finally {
    $reportErrors=@();$kinds=@()
    if($QualificationScope -eq 'comprehensive'){
      $kinds=@(if($IssuerReassignment -eq '1'){@('issuer-switch')}elseif($PendingElapsedQualification -eq '1'){@('pending-elapsed')}elseif($HierarchyRole -eq 'subordinate'){@('hierarchy')}else{@('qualification')});if($ResponseLossExperiment -eq '1'){$kinds+='response-loss-experimental'};if($JournalPhaseExperiment -ne 'none'){$kinds+='journal-phase-experimental'}
      if($IssuerReassignment -eq '0' -and $PendingElapsedQualification -eq '0' -and $HierarchyRole -eq 'root' -and $Shard -eq 'all' -and $WindowsVersion -eq '2022' -and $Language -eq 'en-US' -and $ResponseLossExperiment -eq '0' -and $JournalPhaseExperiment -eq 'none'){$kinds+='browser-enrollment';$kinds+='uncertain-abandon'}
    }
    if($runAcceptance){$kinds+=@('acceptance-worker','package-acceptance')}
    foreach($kind in $kinds){try{& (Join-Path $PSScriptRoot 'read-report.ps1') -ResourceGroup $ResourceGroup -ReportKind $kind}catch{$code=Get-CertOpsReportFailureCode $_;Write-Warning ("CERTOPS_REPORT_RETRIEVAL_FAILURE={0}:{1}" -f $kind,$code) -WarningAction Continue;$reportErrors+=$kind}}
    if($reportErrors.Count){
      # Missing reports are expected when an earlier mandatory stage never ran.
      # Keep that original failure, while still attempting every bounded report.
      $reportFailure="Guest execution report retrieval failed for: $($reportErrors -join ', ')"
      if($nativeExecutionFailure){Write-Warning $reportFailure -WarningAction Continue}else{throw $reportFailure}
    }
  }
  $reportStatus = 'provisioned-and-native-scenarios-completed'
  if($QualificationScope -eq 'operator-acceptance'){$receipts.Add('CERTOPS_STAGE=operator-acceptance-only-completed-not-comprehensive')}
  }
} finally {
  New-Item -ItemType Directory -Force 'qualification-results' | Out-Null
  $scenarioReport=if($IssuerReassignment -eq '1'){'native-issuer-reassignment.json'}elseif($RetentionCadencePrepare -eq '1'){'retention-cadence-prepare-public.json'}elseif($AdcsTtl24hPrepare -eq '1'){'adcs-ttl24h-prepare-public.json'}elseif($Retention24hPrepare -eq '1'){'retention24h-prepare-public.json'}elseif($PendingElapsedQualification -eq '1'){'enterprise-adcs-elapsed-pending-real.json'}elseif($HierarchyRole -eq 'subordinate'){'enterprise-adcs-hierarchy-real.json'}else{'enterprise-adcs-real.json'}
  if($QualificationScope -eq 'operator-acceptance'){$scenarioReport='enterprise-adcs-package-acceptance.json'}
  if($storeRegistration){
    if($storeGuestReceipt){[IO.File]::WriteAllBytes((Join-Path (Resolve-Path 'qualification-results') 'store-noiis-member.json'),$storeGuestReceipt.bytes)}
      $storeReport = @{scope='store-noiis-infrastructure-preparation';status=$reportStatus;resourceGroup=$ResourceGroup;
      memberName='windows-agent';memberVmId=$storeMemberVmId;memberReadinessSha256=$storeGuestReceipt.sha256;
      windowsVersion=$storePlatform.windowsVersion;windowsBuild=$storePlatform.windowsBuild;language=$storePlatform.language;
      workflowCommit=$candidateSha;sourceCommit=$storeRegistration.mediaSourceCommit;
      mediaReceiptSha256=$storeRegistration.mediaReceiptSha256;registrationSha256=$StoreRegistrationSha256;
        expiresAt=$expiresAt;qualificationPassed=$false;agentInstalledByPreparation=$false;stages=@($receipts)}
      if($storeControllerTlsSha256){$storeReport.controllerTlsCertificateSha256 = $storeControllerTlsSha256}
      if($storeController){$storeReport.controller = $storeController}
      $storeReport | ConvertTo-Json -Depth 5 | Set-Content 'qualification-results/store-noiis-infrastructure.json'
  } elseif (!$prepareSignedIis) {
    @{ candidateSha=$candidateSha; scope='disposable-enterprise-adcs-infrastructure'; qualificationScope=$QualificationScope; windowsPackage=$(if($BundledWindowsRuntime -eq '1'){'bundled'}else{'generic'}); status=$reportStatus; resourceGroup=$ResourceGroup; expiresAt=$expiresAt; scenarioReport=$scenarioReport; hierarchyRole=$HierarchyRole; noncoverage=@('CMC renewal','Additional uncertainty fault variants','Retention and adoption'); stages=@($receipts) } | ConvertTo-Json -Depth 6 | Set-Content 'qualification-results/enterprise-adcs-infrastructure.json'
  }
  Remove-Item -LiteralPath $parameterPath -Force -ErrorAction SilentlyContinue
  $password = $null
}
