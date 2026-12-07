"use strict";
// Exercise the real PowerShell transport with bounded HTTP/auth doubles. Each
// poll must obtain a fresh credential and never resubmit a guest operation.
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawnSync}=require("node:child_process");
function run(t,mode){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"certops-arm-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,"probe.ps1");
 fs.writeFileSync(file,String.raw`
$ErrorActionPreference='Stop'
. $env:CERTOPS_ARM_HELPER
$global:certopsEpoch=0
$global:certopsPosts=0
$global:certopsPolls=0
$global:certopsSleepSeconds=0
$global:certopsRequests=[Collections.Generic.List[string]]::new()
$subscription='11111111-1111-4111-8111-111111111111'
$base="https://management.azure.com/subscriptions/$subscription/providers/Microsoft.Compute/locations/swedencentral/operations"
class QualificationHttpFailure : System.Exception {
 [object]$Response
 QualificationHttpFailure([int]$status) : base('fixture-private-value') {
  $this.Response=[pscustomobject]@{StatusCode=$status}
 }
}
function az {
 if(($args -join ' ') -notmatch '^account get-access-token '){throw 'Unexpected Azure command'}
 if($args -contains '--resource'){throw 'ARM token must use the Azure CLI default resource'}
 $global:LASTEXITCODE=0
 "fixture-token-$global:certopsEpoch"
}
function Start-Sleep {
 param($Seconds)
 $global:certopsSleepSeconds += $Seconds
 if($env:CERTOPS_ARM_MODE -eq 'poll-sleep-late'){
  $waitMs=[int][Math]::Ceiling(($global:certopsObservationDeadline-[DateTimeOffset]::UtcNow).TotalMilliseconds)+750
  if($waitMs -lt 750){$waitMs=750}
  [Threading.Thread]::Sleep($waitMs)
 }
}
function Invoke-WebRequest {
 param($Uri,$Method,$Headers,$Body,$TimeoutSec,$MaximumRedirection,$ErrorAction,[switch]$UseBasicParsing)
 if($Headers.Authorization -ne "Bearer fixture-token-$global:certopsEpoch"){throw 'Credential mismatch'}
 if($global:certopsEpoch -ne $global:certopsRequests.Count+1){throw 'Expired federation assertion was reused'}
 $global:certopsRequests.Add($Method)
 if($Method -eq 'POST'){
   $global:certopsPosts++
   if($env:CERTOPS_ARM_MODE -eq 'post-late'){
     if($TimeoutSec -lt 1 -or $TimeoutSec -ge 20){throw 'Submission request timeout was not clipped'}
     [Threading.Thread]::Sleep(($TimeoutSec + 1) * 1000)
   }
   if($env:CERTOPS_ARM_MODE -eq 'submission-401'){throw [QualificationHttpFailure]::new(401)}
   if($env:CERTOPS_ARM_MODE -eq 'submission-500'){throw [QualificationHttpFailure]::new(500)}
   if($env:CERTOPS_ARM_MODE -eq 'submission-timeout'){throw 'fixture-private-value'}
   if($env:CERTOPS_ARM_MODE -eq 'other-action-409'){throw [QualificationHttpFailure]::new(409)}
   if($env:CERTOPS_ARM_MODE -in 'submission-busy','acme-busy' -and $global:certopsPosts -le 2){throw [QualificationHttpFailure]::new(409)}
   if($env:CERTOPS_ARM_MODE -eq 'submission-busy-exhausted'){throw [QualificationHttpFailure]::new(409)}
   if($env:CERTOPS_ARM_MODE -eq 'acme-busy-once'){throw [QualificationHttpFailure]::new(409)}
   if($env:CERTOPS_ARM_MODE -eq 'busy-deadline'){throw [QualificationHttpFailure]::new(409)}
   $bodyObject=$Body|ConvertFrom-Json
   if($env:CERTOPS_ARM_MODE -in 'acme-busy','acme-poll-409'){
     if($bodyObject.commandId -cne 'RunShellScript' -or $bodyObject.parameters[0].value -cne 'acme-retention-stop' -or
       $bodyObject.parameters[1].value -cne 'unknown'){throw 'ACME cleanup identity changed'}
   }else{
     if($bodyObject.parameters.Count -ne 0){throw 'Windows parameters used command-line transport'}
     $envelopeMatch=[regex]::Match($bodyObject.script[0],"\`$certopsGuestEnvelope='([A-Za-z0-9+/=]+)'")
     if(-not $envelopeMatch.Success){throw 'Guest parameter envelope missing'}
     $envelope=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($envelopeMatch.Groups[1].Value))|ConvertFrom-Json
     $value=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($envelope.parameters[0].valueBase64))
     if($value -ne 'fixture-private-value'){throw 'Guest parameter changed'}
   }
   $poll=if($env:CERTOPS_ARM_MODE -eq 'foreign'){'https://attacker.invalid/steal'}else{"$base/progress?api-version=2024-07-01"}
   return [pscustomobject]@{StatusCode=202;Headers=@{'Azure-AsyncOperation'=$poll;Location="$base/result?api-version=2024-07-01"};Content=''}
 }
 $global:certopsPolls++
 if($env:CERTOPS_ARM_MODE -eq 'poll-late'){
   if($TimeoutSec -lt 1 -or $TimeoutSec -ge 20){throw 'Polling request timeout was not clipped'}
   [Threading.Thread]::Sleep(($TimeoutSec + 1) * 1000)
   return [pscustomobject]@{StatusCode=200;Headers=@{};Content='{"value":[{"message":"CERTOPS_STAGE=probe-passed"}]}'}
 }
 if($env:CERTOPS_ARM_MODE -eq 'poll-retry-deadline'){
   if($TimeoutSec -lt 1 -or $TimeoutSec -ge 12){throw 'Polling request timeout was not clipped'}
   if($TimeoutSec -ge 5){[Threading.Thread]::Sleep(($TimeoutSec - 3) * 1000)}
   throw [QualificationHttpFailure]::new(500)
 }
 if($env:CERTOPS_ARM_MODE -in 'poll-409','acme-poll-409'){throw [QualificationHttpFailure]::new(409)}
 if($env:CERTOPS_ARM_MODE -eq 'auth-retry'){
   if($global:certopsRequests.Count -eq 2){throw 'fixture-private-value'}
   if($global:certopsRequests.Count -eq 3){throw [QualificationHttpFailure]::new(401)}
 }
 if($env:CERTOPS_ARM_MODE -eq 'malformed'){return [pscustomobject]@{StatusCode=200;Headers=@{};Content='{fixture-private-value'}}
 if($env:CERTOPS_ARM_MODE -eq 'failed'){
   return [pscustomobject]@{StatusCode=200;Headers=@{};Content='{"status":"Failed","error":{"message":"fixture-private-value"}}'}
 }
 if($global:certopsPolls -eq 1){return [pscustomobject]@{StatusCode=200;Headers=@{};Content='{"status":"InProgress"}'}}
 if($global:certopsPolls -eq 2){return [pscustomobject]@{StatusCode=200;Headers=@{};Content='{"status":"Succeeded"}'}}
 [pscustomobject]@{StatusCode=200;Headers=@{};Content='{"value":[{"message":"CERTOPS_STAGE=probe-passed"}]}'}
}
$failed=$false
try {
 if($env:CERTOPS_ARM_MODE -eq 'other-action-409'){
   $result=Invoke-CertOpsArmOperation -SubscriptionId $subscription -Uri "$base/restart?api-version=2024-07-01" -Body '{}' -RefreshAuthentication {$global:certopsEpoch++}
 }else{
   $params=@{SubscriptionId=$subscription;ResourceGroup='tt-certops-123-1';Machine='domain-ca';Script='Write-Output fixture';Parameters=@('Secret=fixture-private-value','journal_phase=none');RefreshAuthentication={$global:certopsEpoch++}}
   if($env:CERTOPS_ARM_MODE -in 'acme-busy','acme-busy-once','busy-deadline','acme-poll-409'){
     $params.Machine='control-plane';$params.Script='printf fixture';$params.Parameters=@('operation=acme-retention-stop','id=unknown')
   }
   if($env:CERTOPS_ARM_MODE -eq 'acme-busy-once'){$params.MaxSubmissionAttempts=1}
   if($env:CERTOPS_ARM_MODE -eq 'busy-deadline'){$params.SubmissionDeadline=[DateTimeOffset]::UtcNow.AddSeconds(3)}
   if($env:CERTOPS_ARM_MODE -eq 'expired-deadline'){$params.SubmissionDeadline=[DateTimeOffset]::UtcNow.AddSeconds(-1)}
   if($env:CERTOPS_ARM_MODE -eq 'auth-past-deadline'){
     $params.SubmissionDeadline=[DateTimeOffset]::UtcNow.AddMilliseconds(500)
     $params.RefreshAuthentication={$global:certopsEpoch++;[Threading.Thread]::Sleep(1100)}
   }
   if($env:CERTOPS_ARM_MODE -in 'poll-late','poll-retry-deadline','poll-auth-late','poll-sleep-late','post-late'){
     # Guest preparation runs before the first POST. The window has to survive
     # that work; the lateness belongs to the request the mode is exercising.
     $observationSeconds=if($env:CERTOPS_ARM_MODE -eq 'poll-retry-deadline'){12}else{20}
     $global:certopsObservationDeadline=[DateTimeOffset]::UtcNow.AddSeconds($observationSeconds)
     $params.ObservationDeadline=$global:certopsObservationDeadline
     $params.PollSeconds=1
     if($env:CERTOPS_ARM_MODE -eq 'poll-auth-late'){
       $params.RefreshAuthentication={
         $global:certopsEpoch++
         if($global:certopsEpoch -eq 2){
           $waitMs=[int][Math]::Ceiling(($global:certopsObservationDeadline-[DateTimeOffset]::UtcNow).TotalMilliseconds)+750
           if($waitMs -lt 750){$waitMs=750}
           [Threading.Thread]::Sleep($waitMs)
         }
       }
     }
   }
   $result=Invoke-CertOpsVmRunCommand @params
 }
}catch{
 $failed=$true
 if($env:CERTOPS_ARM_MODE -eq 'success'){throw}
 if($_.Exception.Message.Contains('fixture-private-value')){throw 'Private error escaped'}
 if($env:CERTOPS_ARM_MODE -eq 'submission-busy-exhausted'){
   if($_.Exception.Data.Contains('CertOpsArmHttpStatus') -or $_.Exception.InnerException.Data['CertOpsArmHttpStatus'] -ne 409){throw 'Busy retry exhaustion must remain terminal while preserving its cause'}
 }
 if($env:CERTOPS_ARM_MODE -in 'submission-busy-exhausted','acme-busy-once','busy-deadline','expired-deadline','auth-past-deadline' -and
   -not $_.Exception.Data['CertOpsArmNotSubmitted']){throw 'Explicit rejection was not classified'}
 if($env:CERTOPS_ARM_MODE -in 'submission-timeout','submission-500','post-late','poll-late','poll-auth-late','poll-sleep-late','poll-retry-deadline' -and
   $_.Exception.Data['CertOpsArmNotSubmitted']){throw 'An uncertain or accepted submission was classified as rejected'}
}
if($env:CERTOPS_ARM_MODE -in 'success','auth-retry','submission-busy','acme-busy'){
 if($failed -or $result.value[0].message -ne 'CERTOPS_STAGE=probe-passed'){throw 'Fresh polling did not return guest receipt'}
 $expected=if($env:CERTOPS_ARM_MODE -in 'submission-busy','acme-busy'){'POST,POST,POST,GET,GET,GET'}else{'POST,GET,GET,GET'}
 if(($global:certopsRequests -join ',') -ne $expected){throw 'Unexpected submit/poll sequence'}
 if($global:certopsEpoch -ne $global:certopsRequests.Count){throw 'Credential was not refreshed at each boundary'}
}else{
 if(-not $failed){throw 'Unsafe operation passed'}
 $expectedPosts=if($env:CERTOPS_ARM_MODE -eq 'submission-busy-exhausted'){13}elseif($env:CERTOPS_ARM_MODE -in 'expired-deadline','auth-past-deadline'){0}else{1}
 if(@($global:certopsRequests|Where-Object {$_ -eq 'POST'}).Count -ne $expectedPosts){throw 'Unexpected guest submission count'}
 if($env:CERTOPS_ARM_MODE -eq 'submission-busy-exhausted' -and $global:certopsSleepSeconds -ne 285){throw 'Unexpected busy backoff duration'}
 if($env:CERTOPS_ARM_MODE -eq 'busy-deadline' -and $global:certopsSleepSeconds -ne 0){throw 'Busy retry exceeded the submission deadline'}
 if($env:CERTOPS_ARM_MODE -eq 'acme-busy-once' -and $global:certopsSleepSeconds -ne 0){throw 'Short cleanup reserve must not be spent on retries'}
 if($env:CERTOPS_ARM_MODE -eq 'foreign' -and $global:certopsRequests.Count -ne 1){throw 'Credential sent to foreign poll host'}
 if($env:CERTOPS_ARM_MODE -in 'poll-late','poll-retry-deadline' -and $global:certopsPolls -ne 1){throw 'Polling was retried beyond its deadline'}
 if($env:CERTOPS_ARM_MODE -in 'poll-auth-late','poll-sleep-late','post-late' -and $global:certopsPolls -ne 0){throw 'Polling started after its deadline'}
 if($env:CERTOPS_ARM_MODE -eq 'poll-auth-late' -and $global:certopsEpoch -lt 2){throw 'Poll authentication was not reached before the observation deadline'}
 if($env:CERTOPS_ARM_MODE -eq 'poll-sleep-late' -and $global:certopsSleepSeconds -le 0){throw 'Polling sleep was not reached before the observation deadline'}
}
Write-Output 'ARM_BOUNDARY_PROBE_PASSED'
`);
 const result=spawnSync("pwsh",["-NoProfile","-NonInteractive","-File",file],{encoding:"utf8",windowsHide:true,timeout:60000,env:{...process.env,CERTOPS_ARM_HELPER:path.resolve(__dirname,"../infra/certops-adcs/arm-operation.ps1"),CERTOPS_ARM_MODE:mode}});
 assert.equal(result.status,0,result.stdout+result.stderr);assert.match(result.stdout,/ARM_BOUNDARY_PROBE_PASSED/);assert.ok(!result.stdout.includes("fixture-private-value"));
}
test("long guest operations refresh authentication at every poll without replay",t=>run(t,"success"));
test("failed ARM polls withhold private error bodies and never resubmit",t=>run(t,"failed"));
test("foreign ARM polling URLs are rejected before sending credentials",t=>run(t,"foreign"));
test("malformed ARM responses cannot print private content or replay the action",t=>run(t,"malformed"));
test("read-only timeout/auth retries reacquire credentials without resubmitting",t=>run(t,"auth-retry"));
test("authentication rejection never replays a guest submission",t=>run(t,"submission-401"));
test("explicit Run Command busy rejections retry until the first accepted submission",t=>run(t,"submission-busy"));
test("ACME cleanup retries only rejected busy submissions before acceptance",t=>run(t,"acme-busy"));
test("short cleanup reserve attempts a busy stop only once",t=>run(t,"acme-busy-once"));
test("persistent busy rejections stop at the bounded limit",t=>run(t,"submission-busy-exhausted"));
test("busy cleanup stops retrying before its submission deadline",t=>run(t,"busy-deadline"));
test("expired cleanup deadline prevents submission",t=>run(t,"expired-deadline"));
test("authentication that outlives the deadline cannot submit cleanup",t=>run(t,"auth-past-deadline"));
test("a conflict during polling never resubmits an accepted action",t=>run(t,"poll-409"));
test("ACME cleanup polling conflict never resubmits the accepted stop",t=>run(t,"acme-poll-409"));
test("server failure never replays a guest submission",t=>run(t,"submission-500"));
test("uncertain network failure never replays a guest submission",t=>run(t,"submission-timeout"));
test("a different Azure action is not retried on conflict",t=>run(t,"other-action-409"));
test("late polling success is rejected without resubmitting the guest",t=>run(t,"poll-late"));
test("poll retries stop at the observation deadline",t=>run(t,"poll-retry-deadline"));
test("poll authentication past the deadline cannot issue a GET",t=>run(t,"poll-auth-late"));
test("a delayed polling sleep cannot issue a GET past the deadline",t=>run(t,"poll-sleep-late"));
test("late accepted submissions remain uncertain and are not replayed",t=>run(t,"post-late"));
