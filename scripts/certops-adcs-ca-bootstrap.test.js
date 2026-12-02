"use strict";
// Execute the actual guest PowerShell bootstrap with native AD/servicing doubles.
// These are orchestration regressions; real domain setup remains a native gate.
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawnSync}=require("node:child_process");
function run(t,mode){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"adcs-ca-bootstrap-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const script=path.join(dir,"domain-ca.ps1"),wrapper=path.join(dir,"wrapper.ps1");
 fs.writeFileSync(script,fs.readFileSync(path.resolve(__dirname,"../infra/certops-adcs/domain-ca.ps1"),"utf8").replaceAll("C:\\ttqualification",dir.replaceAll("'","''")));
 fs.writeFileSync(wrapper,String.raw`
$ErrorActionPreference='Stop'
function ConvertTo-SecureString {param($String,[switch]$AsPlainText,[switch]$Force)$secret=[Security.SecureString]::new();foreach($c in $String.ToCharArray()){$secret.AppendChar($c)};$secret}
$global:stopped=$false;$global:removed=$false;$global:roleCalls=0;$global:received=$false
function Get-CimInstance {param($ClassName)[pscustomobject]@{Domain='lab.certops.test'}}
function Import-Module {param($Name)}
function Get-ADDomain {[pscustomobject]@{DomainSID=[pscustomobject]@{Value='fixture-sid'}}}
function Enable-PSRemoting {param([switch]$Force)}
function New-PSSessionOption {param($OpenTimeout,$OperationTimeout)if($OpenTimeout -ne 30000 -or $OperationTimeout -ne 60000){throw 'Missing bounded connection settings'};@{Fixture=$true}}
function Set-DnsServerForwarder {param($IPAddress)}
function New-ADUser {param($Name,$SamAccountName,$AccountPassword,$Enabled)}
function Add-ADGroupMember {param($Identity,$Members)}
function Get-ADPrincipalGroupMembership {param($Identity)@{SID=@{Value='fixture-sid-512'}},@{SID=@{Value='fixture-sid-519'}}}
function Test-Path {param($Path)if($Path -like 'HKLM:*'){return $false};Microsoft.PowerShell.Management\Test-Path $Path}
function Install-WindowsFeature {param($Name,[switch]$IncludeManagementTools)$global:roleCalls++;if($env:CA_MODE -eq 'role-failure'){throw 'fixture-sensitive-password'};[pscustomobject]@{Success=$true;RestartNeeded='No'}}
function Install-AdcsCertificationAuthority {param($CAType,$CACommonName,$CryptoProviderName,$KeyLength,$HashAlgorithmName,$ValidityPeriod,$ValidityPeriodUnits,[switch]$Force)}
function Get-Service {param($Name)[pscustomobject]@{Status='Running'}}
$global:auditSteps=@()
function auditpol.exe {
 if(($args -join ' ') -cne '/set /subcategory:{0CCE9221-69AE-11D9-BED3-505054503030} /success:enable /failure:enable'){throw 'Unexpected audit policy'}
 $global:LASTEXITCODE=0;$global:auditSteps+='policy'
}
function certutil.exe {
 if(($args -join ' ') -cne '-setreg CA\AuditFilter 127'){throw 'Unexpected CA audit filter'}
 $global:LASTEXITCODE=0;$global:auditSteps+='filter'
}
function Restart-Service {param($Name,$ErrorAction)if($Name -cne 'CertSvc'){throw 'Unexpected service'};$global:auditSteps+='restart'}
function Get-ItemPropertyValue {
 param($LiteralPath,$Name)
 if($Name -ceq 'Active'){return 'TTQualificationRoot'}
 if($Name -ceq 'AuditFilter'){return 127}
 throw 'Unexpected registry read'
}
function Invoke-Command {
 param($ComputerName,$Credential,$SessionOption,[switch]$AsJob,$ArgumentList,$ScriptBlock)
 if(-not $AsJob -or $ComputerName -ne 'localhost' -or $Credential.UserName -ne 'TTQUAL\ttqualification'){throw 'Unbound remoting invocation'}
 $global:capturedError=$null;$global:jobOutput=@()
 if($env:CA_MODE -ne 'timeout'){try{$global:jobOutput=@(& $ScriptBlock @ArgumentList)}catch{$global:capturedError=$_}}
 [pscustomobject]@{State=$(if($env:CA_MODE -eq 'timeout'){'Running'}elseif($global:capturedError){'Failed'}else{'Completed'})}
}
function Start-Job {param($ScriptBlock,$ArgumentList)$global:preflightError=$null;try{& $ScriptBlock @ArgumentList|Out-Null}catch{$global:preflightError=$_};[pscustomobject]@{State='Completed';Preflight=$true}}
function Wait-Job {param($Job,$Timeout)if($Timeout -lt 1 -or $Timeout -gt 600){throw 'Invalid remaining execution deadline'};if($Job.Preflight -or $env:CA_MODE -ne 'timeout'){$Job}}
function Receive-Job {param($Job,$ErrorAction)if($Job.Preflight){if($global:preflightError){throw $global:preflightError};return};$global:received=$true;if($global:capturedError){throw $global:capturedError};$global:jobOutput}
function Stop-Job {param($Job,$ErrorAction)$global:stopped=$true;$Job.State='Stopped'}
function Remove-Job {param($Job,[switch]$Force,$ErrorAction)$global:removed=$true}
$failed=$false
try{& $env:CA_SCRIPT -DomainPassword 'fixture-sensitive-password' -BootstrapWorker -StoreAudit ([int]($env:CA_MODE -eq 'store-audit'))}catch{$failed=$true;Write-Output ($_.Exception.Message.Replace('fixture-sensitive-password','[redacted]'));if($_.Exception.Message -match 'fixture-sensitive-password'){throw 'Private error escaped'}}
$receipt=Get-Content (Join-Path (Split-Path $env:CA_SCRIPT) 'domain-ca-stage.json') -Raw|ConvertFrom-Json
if(-not $global:removed){throw 'Owned remoting job was retained'}
if($env:CA_MODE -in @('success','store-audit')){
 if($failed -or $receipt.status -ne 'completed' -or $receipt.stage -ne 'service-check' -or $global:roleCalls -ne 1 -or -not $global:received){throw 'Normal CA path failed'}
 if(($global:auditSteps -join ',') -cne $(if($env:CA_MODE -eq 'store-audit'){'policy,filter,restart'}else{''})){throw 'Unexpected audit setup sequence'}
}elseif($env:CA_MODE -eq 'timeout'){
 if(-not $failed -or $receipt.status -ne 'failed' -or $receipt.timedOut -ne $true -or $receipt.stage -ne 'remoting-setup' -or -not $global:stopped -or $global:received -or $global:roleCalls -ne 0){throw 'Timeout failed to contain stalled job'}
}else{
 if(-not $failed -or $receipt.status -ne 'failed' -or $receipt.stage -ne 'role-install' -or $global:roleCalls -ne 1){throw 'Role failure was not classified without a retry'}
}
Write-Output ('CA_FIXTURE_OK='+$env:CA_MODE)
`);
 return spawnSync(process.platform==="win32"?"powershell.exe":"pwsh",["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",wrapper],{encoding:"utf8",windowsHide:true,timeout:20000,env:{...process.env,CA_MODE:mode,CA_SCRIPT:script}});
}
for(const mode of ["success","store-audit","timeout","role-failure"])test(`CA bootstrap ${mode} executes once with bounded sanitized diagnosis`,t=>{const result=run(t,mode);assert.equal(result.status,0,result.stderr+result.stdout);assert.match(result.stdout,new RegExp(`CA_FIXTURE_OK=${mode}`));assert.doesNotMatch(result.stdout+result.stderr,/fixture-sensitive-password/);});


test("real provisioner forwards only bounded CA phases and gives only CA setup a 900s outer deadline",t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"adcs-ca-stage-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const wrapper=path.join(dir,"stage.ps1");
 fs.writeFileSync(wrapper,String.raw`
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($env:CA_PROVISION,[ref]$null,[ref]$null)
$definition=$ast.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Stage'},$true)
. ([scriptblock]::Create($definition.Extent.Text))
function Refresh-LabAuthentication {}
function Invoke-CertOpsVmRunCommand {
 param($SubscriptionId,$ResourceGroup,$Machine,$Script,$Parameters,$TimeoutSeconds,$RefreshAuthentication)
 if($TimeoutSeconds -ne [int]$env:CA_EXPECT_TIMEOUT){throw 'Wrong outer bootstrap timeout'}
 [pscustomobject]@{value=@([pscustomobject]@{message=$env:CA_RESPONSE})}
}
$ResourceGroup='tt-certops-123-1';$receipts=[Collections.Generic.List[string]]::new();$publicStageData=@{}
Invoke-Stage domain-ca $env:CA_STAGE_SCRIPT 'CERTOPS_STAGE=enterprise-ca-service-running'
`);
 const invoke=(leaf,response)=>spawnSync(process.platform==="win32"?"powershell.exe":"pwsh",["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",wrapper],{encoding:"utf8",windowsHide:true,timeout:10000,env:{...process.env,CA_PROVISION:path.resolve(__dirname,"../infra/certops-adcs/provision-lab.ps1"),CA_STAGE_SCRIPT:path.resolve(__dirname,"../infra/certops-adcs",leaf),CA_EXPECT_TIMEOUT:leaf==="domain-ca.ps1"?"900":"3600",CA_RESPONSE:response}});
 for(const phase of ["membership","directory-ready"]){const bounded=invoke("domain-ca.ps1",`CERTOPS_CA_FAILED_STAGE=${phase}\n`);assert.notEqual(bounded.status,0);assert.match(bounded.stdout,new RegExp(`CERTOPS_CA_FAILED_STAGE=${phase}`));assert.doesNotMatch(bounded.stdout+bounded.stderr,/Wrong outer/);}
 const failed=invoke("domain-ca.ps1","private-credential-needle\nCERTOPS_CA_FAILED_STAGE=role-install\n");
 assert.notEqual(failed.status,0);assert.match(failed.stdout,/CERTOPS_CA_FAILED_STAGE=role-install/);assert.doesNotMatch(failed.stdout+failed.stderr,/private-credential-needle|Wrong outer/);
 for(const phase of ["private-credential-needle","role-install private-credential-needle","role-install\\nprivate-credential-needle"]){const bad=invoke("domain-ca.ps1",`CERTOPS_CA_FAILED_STAGE=${phase}`);assert.notEqual(bad.status,0);assert.doesNotMatch(bad.stdout+bad.stderr,/private-credential-needle|CERTOPS_CA_FAILED_STAGE=/);}
 const ordinary=invoke("templates.ps1","CERTOPS_STAGE=enterprise-ca-service-running");assert.equal(ordinary.status,0,ordinary.stderr);
});

test("a real local job stalled in directory readiness is stopped before its one-second deadline escapes",t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"adcs-ca-real-deadline-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const wrapper=path.join(dir,"probe.ps1");
 fs.writeFileSync(wrapper,String.raw`
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($env:CA_PRODUCTION,[ref]$null,[ref]$null)
$d=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CaBoundedLocalJob'},$true)
. ([scriptblock]::Create($d.Extent.Text))
$before=@(Get-Job).Count;$clock=[Diagnostics.Stopwatch]::StartNew();$timedOut=$false
try{Invoke-CaBoundedLocalJob -ScriptBlock {function Get-ADDomain {Start-Sleep -Seconds 60};Get-ADDomain} -Arguments @() -TimeoutSeconds 1}catch [TimeoutException]{$timedOut=$true}
if(-not $timedOut -or $clock.Elapsed.TotalSeconds -gt 20 -or @(Get-Job).Count -ne $before){throw 'Directory readiness escaped its deadline or left a job'}
$normal=@(Invoke-CaBoundedLocalJob -ScriptBlock {'READY'} -Arguments @() -TimeoutSeconds 10)
if($normal.Count -ne 1 -or $normal[0] -cne 'READY' -or @(Get-Job).Count -ne $before){throw 'Normal preflight behavior changed'}
$failed=$false
try{Invoke-CaBoundedLocalJob -ScriptBlock {throw 'Expected fixture preflight failure'} -Arguments @() -TimeoutSeconds 10}catch{$failed=$true}
if(-not $failed -or @(Get-Job).Count -ne $before){throw 'Failed preflight was accepted or retained'}
Write-Output 'ACTUAL_PREFLIGHT_DEADLINE_PASSED'
`);
 const production=path.resolve(__dirname,"../infra/certops-adcs/domain-ca.ps1");
 const source=fs.readFileSync(production,"utf8");assert.match(source,/Invoke-CaBoundedLocalJob -ScriptBlock \$prepare/);assert.ok(source.indexOf("stage='membership'")<source.indexOf("if((Get-CimInstance"));
 const result=spawnSync(process.platform==="win32"?"powershell.exe":"pwsh",["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",wrapper],{encoding:"utf8",windowsHide:true,timeout:45000,env:{...process.env,CA_PRODUCTION:production}});
 assert.equal(result.status,0,result.stdout+result.stderr);assert.match(result.stdout,/ACTUAL_PREFLIGHT_DEADLINE_PASSED/);
});

test("CA process watchdog bounds a stalled worker independently of PowerShell jobs",t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"adcs-ca-process-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const wrapper=path.join(dir,"probe.ps1"),child=path.join(dir,"worker-é.ps1");
 fs.writeFileSync(child,"param($DomainPassword,$HierarchyRole,$StageTimeoutSeconds,[switch]$BootstrapWorker)\nStart-Sleep -Seconds 60");
 fs.writeFileSync(wrapper,String.raw`
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($env:CA_PRODUCTION,[ref]$null,[ref]$null)
$d=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CaBootstrapProcess'},$true)
# Reproduce hosted Windows: the writer emits UTF-8 BOM while Console.In in
# the fresh worker uses an OEM code page. A binary stream reader must detect it.
$definition=$d.Extent.Text
if($env:OS -eq 'Windows_NT'){
 [Console]::InputEncoding=[Text.UTF8Encoding]::new($true)
 $definition=$definition.Replace('$ErrorActionPreference="Stop"; $phase=', '[Console]::InputEncoding=[Text.Encoding]::GetEncoding(437); $ErrorActionPreference="Stop"; $phase=')
 $definition=$definition.Replace('$process.StandardInput.Close()', @'
$process.StandardInput.Close()
if($script:captureCaDescendant){
 $captureClock=[Diagnostics.Stopwatch]::StartNew()
 while(-not(Test-Path ($env:CA_CHILD+'.pid'))){
  if($captureClock.Elapsed.TotalSeconds -gt 5){throw 'Owned descendant capture deadline exceeded'}
  Start-Sleep -Milliseconds 10
 }
 $script:caDescendant=Get-Process -Id ([int](Get-Content ($env:CA_CHILD+'.pid'))) -ErrorAction Stop
 $null=$script:caDescendant.Handle
 if(-not $ownedJob.Contains($script:caDescendant.Handle)){throw 'Descendant escaped owned job before release'}
 Set-Content -LiteralPath ($env:CA_CHILD+'.release') -Value 'ready'
}
'@)
}
. ([scriptblock]::Create($definition))
$clock=[Diagnostics.Stopwatch]::StartNew();$failed=$false
try{Invoke-CaBootstrapProcess -Script $env:CA_CHILD -Password 'private-fixture-password' -Role root -Seconds 1 -GraceSeconds 0}catch [TimeoutException]{$failed=$true}
if(-not $failed -or $clock.Elapsed.TotalSeconds -gt 10){throw 'Worker escaped process deadline'}
Set-Content -LiteralPath $env:CA_CHILD -Value @'
param($DomainPassword,$HierarchyRole,$StageTimeoutSeconds,[switch]$BootstrapWorker)
if($DomainPassword -cne 'private-fixture-password' -or -not $BootstrapWorker){throw 'Worker input missing'}
Write-Output 'private-fixture-password'
Write-Output 'CERTOPS_STAGE=enterprise-ca-service-running'
'@
$receipt=@(Invoke-CaBootstrapProcess -Script $env:CA_CHILD -Password 'private-fixture-password' -Role root -Seconds 10 -GraceSeconds 0)
if($receipt.Count -ne 1 -or $receipt[0] -cne 'CERTOPS_STAGE=enterprise-ca-service-running'){throw 'Worker receipt was lost or private output escaped'}
if($env:OS -eq 'Windows_NT'){
 Set-Content -LiteralPath $env:CA_CHILD -Value @'
param($DomainPassword,$HierarchyRole,$StageTimeoutSeconds,[switch]$BootstrapWorker)
$descendant=Start-Process powershell.exe -ArgumentList '-NoProfile -NonInteractive -Command Start-Sleep -Seconds 60' -NoNewWindow -PassThru
$pidReceipt=$env:CA_CHILD+'.pid'
[IO.File]::WriteAllText(($pidReceipt+'.tmp'),[string]$descendant.Id,[Text.UTF8Encoding]::new($false))
[IO.File]::Move(($pidReceipt+'.tmp'),$pidReceipt)
while(-not(Test-Path ($env:CA_CHILD+'.release'))){Start-Sleep -Milliseconds 10}
Write-Output 'CERTOPS_STAGE=enterprise-ca-service-running'
'@
 $clock.Restart()
 $script:captureCaDescendant=$true
 try{
  $receipt=@(Invoke-CaBootstrapProcess -Script $env:CA_CHILD -Password 'private-fixture-password' -Role root -Seconds 3 -GraceSeconds 0)
  # Termination is asynchronous; wait on the captured owned handle, within the total bound.
  if(-not $script:caDescendant.WaitForExit(2000)){throw 'Descendant survived owned cleanup'}
  if($clock.Elapsed.TotalSeconds -gt 6){throw 'Descendant output exceeded its deadline'}
 }finally{if($script:caDescendant){$script:caDescendant.Dispose()}}
 if($receipt.Count -ne 1 -or $receipt[0] -cne 'CERTOPS_STAGE=enterprise-ca-service-running'){throw 'Descendant cleanup changed the success receipt'}
 $script:captureCaDescendant=$false
}
Set-Content -LiteralPath $env:CA_CHILD -Value @'
param($DomainPassword,$HierarchyRole,$StageTimeoutSeconds,[switch]$BootstrapWorker)
throw 'private-fixture-password'
'@
$failed=$false
try{Invoke-CaBootstrapProcess -Script $env:CA_CHILD -Password 'private-fixture-password' -Role root -Seconds 3 -GraceSeconds 0}catch{
 if($_.Exception.Message -notmatch '^Owned CA bootstrap process failed: worker:' -or $_.Exception.Message.Contains('private-fixture-password')){throw 'Worker failure was not bounded'}
 $failed=$true
}
if(-not $failed){throw 'Failed CA worker was accepted'}
Write-Output 'PROCESS_DEADLINE_PASSED'
`);
 const env={...process.env,CA_PRODUCTION:path.resolve(__dirname,'../infra/certops-adcs/domain-ca.ps1'),CA_CHILD:child};delete env.PSModulePath;
 const result=spawnSync(process.platform==='win32'?'powershell.exe':'pwsh',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',wrapper],{encoding:'utf8',timeout:15000,env});
 assert.equal(result.status,0,result.stdout+result.stderr);assert.match(result.stdout,/PROCESS_DEADLINE_PASSED/);assert.doesNotMatch(result.stdout+result.stderr,/private-fixture-password/);
});
