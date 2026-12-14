"use strict";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const path=require("node:path");
const {spawnSync}=require("node:child_process");
function invoke(t,mode) {
  const root=path.resolve(".build","ca-export-reader-test");fs.mkdirSync(root,{recursive:true});
  const dir=fs.mkdtempSync(path.join(root,"case-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const source=fs.readFileSync(path.resolve("infra/certops-adcs/owned-ca-request-export.ps1"),"utf8")
    .replaceAll("[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)","$null=$view");
  const script=path.join(dir,"reader.ps1"), wrapper=path.join(dir,"wrapper.ps1");fs.writeFileSync(script,source);
  fs.writeFileSync(wrapper,String.raw`
param([string]$Reader,[string]$Mode)
$ErrorActionPreference='Stop';$env:COMPUTERNAME='tt-ca';$env:CERTOPS_ADCS_OFFICER_PASSWORD='fixture-only'
function Get-CimInstance {param($ClassName) @{Domain='lab.certops.test'}}
function Get-ItemProperty {param($LiteralPath,$Name) @{Active='TTQualificationRoot'}}
function Invoke-Command {param($ComputerName,$Credential,$ArgumentList,$ScriptBlock) & $ScriptBlock @ArgumentList}
$global:fixtureRows=@(
  ,@(1,'other.example.test','someone',9,[Convert]::ToBase64String([byte[]](1..100)),$null)
  ,@(3,'certops-adcs-0123456789abcdef-store.example.test','TTQUAL\tt-agent$',20,[Convert]::ToBase64String([byte[]](2..101)),[Convert]::ToBase64String([byte[]](3..102)))
)
if($Mode -eq 'missing-csr'){$global:fixtureRows[0][4]=''}
if($Mode -eq 'duplicate-id'){$global:fixtureRows[1][0]=1}
function New-Object {
 param([string]$ComObject)
 if($ComObject -ne 'CertificateAuthority.View'){throw 'Unexpected COM fixture'}
 $view=[pscustomobject]@{}
 $view|Add-Member ScriptMethod OpenConnection {param($x)}
 $view|Add-Member ScriptMethod SetResultColumnCount {param($x)}
 $view|Add-Member ScriptMethod SetResultColumn {param($x)}
 $view|Add-Member ScriptMethod GetColumnIndex {param($a,$b) if($b -eq 'Request.Disposition' -or $b -eq 'Disposition'){return 3};return 1}
 $view|Add-Member ScriptMethod SetRestriction {throw 'Export must enumerate every CA row'}
 $view|Add-Member ScriptMethod OpenView {
   $rows=[pscustomobject]@{i=-1}
   $rows|Add-Member ScriptMethod Next {$this.i++; if($this.i -ge $global:fixtureRows.Count){return -1};return $this.i}
   $rows|Add-Member ScriptMethod EnumCertViewColumn {
     $columns=[pscustomobject]@{i=-1; values=$global:fixtureRows[$this.i]}
     $columns|Add-Member ScriptMethod Next {$this.i++;if($this.i -ge $this.values.Count){return -1};return $this.i}
     $columns|Add-Member ScriptMethod GetValue {param($mode) if($this.i -in @(4,5) -and $mode -ne 1){throw 'Expected CV_OUT_BASE64'};return $this.values[$this.i]}
     return $columns
   }
   return $rows
 }
 return $view
}
try {& $Reader -CommonName 'certops-adcs-0123456789abcdef-store.example.test'}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 2}
`);
  const shell=process.platform==="win32"?"powershell.exe":"pwsh";
  const env={...process.env};if(process.platform==="win32")for(const key of Object.keys(env))if(key.toLowerCase()==="psmodulepath")delete env[key];
  return spawnSync(shell,["-NoProfile","-NonInteractive","-File",wrapper,"-Reader",script,"-Mode",mode],{encoding:"utf8",windowsHide:true,timeout:30000,env});
}
test("CertView export enumerates every row and hashes original public fields",t=>{
  const r=invoke(t,"ok");assert.equal(r.status,0,r.stderr||r.error?.message);const v=JSON.parse(r.stdout);
  assert.equal(v.rowCount,2);assert.deepEqual(v.rows.map(x=>x.requestId).sort((a,b)=>a-b),[1,3]);
  for(const row of v.rows){assert.match(row.csrSha256,/^[a-f0-9]{64}$/);assert.ok(!("commonName" in row));}
  assert.match(v.rows.find(x=>x.requestId===3).certificateSha256,/^[a-f0-9]{64}$/);assert.equal(v.rows.find(x=>x.requestId===1).certificateSha256,null);
});
for(const mode of ["missing-csr","duplicate-id"]) test(`CertView export rejects ${mode}`,t=>{
  const r=invoke(t,mode);assert.equal(r.status,2,r.stderr||r.error?.message);assert.equal(r.stdout.trim(),"");assert.match(r.stderr,mode==="missing-csr"?/Original public request unavailable/:/Invalid or duplicate CA RequestId/);
});
