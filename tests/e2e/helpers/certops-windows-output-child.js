"use strict";
/* Qualification-only command-profile launcher for the installed Windows
 * journey. Emits synthetic secrets into real captured stdout/stderr, records
 * bounded emission/identity/exit facts, then delegates the real ACME executable.
 * The fixture redirects its home and config-home to an owned protected root.
 * It never supplies a fake certificate or result.
 * The parent owns the recipe/receipt directory and never uploads raw streams. */
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto"),{spawn,spawnSync}=require("node:child_process");
// Keep only fixed diagnostic codes. A partial marker may span two chunks.
// These hints never establish a successful ACME operation.
const acmeHints = [
 ["transport", /curl-errors\.html|Cannot connect to|Could not resolve host|Cannot make POST/],
 ["directory", /Cannot init API/],
 ["account-key", /Error creating account key|Account key creation error|Unknown key file format/],
 ["signature", /Sign failed|Sign request error|Signing error|badSignatureAlgorithm/],
 ["account", /Error registering account|Account registration error|Cannot find account id/],
 ["request", /Cannot read (?:subject|domain list|key length) from CSR|Error creating CSR/],
 ["order", /Error creating new order|Create new order with invalid status/],
 ["authorization", /Error getting authz|_authorizations_seg not found|Cannot get domain token/],
 ["dns-load", /Error loading file|API file is incorrect|Please add the TXT records/],
 ["dns-path", /dns_certops: CERTOPS_DNS_HOOK is unset/],
 ["dns-input", /certops-dns-hook: (?:CERTBOT_DOMAIN|CERTBOT_VALIDATION|no dnsProviders section|no zoneProviderMap entry)/],
 ["dns-client", /certops-dns-hook: (?:fatal error|unknown mode)/],
 ["dns-lock", /dns: timed out after \d+ ms waiting for lock/],
 ["dns-add", /Error adding TXT record/],
 ["dns-module", /MODULE_NOT_FOUND|Cannot find module/],
 ["dns-file", /ENOENT|no such file or directory/i],
 ["dns-permission", /EACCES|EPERM|access is denied|permission denied/i],
 ["dns-config-map", /no zoneProviderMap entry covers|zoneProviderMap maps|dnsProviders.*not configured/],
 ["dns-policy", /DNS_PROVIDER_DENIED|DNS_ZONE_DENIED|DNS_PROVIDER_NOT_ALLOWED|DNS_ZONE_NOT_ALLOWED/],
 ["dns-parse", /SyntaxError|Unexpected token|invalid JSON|JSON parse/i],
 ["dns-network", /ECONNREFUSED|ECONNRESET|ETIMEDOUT|fetch failed/],
 ["dns-provider-fetch", /"provider":"pebble-challtestsrv","detail":"(?:presentChallenge|cleanupChallenge) failed: fetch failed"/],
 ["dns-hook", /certops-dns-hook:|dns_certops:/],
 ["dns-config", /certops-dns-hook: tokentimer-agent:/],
 ["dns-local", /certops-dns-hook: (?:fetch failed|connect ECONNREFUSED)|pebble-challtestsrv (?:set|clear)-txt failed/],
 ["dns-runtime", /Cannot find module [^\r\n]{0,180}certops-dns-hook[.]js|certops-dns-hook: (?:EACCES|EPERM|ENOENT)/],
 ["shell", /command not found|No such file or directory|syntax error|Permission denied/],
];
function acmeErrorObserver() {
 let tail = "";
 const seen = new Set();
 return {
  observe(chunk) {
   const text = tail + chunk.toString("latin1");
   for (const [name, pattern] of acmeHints) if (pattern.test(text)) seen.add(name);
   tail = text.slice(-160);
  },
  codes() { return [...seen].sort(); },
 };
}
function knownHints(values) {
 return acmeHints.map(([name]) => name).filter(name => Array.isArray(values) && values.includes(name)).sort();
}
async function main(){
 const [recipePath,program,...args]=process.argv.slice(2);if(!recipePath||!program)throw new Error("Owned output recipe and real command required");
 const recipe=JSON.parse(fs.readFileSync(recipePath,"utf8"));if(!/^[a-f0-9]{32}$/.test(recipe.runId)||path.resolve(recipe.receiptDirectory)!==path.join(path.dirname(path.resolve(recipePath)),"native-output-receipts"))throw new Error("Invalid owned output fixture");
 let sid=null;
 if(process.platform==="win32"){
  const measured=spawnSync("powershell.exe",["-NoProfile","-NonInteractive","-Command","[Security.Principal.WindowsIdentity]::GetCurrent().User.Value"],{encoding:"utf8",timeout:15000,env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,PATH:process.env.PATH}});
  if(measured.error||measured.status!==0||!/^S-1-\d+(?:-\d+)+$/.test(measured.stdout.trim()))throw new Error("Native output identity measurement failed");sid=measured.stdout.trim();
 }
 const receipt={schemaVersion:1,runId:recipe.runId,pid:process.pid,parentPid:process.ppid,platform:process.platform,nativeSid:sid,stdoutEmitted:false,stderrEmitted:false,delegatedExit:null};
 const receiptPath=path.join(recipe.receiptDirectory,`${process.pid}-${crypto.randomUUID()}.json`);fs.writeFileSync(receiptPath,JSON.stringify(receipt),{flag:"wx",mode:0o600});
 const text=`Authorization: Bearer ${recipe.bearer}\npassword=${recipe.password}\n-----BEGIN PRIVATE KEY-----\n${recipe.pemPayload}\n-----END PRIVATE KEY-----\n`;
 const write=(stream,label)=>new Promise((resolve,reject)=>stream.write(text,error=>{if(error){reject(error);return;}receipt[label]=true;resolve();}));
 await Promise.all([write(process.stdout,"stdoutEmitted"),write(process.stderr,"stderrEmitted")]);fs.writeFileSync(receiptPath,JSON.stringify(receipt));
 if(recipe.acmeRoot!==undefined){
  if(!/^certops-acme-[a-f0-9]{16}$/.test(path.basename(recipe.acmeRoot))||/\s/.test(recipe.acmeRoot)||
    path.join(recipe.acmeRoot,"home")!==recipe.acmeHome)throw new Error("Invalid owned ACME working directory");
  const root=fs.lstatSync(recipe.acmeRoot,{bigint:true});
  if(!root.isDirectory()||root.isSymbolicLink()||`${root.dev}:${root.ino}`!==recipe.acmeRootIdentity)throw new Error("Changed owned ACME working directory");
  for(const flag of ["--home","--config-home"]){const positions=args.flatMap((value,index)=>value===flag?[index]:[]);if(positions.length!==1||positions[0]+1>=args.length)throw new Error("Invalid ACME working directory arguments");args[positions[0]+1]=recipe.acmeHome;}
  process.env.LE_CONFIG_HOME=recipe.acmeHome;
 }
 const observer=acmeErrorObserver();
 const child=spawn(program,args,{env:process.env,stdio:["inherit","inherit","pipe"],windowsHide:true});
 child.stderr.on("data",observer.observe);
 child.stderr.pipe(process.stderr,{end:false});
 const exit=await new Promise((resolve,reject)=>{child.once("error",reject);child.once("close",(code,signal)=>resolve({code,signal}));});
 if(exit.code!==0)receipt.acmeHints=observer.codes();
 receipt.delegatedExit=exit.code;receipt.delegatedSignal=exit.signal;fs.writeFileSync(receiptPath,JSON.stringify(receipt));
 if(exit.signal){process.exitCode=1;return;}process.exitCode=Number.isInteger(exit.code)?exit.code:1;
}
if(require.main===module)main().catch(()=>{process.stderr.write("Owned output qualification launcher failed\n");process.exitCode=1;});
module.exports={main,acmeErrorObserver,knownHints};
