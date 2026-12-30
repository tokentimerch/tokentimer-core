/**
 * Regression coverage for the production ACME runner's output bounds and owned-tree abort.
 * Native child-process cases measure real termination; platform-specific cases keep
 * their declared prerequisites. These checks do not stand in for the full ACME journey. */
"use strict";
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path"),os=require("node:os"),cp=require("node:child_process");
const {execWithoutShell}=require("./command");
const {createAcmeAdapter,resolveAcmeStatePaths}=require("./index");
const {buildMinimalSubprocessEnv}=require("../exec-env");
// File existence signals readiness. Publish only after the entire public PID
// receipt is written, so a concurrent reader cannot observe an empty file.
function publishReceipt(file, text){
 const fs=require("node:fs"),pending=file+".pending";
 fs.writeFileSync(pending,text);
 fs.renameSync(pending,file);
}
const receiptPublisher=`const publishReceipt=${publishReceipt.toString()};`;
// Exercise the shipped allowlist, including Windows profile/temp variables.
// Omitting them creates a different host than the production ACME adapter.
// Windows starts PowerShell and compiles the Job Object wrapper before the
// fixture child can report readiness. Hosted runners need a cold-start budget;
// the command deadline and actual process-tree termination assertions stay active.
const windows=process.platform==="win32";
const commandBudget=windows?20000:5000,readyBudget=windows?30000:8000;
const testBudget=windows?45000:15000;
async function boundedDrain(running, proof){
 let finished=false;running.then(()=>{finished=true;});await Promise.resolve();
 if(!finished&&proof){for(const pid of [proof.child,proof.parent])try{process.kill(pid,"SIGKILL");}catch(error){if(error.code!=="ESRCH")throw error;}}
 let timer;try{await Promise.race([running,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("Owned test command did not drain")),5000);})]);}finally{clearTimeout(timer);}
}
async function until(check){const deadline=Date.now()+readyBudget;while(Date.now()<deadline){if(check())return;await new Promise(resolve=>setTimeout(resolve,20));}throw new Error("Owned ACME command termination deadline exceeded");}
test("aborted ACME execution never invokes an external command",async()=>{const ac=new AbortController();ac.abort();let called=false;const result=await execWithoutShell(()=>{called=true;},["never"],1000,{},ac.signal);assert.equal(called,false);assert.ok(result.execError);assert.equal(result.neverStarted,true);});

test("only a client that certainly did not run is reported as never started",{timeout:testBudget*2},async(t)=>{
 const run=argv=>execWithoutShell(cp.execFile,argv,commandBudget,buildMinimalSubprocessEnv());
 const missing=await run([path.join(os.tmpdir(),"certops-no-such-client.exe")]);assert.equal(missing.neverStarted,true,missing.stderr);
 const silent=await run([process.execPath,"-e","process.exitCode=1"]);assert.deepEqual([silent.exitCode,silent.stderr,silent.neverStarted],[1,"",false]);
 // The Windows wrapper reports its own failures. It starts the client in its last stage.
 const {EventEmitter}=require("node:events");let child;
 t.mock.method(process,"kill",()=>{});t.mock.method(cp,"spawn",()=>child);
 for(const stage of ["read-request","load-utility","parse-request","compile-owner","execute-client"]){
  child=Object.assign(new EventEmitter(),{pid:12345,stdout:new EventEmitter(),stderr:new EventEmitter(),stdin:Object.assign(new EventEmitter(),{end(){}})});
  const running=run(["client"]);
  child.stderr.emit("data",Buffer.from(`Owned ACME command wrapper failed at ${stage} (code -2146233087)\r\n`));child.emit("close",1);
  assert.equal((await running).neverStarted,windows&&stage!=="execute-client",stage);
 }
});

test("native command uses the production environment without inherited agent secrets",{timeout:testBudget},async()=>{
 const env=buildMinimalSubprocessEnv({...process.env,TOKENTIMER_AGENT_BOOTSTRAP_TOKEN:"private-bootstrap-needle",UNRELATED_SECRET:"private-unrelated-needle"});
 const script="process.stdout.write(JSON.stringify({bootstrap:process.env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN||null,unrelated:process.env.UNRELATED_SECRET||null,profile:process.env.USERPROFILE||null,temp:process.env.TEMP||null}))";
 const result=await execWithoutShell(cp.execFile,[process.execPath,"-e",script],commandBudget,env);
 assert.equal(result.exitCode,0,result.stderr);assert.deepEqual(JSON.parse(result.stdout),{bootstrap:null,unrelated:null,profile:env.USERPROFILE||null,temp:env.TEMP||null});assert.doesNotMatch(result.stdout+result.stderr,/private-bootstrap-needle|private-unrelated-needle/);
});
test("real ACME command cancellation terminates its owned child process tree",{timeout:testBudget},async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-abort-")),receipt=path.join(directory,"processes.json"),ac=new AbortController();let proof;
 const script=receiptPublisher+"const cp=require('child_process');const child=cp.spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});publishReceipt(process.argv[1],JSON.stringify({parent:process.pid,child:child.pid}));setInterval(()=>{},1000);";
 const running=execWithoutShell(cp.execFile,[process.execPath,"-e",script,receipt],windows?commandBudget:10000,buildMinimalSubprocessEnv(),ac.signal);
 try{await until(()=>fs.existsSync(receipt));proof=JSON.parse(fs.readFileSync(receipt));process.kill(proof.parent,0);process.kill(proof.child,0);ac.abort(new Error("Real qualification lease loss"));const result=await running;assert.ok(result.execError);for(const pid of [proof.parent,proof.child])await until(()=>{try{process.kill(pid,0);return false;}catch(error){if(error.code==="ESRCH")return true;throw error;}});}
 finally{ac.abort();await boundedDrain(running,proof);fs.rmSync(directory,{recursive:true});}
});

for(const mode of ["abort","timeout"])test(`owned command ${mode} drains a leader that exits before its TERM-resistant child holding stdout`,{timeout:testBudget},async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-drain-")),receipt=path.join(directory,"ready.json"),ac=new AbortController();let proof;
 const stubborn=receiptPublisher+"process.on('SIGTERM',()=>{});publishReceipt(process.argv[1],JSON.stringify({parent:process.ppid,child:process.pid}));setInterval(()=>{},1000);";
 const leader="process.on('SIGTERM',()=>process.exit(0));require('child_process').spawn(process.execPath,['-e',process.argv[1],process.argv[2]],{stdio:['ignore','inherit','inherit']});setInterval(()=>{},1000);";
 const began=Date.now(),running=execWithoutShell(cp.execFile,[process.execPath,"-e",leader,stubborn,receipt],mode==="timeout"?(windows?commandBudget:1200):(windows?commandBudget:10000),buildMinimalSubprocessEnv(),ac.signal);
 try{await until(()=>fs.existsSync(receipt));proof=JSON.parse(fs.readFileSync(receipt));if(mode==="abort")ac.abort();const result=await running;assert.ok(result.execError,"Cancellation or timeout cannot become success when the leader exits zero");assert.match(result.execError.message,mode==="timeout"?/timed out/:/cancelled/);assert.equal(result.neverStarted,false);assert.ok(Date.now()-began<(windows?35000:7000),"Whole tree drain must remain bounded");for(const pid of [proof.parent,proof.child])await until(()=>{try{process.kill(pid,0);return false;}catch(error){if(error.code==="ESRCH")return true;throw error;}});}
 finally{ac.abort();await running;fs.rmSync(directory,{recursive:true});}
});

for(const code of [0,17])test(`native command preserves bounded stdout stderr and actual exit ${code}`,{timeout:testBudget},async()=>{
 const result=await execWithoutShell(cp.execFile,[process.execPath,"-e",`process.stdout.write('public-output');process.stderr.write('public-diagnostic');process.exitCode=${code};`],commandBudget,buildMinimalSubprocessEnv());assert.equal(result.exitCode,code,`Native fixture failed: ${result.execError?.message}; ${result.stderr}`);assert.equal(String(result.stdout),"public-output");assert.equal(String(result.stderr),"public-diagnostic");assert.equal(Boolean(result.execError),code!==0);
});
// skip-reason: platform - Windows reports an exit code, not the signal that ended a process
test("a POSIX client killed from outside explains itself, unlike one the agent stopped",{skip:windows,timeout:testBudget},async(t)=>{
 const killed=await execWithoutShell(cp.execFile,[process.execPath,"-e","process.stderr.write('partial',()=>process.kill(process.pid,'SIGKILL'));setInterval(()=>{},1000)"],commandBudget,buildMinimalSubprocessEnv());
 assert.equal(killed.exitCode,null);assert.match(killed.stderr,/^the command was killed \(SIGKILL\) .*memory limit.*\npartial$/);
 const stopped=await execWithoutShell(cp.execFile,[process.execPath,"-e","process.on('SIGTERM',()=>{});setInterval(()=>{},1000)"],400,buildMinimalSubprocessEnv());
 assert.match(stopped.execError.message,/timed out/);assert.equal(stopped.stderr,"");
 for(const cause of ["timeout","lease","output"])await t.test("cannot stop the client after "+cause,async(t)=>{
   const {EventEmitter}=require("node:events"),ac=new AbortController();
   const child=Object.assign(new EventEmitter(),{pid:12345,stdout:new EventEmitter(),stderr:new EventEmitter()});
   t.mock.method(cp,"spawn",()=>child);
   t.mock.method(process,"kill",()=>{throw Object.assign(new Error("private-argument-needle"),{code:"EPERM"});});
   const running=execWithoutShell(cp.execFile,["test-client","private-argument-needle"],cause==="timeout"?20:5000,{},ac.signal);
   child.stdout.emit("data",Buffer.from("starting"));
   child.stderr.emit("data",Buffer.from("partial"));
   if(cause==="lease")ac.abort();
   if(cause==="output")child.stdout.emit("data",Buffer.alloc(10*1024*1024));
   const result=await running;
   assert.equal(result.exitCode,null);
   assert.equal(result.stdout,"starting");
   assert.match(result.stderr,{timeout:/timed out/,lease:/lease cancelled/,output:/exceeded its bound/}[cause]);
   assert.match(result.stderr,/could not stop.*may still be running/);
   assert.match(result.stderr,/partial$/);
   assert.doesNotMatch(result.stderr,/private-argument-needle|Access denied starting/);
   assert.ok(Buffer.byteLength(result.stdout)+Buffer.byteLength(result.stderr)<=10*1024*1024);
 });
});
test("native excessive-output command fails bounded and terminates its actual process",{timeout:testBudget},async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-output-")),receipt=path.join(directory,"pid"),ac=new AbortController();let proof;
 const script=receiptPublisher+"publishReceipt(process.argv[1],String(process.pid));const chunk=Buffer.alloc(65536,65);setInterval(()=>{for(let i=0;i<8;i++)process.stdout.write(chunk);},1);";
 const running=execWithoutShell(cp.execFile,[process.execPath,"-e",script,receipt],commandBudget,buildMinimalSubprocessEnv(),ac.signal);
 try{await until(()=>fs.existsSync(receipt));const pid=Number(fs.readFileSync(receipt,"utf8"));proof={parent:pid,child:pid};const result=await running;assert.ok(result.execError);assert.match(result.execError.message,/output exceeded its bound/);assert.ok(Buffer.byteLength(result.stdout)+Buffer.byteLength(result.stderr)<=10*1024*1024);await until(()=>{try{process.kill(pid,0);return false;}catch(error){if(error.code==="ESRCH")return true;throw error;}});}
 finally{ac.abort();await boundedDrain(running,proof);fs.rmSync(directory,{recursive:true});}
});

for (const mode of ["abort", "timeout"]) test('exited launcher cannot orphan an inherited-pipe child before '+mode, {timeout:testBudget}, async () => {
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-orphan-")),receipt=path.join(directory,"ready.json"),ac=new AbortController();let proof;
  const descendant="process.on('SIGTERM',()=>{});process.send('ready');setInterval(()=>{},1000);";
  const launcher=receiptPublisher+"const cp=require('child_process');const child=cp.spawn(process.execPath,['-e',process.argv[1]],{stdio:['ignore','inherit','inherit','ipc']});child.once('message',()=>{publishReceipt(process.argv[2],JSON.stringify({parent:process.pid,child:child.pid}));process.exit(0);});";
  const running=execWithoutShell(cp.execFile,[process.execPath,"-e",launcher,descendant,receipt],mode==="timeout"?(windows?commandBudget:4000):(windows?commandBudget:10000),buildMinimalSubprocessEnv(),ac.signal);
  try {
    await until(()=>fs.existsSync(receipt));proof=JSON.parse(fs.readFileSync(receipt));
    await until(()=>{try{process.kill(proof.parent,0);return false;}catch(error){if(error.code==="ESRCH")return true;throw error;}});
    if(mode==="abort")ac.abort();
    await running;
    await until(()=>{try{process.kill(proof.child,0);return false;}catch(error){if(error.code==="ESRCH")return true;throw error;}});
  } finally {ac.abort();await boundedDrain(running,proof);fs.rmSync(directory,{recursive:true});}
});

test("native command preserves quoted and empty arguments", {timeout:testBudget}, async () => {
  if (windows) {
    const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-handles-")),driver=path.join(directory,"noninheritable.ps1"),noAutoload=path.join(directory,"no-autoload.ps1"),probe=path.join(directory,"bootstrap.ps1"),receipt=path.join(directory,"stage.txt");
    // Correct startup must not depend on discovering every installed host module.
    fs.writeFileSync(noAutoload,"$PSModuleAutoLoadingPreference='None'\n& $env:CERTOPS_COMMAND_WRAPPER\nexit $LASTEXITCODE\n");
    // A test-only copy records fixed startup phases without mixing diagnostics
    // into client output or changing the production wrapper's inputs.
    let source=fs.readFileSync(path.join(__dirname,"windows-command.ps1"),"utf8").replace(/^([ \t]*\$stage='([a-z-]+)')\r?$/gm,(_line,assignment,stage)=>assignment+`\n  [IO.File]::WriteAllText($env:CERTOPS_STARTUP_RECEIPT,'${stage}')`);
    for(const [anchor,stage] of [["IntPtr job=CreateJobObject","create-job"],["if(!CreateProcess(","create-process"],["Check(AssignProcessToJobObject(","assign-job"],["Check(ResumeThread(","resume-client"],["Check(WaitForSingleObject(","wait-client"]]) {
      assert.ok(source.includes(anchor),`Native startup probe anchor missing: ${anchor}`);
      source=source.replace(anchor,`System.IO.File.WriteAllText(Environment.GetEnvironmentVariable("CERTOPS_STARTUP_RECEIPT"),"${stage}"); ${anchor}`);
    }
    fs.writeFileSync(probe,source);
    function startupPhase(){try{const value=fs.readFileSync(receipt,"utf8");return ["read-request","load-utility","parse-request","compile-owner","execute-client","create-job","create-process","assign-job","resume-client","wait-client"].includes(value)?value:"unknown";}catch{return "script-not-started";}}
    // Model service hosts that do not mark their redirected handles inheritable.
    // Compile the production owner first so this isolates CreateProcess handle
    // inheritance from the separate CodeDOM compiler process.
    fs.writeFileSync(driver,`$ErrorActionPreference='Stop'
Import-Module ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HandleFixture {
 [DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
}
'@
$ast=[Management.Automation.Language.Parser]::ParseFile($env:CERTOPS_COMMAND_WRAPPER,[ref]$null,[ref]$null)
$compile=$ast.Find({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Add-Type'},$true)
. ([scriptblock]::Create($compile.Extent.Text))
foreach($kind in @(-10,-11,-12)) {
 if(-not [HandleFixture]::SetHandleInformation([HandleFixture]::GetStdHandle($kind),1,0)){throw 'Could not set fixture handle inheritance'}
}
& $env:CERTOPS_COMMAND_WRAPPER
exit $LASTEXITCODE
`);
    try { for(const script of [probe,noAutoload,driver]) {
    fs.rmSync(receipt,{force:true});
    // Keep stdin open after a complete frame. A ReadToEnd wrapper deadlocks here.
    await new Promise((resolve,reject)=>{
      const wrapper=cp.spawn(path.join(process.env.SystemRoot,"System32/WindowsPowerShell/v1.0/powershell.exe"),
        ["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script],
        {windowsHide:true,env:{...buildMinimalSubprocessEnv(),CERTOPS_COMMAND_WRAPPER:path.join(__dirname,"windows-command.ps1"),CERTOPS_STARTUP_RECEIPT:receipt},stdio:["pipe","pipe","pipe"]});
      let output="",diagnostic="";
      const timer=setTimeout(()=>{const phase=startupPhase();cp.spawnSync("taskkill.exe",["/PID",String(wrapper.pid),"/T","/F"],{windowsHide:true,stdio:"ignore",timeout:5000});wrapper.kill();reject(new Error(`Windows wrapper did not finish the framed request (phase ${phase})`));},commandBudget);
      wrapper.stdout.on("data",chunk=>{output+=chunk;});wrapper.stderr.on("data",chunk=>{diagnostic+=chunk;});
      wrapper.stdin.on("error",()=>{});
      wrapper.once("error",error=>{clearTimeout(timer);reject(error);});
      wrapper.once("close",code=>{clearTimeout(timer);wrapper.stdin.destroy();try{assert.equal(code,0,diagnostic);assert.equal(output,"framed");resolve();}catch(error){reject(error);}});
      wrapper.stdin.write(JSON.stringify({executable:process.execPath,arguments:["-e","process.stdout.write('framed')"]})+"\n");
    });
    }
    fs.mkdirSync(path.join(directory,"denied.exe"));
    for(const [client,message] of [
      ["missing-client.exe", /ACME executable not found/],
      [path.join("missing-folder","missing-client.exe"), /ACME executable not found/],
      ["denied.exe", /Access denied starting the ACME client/],
    ]){
      const refused=await execWithoutShell(cp.execFile,[path.join(directory,client),"private-argument-needle"],commandBudget,buildMinimalSubprocessEnv());
      assert.equal(refused.exitCode,1);assert.match(refused.stderr,message);
      assert.doesNotMatch(refused.stderr,/private-argument-needle|missing-client|denied\.exe|missing-folder/);
    }
    } finally {fs.rmSync(directory,{recursive:true,force:true});}
  }
  const args=["", "café/测试", "space value", 'embedded"quote', "trailing space \\"];
  const result=await execWithoutShell(cp.execFile,[process.execPath,"-e","process.stdout.write(JSON.stringify(process.argv.slice(1)))",...args],commandBudget,buildMinimalSubprocessEnv());
  assert.equal(result.exitCode,0);assert.deepEqual(JSON.parse(result.stdout),args);
});

// Stands in for acme.sh 3.1.2, which leaves its home folder unquoted in the curl
// command it builds. It splits that path at spaces and writes a file with the result.
const unquotedClient=`const fs=require("node:fs"),args=process.argv.slice(2),value=name=>args[args.indexOf(name)+1];
const homes=[value("--home"),value("--config-home"),process.env.LE_CONFIG_HOME];
for(const home of homes)fs.writeFileSync((home+"/http.header").split(" ")[0],"written");
process.stdout.write(JSON.stringify({homes,cwd:process.cwd(),csr:value("--csr")}));`;
for(const [name,folder] of [["with spaces","state in Program Files"],["without spaces","state"]])test(`acme.sh can use its home folder in an agent state path ${name}`,{timeout:testBudget},async()=>{
 const directory=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-home-"))),stateDir=path.join(directory,folder),{acmeShHome}=resolveAcmeStatePaths(stateDir);
 try{
  const client=path.join(directory,"client.js"),csrPath=path.join(stateDir,"request.csr");fs.writeFileSync(client,unquotedClient);fs.mkdirSync(acmeShHome,{recursive:true});
  const adapter=createAcmeAdapter({kind:"acme.sh",commandProfile:{argv:[process.execPath,client]},timeoutMs:commandBudget});
  const result=await adapter.runRenewal({caEndpoint:"https://ca.example.test/dir",domains:["www.example.test"],csrPath,outCertPath:path.join(stateDir,"leaf.pem"),stateDir,checkCaEndpoint:()=>({allowed:true})});
  assert.equal(result.exitCode,0,result.stderrExcerpt);
  assert.equal(fs.readFileSync(path.join(acmeShHome,"http.header"),"utf8"),"written");
  const seen=JSON.parse(result.stdoutExcerpt),spaced=folder.includes(" ");
  assert.deepEqual(seen.homes,Array(3).fill(spaced?".":acmeShHome));
  assert.equal(fs.realpathSync(seen.cwd),spaced?acmeShHome:fs.realpathSync(process.cwd()));
  assert.equal(seen.csr,csrPath);
  assert.ok(result.argvUsed.includes(acmeShHome),"The evidence names the real folder");
 }finally{fs.rmSync(directory,{recursive:true,force:true});}
});
