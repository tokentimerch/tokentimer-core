"use strict";
/* Portable supporting checks for the qualification launcher and transparent
 * upload observer. Real benign child processes/loopback sockets prove argv,
 * environment, exit and detection behavior; these tests do not install SCM,
 * create certificates or qualify Windows certificate execution. */
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),http=require("node:http"),{spawn,spawnSync}=require("node:child_process"),{subscribe,unsubscribe}=require("node:diagnostics_channel");
const {prepareOutputPrivacy,verifyPrivacyReport}=require("../e2e/helpers/certops-windows-output-privacy");
test("ACME diagnostics recognize split markers without retaining arbitrary output",()=>{
 const {acmeErrorObserver,knownHints}=require("../e2e/helpers/certops-windows-output-child");
 const observer=acmeErrorObserver();
 for(const text of ["opaque data Sign fa","iled: synthetic-path"," Error registering account: example.test"," Sign failed: other"]){
  observer.observe(Buffer.from(text));
 }
 assert.deepEqual(observer.codes(),["account","signature"]);
 assert.deepEqual(knownHints(["signature","untrusted",{},"signature"]),["signature"]);
 assert.deepEqual(knownHints("signature"),[]);
});
test("real output child preserves executable argv environment and nonzero exit without publishing raw sentinels",async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-output-child-"));let proof;
 try{
  proof=await prepareOutputPrivacy(directory,process.execPath,["-e","process.stdout.write('actual-delegate:'+process.env.QUALIFICATION_BENIGN+':'+process.argv[1]);process.stderr.write('Error getting authz. synthetic-detail');process.exitCode=17","argument with spaces"],"http://127.0.0.1:1");
  const child=spawnSync(proof.argv[0],proof.argv.slice(1),{encoding:"utf8",timeout:30000,env:{...process.env,QUALIFICATION_BENIGN:"present"}});assert.ifError(child.error);assert.equal(child.status,17);
  assert.equal(child.stdout.includes("actual-delegate:present:argument with spaces"),true);for(const value of [proof.recipe.bearer,proof.recipe.password,proof.recipe.pemPayload]){assert.equal(child.stdout.includes(value),true);assert.equal(child.stderr.includes(value),true);}
  const files=fs.readdirSync(proof.directory);assert.equal(files.length,1);const receipt=JSON.parse(fs.readFileSync(path.join(proof.directory,files[0]),"utf8"));assert.equal(receipt.stdoutEmitted,true);assert.equal(receipt.stderrEmitted,true);assert.equal(receipt.delegatedExit,17);
  assert.ok(child.stderr.includes("Error getting authz. synthetic-detail"));
  assert.deepEqual(receipt.acmeHints,["authorization"]);
  assert.doesNotMatch(JSON.stringify(receipt),/synthetic-detail/);assert.equal(JSON.stringify(receipt).includes(proof.recipe.password),false);
 }finally{if(proof)await proof.close();fs.rmSync(directory,{recursive:true,force:true});}
});
test("wrapper redirects only ACME home and refuses replacement or ambiguous flags",async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-acme-test-"));let proof;
 try{
  const root=path.join(directory,"certops-acme-"+require("node:crypto").randomBytes(8).toString("hex"));fs.mkdirSync(root);
  proof=await prepareOutputPrivacy(directory,process.execPath,["-e","process.stdout.write('DELEGATE:'+JSON.stringify({args:process.argv.slice(1),home:process.env.LE_CONFIG_HOME}))","--","--home","Unicode é [fixture]","--config-home","Unicode é [fixture]","--csr","Unicode é [fixture]/request.csr","--domain","example.test"],"http://127.0.0.1:1",{acmeRoot:root});
  const launch=()=>spawnSync(proof.argv[0],proof.argv.slice(1),{encoding:"utf8",timeout:30000});
  const result=launch();assert.equal(result.status,0);const delegated=JSON.parse(result.stdout.split("DELEGATE:")[1]);
  assert.deepEqual(delegated.args,["--home",proof.recipe.acmeHome,"--config-home",proof.recipe.acmeHome,"--csr","Unicode é [fixture]/request.csr","--domain","example.test"]);assert.equal(delegated.home,proof.recipe.acmeHome);
  assert.notEqual(spawnSync(proof.argv[0],[...proof.argv.slice(1),"--home","other"],{encoding:"utf8",timeout:30000}).status,0);
  fs.renameSync(root,root+"-old");fs.mkdirSync(root);assert.notEqual(launch().status,0);
 }finally{if(proof)await proof.close();fs.rmSync(directory,{recursive:true,force:true});}
});
test("owned observer forwards real upload unchanged while detecting synthetic secret exposure",async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-output-proxy-"));let proof,received;
 const upstream=http.createServer((request,response)=>{const chunks=[];request.on("data",chunk=>chunks.push(chunk));request.on("end",()=>{received=Buffer.concat(chunks).toString("utf8");response.end("accepted");});});await new Promise(resolve=>upstream.listen(0,"127.0.0.1",resolve));
 try{
  proof=await prepareOutputPrivacy(directory,process.execPath,[],`http://127.0.0.1:${upstream.address().port}`);const body=JSON.stringify({message:proof.recipe.bearer});
  const response=await fetch(`${proof.agentUrl}/api/v1/certops/agent/jobs/00000000-0000-4000-8000-000000000001/logs`,{method:"POST",body});assert.equal(await response.text(),"accepted");assert.equal(received===body,true);assert.equal(proof.transport.inspectedUploads,1);assert.equal(proof.transport.secretsObserved,true);assert.equal((await fetch(`${proof.agentUrl}/foreign`)).status,404);
 }finally{if(proof)await proof.close();upstream.closeAllConnections();await new Promise(resolve=>upstream.close(resolve));fs.rmSync(directory,{recursive:true,force:true});}
});
test("observer refuses absolute, traversing, encoded or foreign paths and drains an unfinished upload on close",async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"certops-output-fences-"));let proof,received=0;
 const upstream=http.createServer(request=>{received++;request.resume();});await new Promise(resolve=>upstream.listen(0,"127.0.0.1",resolve));
 const send=(port,target)=>new Promise((resolve,reject)=>{const request=http.request({hostname:"127.0.0.1",port,path:target,method:"POST"},response=>{response.resume();response.once("end",()=>resolve(response.statusCode));});request.once("error",reject);request.end("{}");});
 try{
  proof=await prepareOutputPrivacy(directory,process.execPath,[],`http://127.0.0.1:${upstream.address().port}`);const port=Number(new URL(proof.agentUrl).port);
  for(const target of ["http://example.invalid/api/v1/certops/agent/register","//example.invalid/api/v1/certops/agent/register","/api/v1/certops/agent/jobs/../register","/api/v1/certops/agent/register?x=1","/api/v1/certops/agent/register#x","/api/v1/certops/agent/%72egister","/api/v1/certops/agent/jobs/------------------------------------/logs","/foreign"])assert.equal(await send(port,target),404);
  assert.equal(received,0);const outstanding=send(port,"/api/v1/certops/agent/jobs/results").catch(()=>null);
  while(received===0)await new Promise(resolve=>setImmediate(resolve));
  let timer;try{await Promise.race([proof.close(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("Owned observer cleanup did not drain")),5000);})]);}finally{clearTimeout(timer);}proof=null;await outstanding;
 }finally{if(proof)await proof.close();upstream.closeAllConnections();await new Promise(resolve=>upstream.close(resolve));fs.rmSync(directory,{recursive:true,force:true});}
});

test("relay drops the claim of an agent that stopped while a PowerShell step blocked it",async()=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),"tt-stopped-agent-")),claims=[];let proof;
 const upstream=http.createServer((request,response)=>{let body="";request.on("data",chunk=>{body+=chunk;});request.on("end",()=>{claims.push(body);response.end('{"jobs":[]}');});});
 await new Promise(resolve=>upstream.listen(0,"127.0.0.1",resolve));
 const block=milliseconds=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,milliseconds);
 try{
  proof=await prepareOutputPrivacy(directory,process.execPath,[],`http://127.0.0.1:${upstream.address().port}`);
  const url=`${proof.agentUrl}/api/v1/certops/agent/jobs/claim`;
  // A second process sends a claim, then stops 300 ms later.
  const agent=`const socket=require("node:net").connect(${new URL(url).port},"127.0.0.1",()=>socket.write("POST /api/v1/certops/agent/jobs/claim HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 7\\r\\n\\r\\nstopped",()=>setTimeout(()=>socket.end(()=>process.exit(0)),300)));`;
  // The relay is blocked before it reads the claim, or just after.
  for(const read of [false,true]){
   if(read){
    const reading=new Promise(resolve=>{const seen=message=>{if(message.socket.localPort!==Number(new URL(url).port))return;unsubscribe("http.server.request.start",seen);resolve();};subscribe("http.server.request.start",seen);});
    const child=spawn(process.execPath,["-e",agent],{stdio:"ignore"}),exited=new Promise(resolve=>child.once("exit",resolve));
    // Not in the read itself, which would notice the closed connection at once.
    await reading;await new Promise(resolve=>setImmediate(resolve));block(1000);await exited;
   }else assert.equal(spawnSync(process.execPath,["-e",agent],{timeout:10000}).status,0);
   const answer=await fetch(url,{method:"POST",body:"running"});
   assert.deepEqual(await answer.json(),{jobs:[]});
   assert.deepEqual(claims.splice(0),["running"],read?"blocked after the claim was read":"blocked before the claim was read");
  }
 }finally{if(proof)await proof.close();await new Promise(resolve=>{upstream.closeAllConnections();upstream.close(resolve);});fs.rmSync(directory,{recursive:true,force:true});}
});
test("privacy proof requires actual emission, withholding, HTTP persistence and both producer hashes",()=>{
 const crypto=require("node:crypto");const sourceFiles=["tests/e2e/helpers/certops-windows-output-child.js","tests/e2e/helpers/certops-windows-output-privacy.js","tests/e2e/windows-real-journey.js","packages/agent/bin/dns_certops.sh"];
 const report={startedAt:new Date(Date.now()-1000).toISOString(),finishedAt:new Date().toISOString(),schemaVersion:1,suite:"windows-native-child-output-privacy",status:"passed",strict:true,requiredScenarios:["windows-native-child-output-withheld"],scenarios:[{id:"windows-native-child-output-withheld",status:"passed"}],candidateSha:process.env.GITHUB_SHA||"a".repeat(40),qualificationEnvironment:{osFamily:"windows",osVersion:"2022",build:"20348",identity:"LocalSystem",measurement:"native",keyProfile:"rsa-2048",keyAlgorithm:"rsa",keySize:2048},actualNativeIdentity:"LocalSystem",actualStdoutAndStderrEmission:true,actualDelegatedSuccess:true,actualAcmeSuccessLogObserved:true,actualHttpUploadsSecretFree:true,persistedLogsEvidenceResultsSecretFree:true,scmConsoleSecretFree:true,childOutputPolicy:"captured-and-withheld-not-live-forwarded",nativeCertificateOutcome:"parent-independent-CNG-IIS-trusted-TLS",receiptCount:1,jobLogCount:2,evidenceCount:3,httpUploadCount:4,fixtureSources:sourceFiles.map(file=>({file,sha256:crypto.createHash("sha256").update(fs.readFileSync(path.resolve(__dirname,"../..",file))).digest("hex")}))};
 assert.equal(verifyPrivacyReport(report),true);assert.throws(()=>verifyPrivacyReport(report,{expectedSha:"f".repeat(40)}));
 for(const change of [{actualStdoutAndStderrEmission:false},{actualDelegatedSuccess:false},{actualHttpUploadsSecretFree:false},{scmConsoleSecretFree:false},{httpUploadCount:0},{receiptCount:33},{fixtureSources:[]},{childOutputPolicy:"live-console-lines"},{qualificationEnvironment:{...report.qualificationEnvironment,build:"26100"}}])assert.throws(()=>verifyPrivacyReport({...report,...change}));
});

test("DNS diagnostics distinguish the shell, configuration and hook without logging input", () => {
  const { acmeErrorObserver, knownHints } = require("../e2e/helpers/certops-windows-output-child");
  for (const [hint, first, last] of [
    ["dns-path", "dns_certops: CERTOPS_DNS_", "HOOK is unset"],
    ["dns-input", "certops-dns-hook: no zoneProvider", "Map entry covers private.invalid"],
    ["dns-client", "certops-dns-hook: fat", "al error: private payload"],
    ["dns-config", "certops-dns-hook: tokentimer-", "agent: private payload"],
    ["dns-local", "certops-dns-hook: fetch ", "failed: private payload"],
    ["dns-runtime", "certops-dns-hook: EP", "ERM: private payload"],
    ["dns-module", "certops-dns-hook: Cannot find mo", "dule private payload"],
    ["dns-file", "certops-dns-hook: ENO", "ENT private payload"],
    ["dns-permission", "certops-dns-hook: EAC", "CES private payload"],
    ["dns-parse", "certops-dns-hook: Syntax", "Error private payload"],
    ["dns-lock", "certops-dns-hook: dns: timed out after 120000 ms wait", "ing for lock private payload"],
  ]) {
    const observer = acmeErrorObserver();
    observer.observe(Buffer.from(first));
    observer.observe(Buffer.from(last));
    const expected = [hint, "dns-hook"];
    if (hint === "dns-input") expected.push("dns-config-map");
    if (hint === "dns-runtime") expected.push("dns-permission");
    if (hint === "dns-local") expected.push("dns-network");
    if (hint === "dns-permission" || hint === "dns-file") expected.push("dns-runtime");
    assert.deepEqual(knownHints([...observer.codes(), last]).sort(), expected.sort());
  }
  // acme.sh reports this even when the hook never started.
  const observer = acmeErrorObserver();
  observer.observe(Buffer.from("Error adding TXT rec"));
  observer.observe(Buffer.from("ord: private payload"));
  assert.deepEqual(knownHints(observer.codes()), ["dns-add"]);
  const dnsObserver = acmeErrorObserver();
  dnsObserver.observe(Buffer.from('{"ok":false,"provider":"pebble-challtestsrv",'));
  dnsObserver.observe(Buffer.from('"detail":"presentChallenge failed: fetch failed"}'));
  assert.deepEqual(knownHints(dnsObserver.codes()), ["dns-network", "dns-provider-fetch"]);
});
