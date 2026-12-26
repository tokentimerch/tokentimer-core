"use strict";
const test=require("node:test"), assert=require("node:assert/strict"), fs=require("node:fs"), os=require("node:os"), path=require("node:path"), crypto=require("node:crypto");
const {createStoreOnlyConnector}=require("./store-only-connector");
test("store connector uses the fixed import, verify and absence helper, and removes protected inputs",async t=>{
 const stateDir=fs.mkdtempSync(path.join(os.tmpdir(),"tt-store-connector-"));t.after(()=>fs.rmSync(stateDir,{recursive:true,force:true}));
 const certificatePem=fs.readFileSync(path.join(__dirname,"../verify/fixtures/leaf.crt.pem"),"utf8");
 const privateKeyPem=fs.readFileSync(path.join(__dirname,"../verify/fixtures/leaf.key.pem"),"utf8");
 const fingerprintSha256=new crypto.X509Certificate(certificatePem).fingerprint256.replace(/:/g,"").toLowerCase();
 const bundle={certificatePem,privateKeyPem,fingerprintSha256};const calls=[];
 const connector=createStoreOnlyConnector({binding:{serviceAccountSids:[]},stateDir,io:{protectDirectory:p=>fs.mkdirSync(p,{recursive:true}),writeProtectedJson:(p,v)=>fs.writeFileSync(p,JSON.stringify(v)),readProtectedFile:p=>fs.readFileSync(p)},lockFactory:()=>({run:fn=>fn(),release:()=>{}}),execFileImpl:(_file,args,opts,cb)=>{
   assert.ok(args.includes("-File"));assert.ok(args.includes(path.join(__dirname,"store-connector.ps1")));
   const input=args.at(-1), value=JSON.parse(fs.readFileSync(input));calls.push({input,value});
   assert.equal(value.store,"My");assert.equal(value.binding,undefined);assert.equal(opts.windowsHide,true);
   cb(null,'{"ok":true}');
 }});
 await connector.withLock(async signal=>{await connector.import(bundle,signal);assert.equal(await connector.verify(bundle,signal),true);assert.equal(await connector.absent(bundle,signal),true);});
 assert.deepEqual(calls.map(c=>c.value.operation),["import","verify","absent"]);
 const absence=calls[2].value;
 assert.equal(absence.certificate,new crypto.X509Certificate(certificatePem).raw.toString("base64"));
 assert.equal(absence.password,undefined);assert.equal(absence.pfx,undefined);
 assert.ok(calls[0].value.pfx);assert.equal(calls[1].value.pfx,undefined);
 for(const c of calls)assert.equal(fs.existsSync(c.input),false);
});
