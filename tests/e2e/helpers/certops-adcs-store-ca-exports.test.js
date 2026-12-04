"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createHash, createPublicKey, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const { captureRetainedCaExport, verifyCaRecoveryExports } = require("./certops-adcs-store-ca-exports");
const sha = b => createHash("sha256").update(b).digest("hex");
const wire = v => Buffer.from(JSON.stringify(v));
const openssl = process.env.CERTOPS_TEST_OPENSSL || (process.platform === "win32" ? "C:/Program Files/Git/usr/bin/openssl.exe" : "openssl");
function fixture(t) {
  const root = path.resolve(".build", "ca-export-unit");
  fs.mkdirSync(root, { recursive: true });
  const dir = fs.mkdtempSync(path.join(root, "case-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = args => { const r = spawnSync(openssl, args, { encoding: "utf8", windowsHide: true }); assert.equal(r.status, 0, r.stderr || r.error?.message); };
  const key = path.join(dir,"synthetic-key.pem"), csr = path.join(dir,"request.der"), cert = path.join(dir,"certificate.der");
  run(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key]);
  run(["req", "-new", "-key", key, "-subj", "/CN=fixture", "-outform", "DER", "-out", csr]);
  run(["req", "-new", "-x509", "-key", key, "-subj", "/CN=fixture", "-days", "1", "-outform", "DER", "-out", cert]);
  const csrDer=fs.readFileSync(csr), certificateDer=fs.readFileSync(cert), caCertificateDer=certificateDer;
  const keySpkiDer = new X509Certificate(certificateDer).publicKey.export({format:"der", type:"spki"});
  const {privateKey,publicKey}=generateKeyPairSync("ed25519");
  const storeId="a".repeat(64), dnsName="certops-adcs-0123456789abcdef-store.example.test";
  const row={requestId:3,commonNameSha256:sha(Buffer.from(dnsName)),requesterSha256:sha(Buffer.from("ttqual\\tt-agent$")),disposition:20,csrSha256:sha(csrDer),certificateSha256:sha(certificateDer)};
  const other={requestId:1,commonNameSha256:"b".repeat(64),requesterSha256:"c".repeat(64),disposition:9,csrSha256:"d".repeat(64),certificateSha256:null};
  const base={scope:"isolated-ca-request-export-v1",caConfig:"tt-ca.lab.certops.test\\TTQualificationRoot",targetCommonNameSha256:row.commonNameSha256};
  const build=(rows,observedAt,receiptId) => { const bytes=wire({...base,observedAt,rowCount:rows.length,rows}),nonce="e".repeat(64); return {bytes,nonce,receiptId,signature:sign(null,wire({receiptId,storeId,nonce,contentSha256:sha(bytes)}),privateKey)}; };
  const beforeRows=[other,row], afterRows=[{...other},{...row}];
  const args={before:build(beforeRows,"2026-12-03T10:00:00Z","1".repeat(64)),after:build(afterRows,"2026-12-03T10:01:00Z","2".repeat(64)),retention:{storeId,publicKey:publicKey.export({type:"spki",format:"pem"})},expected:{dnsName,requestId:3,caCertificateSha256:sha(caCertificateDer)},csrDer,certificateDer,caCertificateDer,keySpkiDer,opensslPath:openssl};
  return {args,build,beforeRows,afterRows,privateKey};
}

test("compares authenticated whole-CA exports and verifies CSR, certificate, CA and key", t=>{
  const f=fixture(t), result=verifyCaRecoveryExports(f.args);
  assert.equal(result.requestId,"3"); assert.equal(result.csrSha256,sha(f.args.csrDer));
  assert.equal(result.spkiSha256,sha(f.args.keySpkiDer));
});

test("rejects a missing relevant CA row or an added issuance", t=>{
  const f=fixture(t), time="2026-12-03T10:01:00Z";
  f.args.after=f.build([f.afterRows[1]],time,"2".repeat(64));
  assert.throws(()=>verifyCaRecoveryExports(f.args),/missing or was added/);
  const added={...f.afterRows[1],requestId:4};
  f.args.after=f.build([...f.afterRows,added],time,"2".repeat(64));
  assert.throws(()=>verifyCaRecoveryExports(f.args),/missing or was added/);
});

test("rejects a duplicate CSR under a different request and CN in both exports", t=>{
  const f=fixture(t), duplicate={...f.beforeRows[1],requestId:4,commonNameSha256:"f".repeat(64)};
  f.args.before=f.build([...f.beforeRows,duplicate],"2026-12-03T10:00:00Z","1".repeat(64));
  f.args.after=f.build([...f.afterRows,duplicate],"2026-12-03T10:01:00Z","2".repeat(64));
  assert.throws(()=>verifyCaRecoveryExports(f.args),/Duplicate CSR request/);
});

test("rejects tampered readback and mismatched original request, CA or machine key", t=>{
  const f=fixture(t);
  assert.throws(()=>verifyCaRecoveryExports({...f.args,after:{...f.args.after,bytes:Buffer.from("{}")}}),/Invalid retained/);
  assert.throws(()=>verifyCaRecoveryExports({...f.args,expected:{...f.args.expected,requestId:4}}),/RequestId absent/);
  assert.throws(()=>verifyCaRecoveryExports({...f.args,expected:{...f.args.expected,caCertificateSha256:"f".repeat(64)}}),/CA certificate identity changed/);
  const unrelated=generateKeyPairSync("ed25519").publicKey.export({format:"der",type:"spki"});
  assert.throws(()=>verifyCaRecoveryExports({...f.args,keySpkiDer:unrelated}),/retained key differ/);
});

test("rejects an invalid CSR signature even when both retained rows match the altered CSR", t=>{
  const f=fixture(t), corrupt=Buffer.from(f.args.csrDer); corrupt[corrupt.length-1]^=1;
  f.beforeRows[1]={...f.beforeRows[1],csrSha256:sha(corrupt)};
  f.afterRows[1]={...f.afterRows[1],csrSha256:sha(corrupt)};
  f.args.before=f.build(f.beforeRows,"2026-12-03T10:00:00Z","1".repeat(64));
  f.args.after=f.build(f.afterRows,"2026-12-03T10:01:00Z","2".repeat(64));
  assert.throws(()=>verifyCaRecoveryExports({...f.args,csrDer:corrupt}),/CSR signature/);
});


test("captures original reader stdout through the existing nonce-bound retention interface", async t=>{
  const f=fixture(t), {storeId,publicKey}=f.args.retention, receiptId="8".repeat(64);
  let stored, writes=0, seenCommand=false;
  const retention={async writeAndFlush({bytes,contentSha256}){writes++;stored=Buffer.from(bytes);assert.equal(contentSha256,sha(bytes));return {receiptId,contentSha256,storeId,flushCompleted:true};},
    async readBack({nonce}){return {bytes:stored,signature:sign(null,wire({receiptId,storeId,nonce,contentSha256:sha(stored)}),f.privateKey)};}};
  const execFileImpl=async (program,argv)=>{seenCommand=true;assert.equal(program,"powershell.exe");assert.ok(argv.some(v=>v.endsWith("owned-ca-request-export.ps1")));assert.equal(argv[argv.indexOf("-CommonName")+1],f.args.expected.dnsName);return {stdout:f.args.before.bytes.toString("utf8")};};
  const result=await captureRetainedCaExport({dnsName:f.args.expected.dnsName,retention,storeId,publicKey,signal:new AbortController().signal,execFileImpl});
  assert.equal(seenCommand,true);assert.equal(writes,1);assert.ok(result.bytes.equals(f.args.before.bytes));
  assert.equal(verifyCaRecoveryExports({...f.args,before:result}).requestId,"3");
  retention.readBack=async ()=>({bytes:Buffer.from("{}"),signature:Buffer.alloc(64)});
  await assert.rejects(captureRetainedCaExport({dnsName:f.args.expected.dnsName,retention,storeId,publicKey,signal:new AbortController().signal,execFileImpl}),/readback changed/);
});

test("rejects a changed CA or authenticated export without affecting its source bytes", t=>{
  const f=fixture(t), original=Buffer.from(f.args.after.bytes);
  const value=JSON.parse(original);value.caConfig="other.example.test\\Other";
  const bytes=wire(value), readback={...f.args.after,bytes};
  readback.signature=sign(null,wire({receiptId:readback.receiptId,storeId:f.args.retention.storeId,nonce:readback.nonce,contentSha256:sha(bytes)}),f.privateKey);
  assert.throws(()=>verifyCaRecoveryExports({...f.args,after:readback}));
  assert.ok(f.args.after.bytes.equals(original));
  const bad={...f.args.after,signature:Buffer.alloc(64)};
  assert.throws(()=>verifyCaRecoveryExports({...f.args,after:bad}),/Invalid retained/);
  assert.ok(f.args.after.bytes.equals(original));
});
