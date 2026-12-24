"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { checkObservedCertificate, inspectObservedCertificate, resolveHelperPath } = require("./helper");

const pem = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf.crt.pem"), "utf8");
const fp = new X509Certificate(pem).fingerprint256.replace(/:/g, "").toLowerCase();
function fakeHelper(result) {
  return () => spawn(process.execPath, ["-e", `process.stdin.resume(); process.stdin.on('end',()=>console.log(${JSON.stringify(JSON.stringify(result))}));`], { stdio: ["pipe", "pipe", "ignore"] });
}

test("rejects mismatched fingerprints and non-public material before executing helper", async () => {
  let called = false;
  const spawnImpl = () => { called = true; throw new Error("must not spawn"); };
  assert.equal((await checkObservedCertificate({ certificatePem: pem, fingerprintSha256: "0".repeat(64), roots: [pem], spawnImpl })).verdict, "unknown");
  assert.equal((await checkObservedCertificate({ certificatePem: pem, fingerprintSha256: fp, roots: [pem + "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"], spawnImpl })).verdict, "unknown");
  assert.equal(called, false);
});

test("accepts a valid helper verdict and rejects an untrusted or malformed result", async () => {
  const checkedAt = "2026-01-01T00:00:00Z", validUntil = "2026-01-01T01:00:00Z";
  const args = { certificatePem: pem, fingerprintSha256: fp, roots: [pem] };
  const good = await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ verdict: "good", chainStatus: "valid", checkedAt, validUntil }) });
  assert.equal(good.verdict, "good");
  const forged = await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ verdict: "good", chainStatus: "invalid", checkedAt, validUntil }) });
  assert.equal(forged.verdict, "unknown");
  const invalidDate = await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ verdict: "good", chainStatus: "valid", checkedAt, validUntil: checkedAt }) });
  assert.equal(invalidDate.verdict, "unknown");
});

test("unsupported platforms have no helper and a missing binary reports unknown", async () => {
  assert.equal(resolveHelperPath({ platform: "darwin", arch: "x64" }), null);
  assert.equal((await checkObservedCertificate({ helperPath: path.join(__dirname, "missing-helper"), certificatePem: pem, fingerprintSha256: fp, roots: [pem] })).verdict, "unknown");
});

test("accepts only a revoked issuer fingerprint from supplied intermediate certificates", async () => {
  const checkedAt = "2026-01-01T00:00:00Z", validUntil = "2026-01-01T01:00:00Z";
  const issuer = fs.readFileSync(path.join(__dirname, "../verify/fixtures/intermediate.crt.pem"), "utf8");
  const issuerFp = new X509Certificate(issuer).fingerprint256.replace(/:/g, "").toLowerCase();
  const args = { certificatePem: pem, fingerprintSha256: fp, roots: [pem], intermediates: [issuer] };
  const result = { verdict: "issuer_revoked", chainStatus: "valid", checkedAt, validUntil, revokedIssuerFingerprintSha256: issuerFp };
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl: fakeHelper(result) })).revokedIssuerFingerprintSha256, issuerFp);
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ ...result, revokedIssuerFingerprintSha256: "a".repeat(64) }) })).verdict, "unknown");
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ ...result, verdict: "good" }) })).verdict, "unknown");
});

test("separates operating-system trust and fails closed when an older helper rejects the protocol", async () => {
  const args = { certificatePem: pem, fingerprintSha256: fp, roots: [], systemRoots: [pem], systemIntermediates: [pem] };
  const spawnImpl = () => spawn(process.execPath, ["-e", `let s=''; process.stdin.on('data',x=>s+=x); process.stdin.on('end',()=>{const v=JSON.parse(s);if(v.roots.length!==0||v.systemRoots.length!==1||v.systemIntermediates.length!==1)process.exit(2);console.log(JSON.stringify({verdict:'good',chainStatus:'valid',checkedAt:'2026-01-01T00:00:00Z',validUntil:'2026-01-01T01:00:00Z'}));});`], { stdio: ["pipe", "pipe", "ignore"] });
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl })).verdict, "good");
  const oldHelper = () => spawn(process.execPath, ["-e", "process.stdin.resume();process.stdin.on('end',()=>process.exit(1));"], { stdio: ["pipe", "pipe", "ignore"] });
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl: oldHelper })).verdict, "unknown");
});

test("forwards bounded distrust fingerprints and refuses malformed entries", async () => {
  const denied = "a".repeat(40);
  const args = { certificatePem: pem, fingerprintSha256: fp, roots: [pem], deniedFingerprints: [denied] };
  const spawnImpl = () => spawn(process.execPath, ["-e", `let s='';process.stdin.on('data',x=>s+=x);process.stdin.on('end',()=>{const v=JSON.parse(s);if(v.deniedFingerprints?.[0]!==${JSON.stringify(denied)})process.exit(2);console.log(JSON.stringify({verdict:'unknown',chainStatus:'invalid',detail:'certificate explicitly distrusted',checkedAt:'2026-01-01T00:00:00Z'}))});`], { stdio: ["pipe", "pipe", "ignore"] });
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl })).detail, "certificate explicitly distrusted");
  let called = false;
  const result = await checkObservedCertificate({ ...args, deniedFingerprints: ["bad"], spawnImpl: () => { called = true; } });
  assert.equal(result.verdict, "unknown");
  assert.equal(called, false);
});

test("reads advertised addresses locally and never reports none for an older helper", async () => {
  const endpoints = [{ url: "http://pki.example/ca.crl", origin: "http://pki.example", kind: "crl", source: "leaf", ca: "Example CA", approval: "not_approved", outcome: "not_contacted" }];
  const inspectOnly = () => spawn(process.execPath, ["-e", `let s='';process.stdin.on('data',x=>s+=x);process.stdin.on('end',()=>{const v=JSON.parse(s);if(v.mode!=='inspect'||v.roots||v.systemRoots)process.exit(2);console.log(JSON.stringify({endpoints:${JSON.stringify(endpoints)},endpointCount:1}))});`], { stdio: ["pipe", "pipe", "ignore"] });
  const args = { helperPath: process.execPath, certificatePem: pem, fingerprintSha256: fp };
  assert.deepEqual(await inspectObservedCertificate({ ...args, spawnImpl: inspectOnly }), { endpoints, endpointCount: 1 });
  const oldHelper = () => spawn(process.execPath, ["-e", "process.stdin.resume();process.stdin.on('end',()=>process.exit(1));"], { stdio: ["pipe", "pipe", "ignore"] });
  assert.deepEqual(await inspectObservedCertificate({ ...args, spawnImpl: oldHelper }), {});
  const oldCheck = await checkObservedCertificate({ ...args, roots: [pem], spawnImpl: fakeHelper({ verdict: "good", chainStatus: "valid", checkedAt: "2026-01-01T00:00:00Z", validUntil: "2026-01-01T01:00:00Z" }) });
  assert.equal(oldCheck.verdict, "good");
  assert.equal("endpointCount" in oldCheck, false);
  assert.equal(await inspectObservedCertificate({ ...args, fingerprintSha256: "0".repeat(64), spawnImpl: () => assert.fail("must not spawn") }), null);
});

test("keeps the helper reason only when there is no verdict", async () => {
  const checkedAt = "2026-01-01T00:00:00Z", validUntil = "2026-01-01T01:00:00Z";
  const args = { certificatePem: pem, fingerprintSha256: fp, roots: [pem] };
  const unknown = await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ verdict: "unknown", chainStatus: "valid", checkedAt, reason: "response_stale" }) });
  assert.equal(unknown.reason, "response_stale");
  const good = await checkObservedCertificate({ ...args, spawnImpl: fakeHelper({ verdict: "good", chainStatus: "valid", checkedAt, validUntil, reason: "response_stale" }) });
  assert.equal("reason" in good, false);
  assert.equal((await checkObservedCertificate({ ...args, spawnImpl: () => { throw new Error("blocked"); } })).reason, "verification_failed");
  assert.equal((await checkObservedCertificate({ ...args, systemRoots: Array(6000).fill(pem), spawnImpl: () => assert.fail("must not spawn") })).reason, "trust_limits_exceeded");
});
