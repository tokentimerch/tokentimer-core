"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");

const SCOPE = "adcs-store-acceptance-source-v1";
const SHA256 = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const MAX_BYTES = 1024;

function canonicalSource(value, salt) {
  const { jobId, claimId, enrollmentId, attempt, containerName, snapshotSha256, csrSpkiSha256,
    fingerprintSha256, requestId, workerPid, certreqPid, certreqArgvSha256 } = value;
  assert.match(salt, SHA256);
  for (const id of [jobId, claimId, enrollmentId]) assert.match(id, UUID);
  assert.equal(containerName, "tokentimer-enr-" + enrollmentId);
  assert.ok(Number.isSafeInteger(attempt) && attempt > 0);
  for (const digest of [snapshotSha256, csrSpkiSha256, fingerprintSha256, certreqArgvSha256]) assert.match(digest, SHA256);
  assert.ok(requestId == null || (Number.isInteger(requestId) && requestId > 0 && requestId <= 0x7fffffff));
  for (const pid of [workerPid, certreqPid]) assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.notEqual(workerPid, certreqPid);
  return { scope: SCOPE, salt, jobId, claimId, enrollmentId, attempt, containerName, snapshotSha256, csrSpkiSha256,
    fingerprintSha256, requestId: requestId ?? null, workerPid, certreqPid, certreqArgvSha256 };
}

// The existing admission protocol authenticates a 16-byte request nonce. A
// domain-separated digest commits that nonce to the original source bytes.
function sourceNonce(bytes) {
  return createHash("sha256").update(SCOPE + "\0").update(bytes).digest().subarray(0, 16);
}

function createStoreAcceptanceSource(value) {
  const bytes = Buffer.from(JSON.stringify(canonicalSource(value, randomBytes(32).toString("hex"))));
  assert.ok(bytes.length <= MAX_BYTES);
  return { bytes, nonce: sourceNonce(bytes) };
}

function readStoreAcceptanceSource(bytes) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_BYTES);
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const source = canonicalSource(value, value.salt);
  assert.ok(bytes.equals(Buffer.from(JSON.stringify(source))), "Exact Store acceptance source encoding required");
  return { source, nonce: sourceNonce(bytes) };
}

module.exports = { createStoreAcceptanceSource, readStoreAcceptanceSource };
