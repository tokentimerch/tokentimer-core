"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { normalizeAcmeRetentionBinding } = require("./store-acme-retention-admission.cjs");
const { projectAcmeStoreBootstrap, verifyAcmeStoreBootstrapProjection } = require("./store-acme-member-bootstrap.cjs");

const HASH = /^[a-f0-9]{64}$/;
const LIMIT = 16 << 10;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const WINDOWS_EPOCH_MS = 11644473600000n;
const hash = input => createHash("sha256").update(input).digest("hex");
const wire = object => Buffer.from(JSON.stringify(object));

function bindAcmePrivateRetention({ reviewed, retentionBinding, native, approvedSignerSha256, signal, clock }) {
  signal.throwIfAborted();
  assert.match(approvedSignerSha256, HASH);
  const binding = normalizeAcmeRetentionBinding(retentionBinding);
  assert.equal(reviewed.request.retention?.scope, "certops-acme-native-retention-only-v1",
    "The approved ACME request does not authorize retention-only custody");
  assert.equal(binding.controllerVmId, reviewed.request.retention.controllerVmId, "Private ACME retention belongs to another controller");
  const expiry = Date.parse(reviewed.receiver.expiresAt);
  assert.equal(binding.expiresUnixMs, expiry, "Private ACME retention belongs to another lease");
  assert.equal(binding.preparationSha256, reviewed.receiver.preparationSha256,
    "Private ACME retention belongs to another preparation");
  assert.equal(binding.requestSha256, reviewed.approval.manifestSha256, "Private ACME retention belongs to another request");
  assert.equal(binding.receiverRunId, reviewed.approval.runId, "Private ACME retention belongs to another receiver run");
  assert.equal(binding.receiverAttempt, reviewed.approval.attempt, "Private ACME retention belongs to another receiver attempt");
  assert.equal(binding.memberVmId, reviewed.receiver.memberVmId, "Private ACME retention belongs to another member");
  assert.equal(binding.workflowCommit, reviewed.receiver.workflowCommit, "Private ACME retention belongs to another workflow");
  assert.equal(binding.resourceGroup, reviewed.receiver.resourceGroup, "Private ACME retention belongs to another group");
  assert.equal(binding.subscriptionId, reviewed.subscriptionId, "Private ACME retention belongs to another subscription");
  const archiveName = `tokentimer-agent-${reviewed.request.custody.version}-windows-amd64-qualification-acme-store.tgz`;
  assert.equal(binding.archiveSha256, reviewed.request.entries[archiveName],
    "Private ACME retention belongs to another archive");
  const remaining = expiry - clock();
  assert.ok(remaining > 0, "Original ACME retention lease expired");
  assert.ok(native?.publicKey?.asymmetricKeyType === "ed25519" && typeof native.readBack === "function",
    "Original Ed25519 retention authority and private reader required");
  const storeId = hash(native.publicKey.export({ type: "spki", format: "der" }));
  assert.equal(storeId, approvedSignerSha256, "Private ACME retention signer differs from its approved pin");
  const active = AbortSignal.any([signal, AbortSignal.timeout(Math.min(remaining, 30000))]);
  function current() {
    active.throwIfAborted();
    const now = clock();
    assert.ok(now < expiry, "Original ACME retention lease expired");
    return now;
  }
  function requireReceipt(receipt, contentSha256) {
    assert.match(contentSha256, HASH);
    const receiptId = hash(wire({ stream: "native", binding, storeId, contentSha256 }));
    assert.ok(isDeepStrictEqual(receipt, { receiptId, contentSha256, storeId, flushCompleted: true }),
      "Original private ACME retention receipt differs");
    return receiptId;
  }
  async function reopen(receipt, contentSha256) {
    const receiptId = requireReceipt(receipt, contentSha256);
    const nonce = randomBytes(32).toString("hex");
    const { bytes, signature } = await beforeAbort(active, () => native.readBack({ receiptId, nonce, maxBytes: LIMIT, signal: active }));
    current();
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMIT, "Bounded original ACME private bytes required");
    assert.ok(Buffer.isBuffer(signature) && signature.length === 64 &&
      verify(null, wire({ receiptId, storeId, nonce, contentSha256: hash(bytes) }), native.publicKey, signature),
    "Original private ACME readback signature differs");
    return bytes;
  }
  async function flush(bytes) {
    current();
    assert.equal(typeof native.writeAndFlush, "function", "Original private ACME retention writer required");
    const contentSha256 = hash(bytes);
    const receipt = await beforeAbort(active, () => native.writeAndFlush({ bytes, contentSha256, signal: active }));
    current();
    requireReceipt(receipt, contentSha256);
    return receipt;
  }
  return { binding, current, reopen, flush };
}

// The stock mTLS client and pin already belong to the original admitted role.
// Probe that client with a fresh, non-sensitive record before writing any
// authenticated ARM bootstrap bytes. This helper does not open a transport.
async function retainAcmeStoreOriginalBootstrap({ bootstrapBytes, reviewed, knownPublicRun, clock = Date.now, ...custody }) {
  const retention = bindAcmePrivateRetention({ ...custody, reviewed, clock });
  const projection = projectAcmeStoreBootstrap(bootstrapBytes, { ...reviewed, now: retention.current() }, knownPublicRun);
  const original = Buffer.from(bootstrapBytes);
  await probeRetention(retention, reviewed);
  const originalFlush = await retention.flush(original);
  return { projection, originalFlush };
}

async function probeRetention(retention, reviewed) {
  const probe = wire({ scope: "acme-store-bootstrap-custody-probe-v1", requestSha256: reviewed.approval.manifestSha256,
    nonce: randomBytes(32).toString("hex") });
  const probeReceipt = await retention.flush(probe);
  const reopened = await retention.reopen(probeReceipt, hash(probe));
  assert.ok(reopened.equals(probe), "Original ACME private custody probe differs");
}

async function probeAcmeStorePrivateRetention({ reviewed, clock = Date.now, ...custody }) {
  await probeRetention(bindAcmePrivateRetention({ ...custody, reviewed, clock }), reviewed);
}

async function verifyAcmeStoreBootstrapPrivateReadback({
  projection, reviewed, knownPublicRun, originalFlush, clock = Date.now, ...custody
}) {
  const keys = ["scope", "verdict", "bootstrapSha256", "recipientSha256"];
  if (knownPublicRun !== undefined) keys.push("receiverRunId", "receiverAttempt");
  assert.ok(projection && isDeepStrictEqual(Object.keys(projection).sort(), keys.sort()) &&
    projection.scope === "acme-store-member-bootstrap-public-v1" && projection.verdict === "bootstrap-readback-verified",
  "Expected the allowlisted public ACME bootstrap projection");
  assert.match(projection.recipientSha256, HASH);
  const retention = bindAcmePrivateRetention({ ...custody, reviewed, clock });
  const bytes = await retention.reopen(originalFlush, projection.bootstrapSha256);
  return verifyAcmeStoreBootstrapProjection(projection, bytes, { ...reviewed, now: retention.current() }, knownPublicRun);
}

function pebbleStartupRecord({ reviewed, binding, manifestSha256, ca, challenge, observedUnixMs, now,
  runtimeStartedUnixMs = binding.createdUnixMs }) {
  assert.match(manifestSha256, HASH);
  assert.ok(Number.isSafeInteger(runtimeStartedUnixMs) && binding.createdUnixMs <= runtimeStartedUnixMs &&
    Number.isSafeInteger(observedUnixMs) && runtimeStartedUnixMs <= observedUnixMs && observedUnixMs <= now &&
    observedUnixMs < binding.expiresUnixMs, "Pebble startup observation is outside its live lease");
  const identities = Object.entries({ "pebble.exe": ca, "pebble-challtestsrv.exe": challenge });
  for (const [name, process] of identities) {
    assert.ok(Number.isSafeInteger(process?.pid) && process.pid > 0 && process.pid <= 0xffffffff);
    assert.match(process.createdFileTime, FILETIME);
    const created = BigInt("0x" + process.createdFileTime) / 10000n - WINDOWS_EPOCH_MS;
    assert.ok(created >= BigInt(runtimeStartedUnixMs) && created <= BigInt(observedUnixMs),
      "Original Pebble process creation is outside its startup observation");
    assert.match(process.imageSha256, HASH);
    assert.equal(process.imageSha256, reviewed.request.entries[name], "Pebble startup image differs from the approved request");
  }
  assert.notEqual(ca.pid, challenge.pid, "Pebble startup requires two original processes");
  assert.ok(challenge.createdFileTime <= ca.createdFileTime, "Original Pebble challenge process must start first");
  return {
    scope: "acme-store-original-pebble-startup-v1", requestSha256: reviewed.approval.manifestSha256, manifestSha256,
    memberVmId: reviewed.receiver.memberVmId, preparationSha256: reviewed.receiver.preparationSha256,
    receiverRunId: reviewed.approval.runId, receiverAttempt: reviewed.approval.attempt, observedUnixMs,
    identities: Object.freeze(Object.fromEntries(identities.map(([name, { pid, createdFileTime, imageSha256 }]) =>
      [name, Object.freeze({ pid, createdFileTime, imageSha256 })]))), qualificationPassed: false,
  };
}

// Startup identity only. Continuous isolation and CNG need their separately
// admitted original observers.
async function retainAcmeStorePebbleStartup({ reviewed, manifestSha256, ca, challenge, clock = Date.now, ...custody }) {
  const retention = bindAcmePrivateRetention({ ...custody, reviewed, clock });
  const now = retention.current();
  const bytes = wire(pebbleStartupRecord({ reviewed, binding: retention.binding,
    manifestSha256, ca, challenge, observedUnixMs: now, now }));
  const receipt = await retention.flush(bytes);
  const reopened = await retention.reopen(receipt, hash(bytes));
  assert.ok(reopened.equals(bytes), "Original Pebble startup changed during private readback");
  return receipt;
}

async function verifyAcmeStorePebbleStartupPrivateReadback({ reviewed, manifestSha256, startupReceipt, runtimeStartedUnixMs,
  clock = Date.now, ...custody }) {
  const retention = bindAcmePrivateRetention({ ...custody, reviewed, clock });
  assert.ok(Number.isSafeInteger(runtimeStartedUnixMs), "Original protected Pebble runtime start is required");
  const bytes = await retention.reopen(startupReceipt, startupReceipt?.contentSha256);
  assert.equal(hash(bytes), startupReceipt.contentSha256, "Retained Pebble startup bytes differ from the original receipt");
  const proof = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const expected = pebbleStartupRecord({ reviewed, binding: retention.binding, manifestSha256,
    ca: proof?.identities?.["pebble.exe"], challenge: proof?.identities?.["pebble-challtestsrv.exe"],
    observedUnixMs: proof?.observedUnixMs, runtimeStartedUnixMs, now: retention.current() });
  assert.ok(bytes.equals(wire(expected)), "Retained Pebble startup belongs to another scope, lease or inventory");
  return Object.freeze(expected);
}

module.exports = { probeAcmeStorePrivateRetention, retainAcmeStoreOriginalBootstrap,
  verifyAcmeStoreBootstrapPrivateReadback, retainAcmeStorePebbleStartup, verifyAcmeStorePebbleStartupPrivateReadback };
