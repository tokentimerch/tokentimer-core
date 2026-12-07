"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { normalizeBinding, checkpointHost } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { retainCaExportBytes, verifyRetainedNativeBytes } = require("../../tests/e2e/helpers/certops-adcs-store-ca-exports");
const { verifyImmediateRecovery } = require("../../tests/e2e/helpers/certops-adcs-store-recovery-proof");

const SCHEMA = "certops-adcs-store-recovery-completion-v1";
const HASH = /^[a-f0-9]{64}$/;
const RECEIPT_ID = /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/;
const RUN = /^[a-f0-9]{32}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const LIMIT = 3072;
const UNIX_EPOCH_TICKS = 116444736000000000n;
const wire = value => Buffer.from(JSON.stringify(value));
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const json = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function keys(value, names) {
  assert.deepEqual(Object.keys(value).sort(), names.split(" ").sort());
}

function decode(value, limit) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length <= limit && bytes.toString("base64") === value);
  return bytes;
}

function reference(value) {
  keys(value, "receiptId contentSha256");
  assert.match(value.receiptId, RECEIPT_ID);
  assert.match(value.contentSha256, HASH);
  return { receiptId: value.receiptId, contentSha256: value.contentSha256 };
}

function readPhase({ bytes, receiptId, sha256: digest }, phase) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 8192);
  assert.equal(sha256(bytes), digest, "Verified recovery phase readback changed");
  const value = json(bytes);
  assert.ok(bytes.equals(wire(value)) && value.schema === 1 && value.phase === phase,
    "Expected the exact reopened recovery phase");
  return { value, reference: reference({ receiptId, contentSha256: digest }) };
}

function processReceipt(value) {
  keys(value, "observationRunId sha256 host worker");
  assert.match(value.observationRunId, RUN);
  assert.match(value.sha256, HASH);
  for (const original of [value.host, value.worker]) {
    keys(original, "pid createdFileTime exitedFileTime");
    checkpointHost({ pid: original.pid, createdFileTime: original.createdFileTime });
    assert.match(original.exitedFileTime, FILETIME);
    assert.ok(original.createdFileTime < original.exitedFileTime);
  }
  assert.notEqual(value.host.pid, value.worker.pid);
  return value;
}

function completion(value) {
  keys(value, "schema binding completedAt target sources original recovery");
  assert.equal(value.schema, SCHEMA);
  const binding = normalizeBinding(value.binding);
  const { target, sources } = value;
  keys(target, "enrollmentId originalJobId recoveryJobId caManifestSha256 requestId csrSha256 spkiSha256 certificateSha256");
  for (const id of [target.enrollmentId, target.originalJobId, target.recoveryJobId]) assert.match(id, UUID);
  assert.notEqual(target.originalJobId, target.recoveryJobId);
  assert.ok(Number.isInteger(target.requestId) && target.requestId > 0 && target.requestId <= 0x7fffffff);
  for (const hash of [target.caManifestSha256, target.csrSha256, target.spkiSha256, target.certificateSha256]) assert.match(hash, HASH);
  keys(sources, "caBefore caAfter inventory observationsDrained");
  const records = Object.values(sources).map(reference);
  assert.equal(new Set(records.map(record => record.receiptId)).size, 4, "Recovery source receipts were reused");
  assert.equal(new Set(records.map(record => record.contentSha256)).size, 4, "Recovery source bytes were reused");
  const original = processReceipt(value.original);
  const recovery = processReceipt(value.recovery);
  assert.equal(original.observationRunId, binding.observationRunId, "Original observation lifetime differs");
  assert.notEqual(recovery.observationRunId, original.observationRunId, "Recovery observation lifetime was reused");
  assert.notEqual(original.sha256, recovery.sha256, "Process drainage evidence was reused");
  assert.ok(original.host.exitedFileTime <= recovery.host.createdFileTime &&
    original.worker.exitedFileTime <= recovery.host.createdFileTime, "Recovery host started before original drainage");
  assert.match(value.completedAt, UTC);
  const completed = Date.parse(value.completedAt);
  assert.equal(new Date(completed).toISOString(), value.completedAt);
  const ticks = UNIX_EPOCH_TICKS + BigInt(completed) * 10000n;
  assert.ok(ticks >= BigInt("0x" + recovery.host.exitedFileTime) &&
    ticks >= BigInt("0x" + recovery.worker.exitedFileTime) && completed < binding.expiresUnixMs,
  "Authenticated completion is outside the verified drainage or lease window");
  return completed;
}

// Called only from the named native driver after signed CA verification and
// drainage. The recorder returns inventory and terminal bytes only after its
// own write, independent readback and persistence checks.
async function retainStoreRecoveryCompletion({ binding, verifiedCa, caIdentity, caManifestSha256, result,
  recoveryJobId, inventoryReadback, terminalReadback, original, recovery, nativeRetention, now = Date.now }) {
  verifyImmediateRecovery(result);
  binding = normalizeBinding(binding);
  const inventory = readPhase(inventoryReadback, "inventory");
  const terminal = readPhase(terminalReadback, "observations-drained");
  const target = { enrollmentId: result.fault.enrollmentId, originalJobId: result.fault.jobId, recoveryJobId,
    caManifestSha256, requestId: verifiedCa.requestId, csrSha256: caIdentity.csrSha256, spkiSha256: caIdentity.spkiSha256,
    certificateSha256: caIdentity.certificateSha256 };
  assert.equal(target.requestId, caIdentity.requestId);
  assert.equal(String(target.requestId), String(result.caAtFault.requestId), "Original CertSvc RequestId differs");
  assert.equal(target.certificateSha256, result.fault.fingerprintSha256);
  assert.equal(target.spkiSha256, result.fault.csrSpkiSha256);
  assert.deepEqual(inventory.value, { schema: 1, phase: "inventory", candidateSha256: binding.archiveSha256,
    enrollmentId: target.enrollmentId, jobId: target.originalJobId, fingerprintSha256: target.certificateSha256, promotions: 1 },
  "Inventory readback belongs to a different recovery");
  for (const [key, expected] of Object.entries({ candidateSha256: binding.archiveSha256, dnsName: result.dnsName,
    captureId: binding.captureId, initialObservationRunId: original.observationRunId,
    observationRunId: recovery.observationRunId, serviceDrainageSha256: recovery.sha256,
    requestId: String(target.requestId), fingerprintSha256: target.certificateSha256, submissions: 1, keygens: 1, accepts: 1 })) {
    assert.equal(terminal.value[key], expected, "Terminal readback differs in " + key);
  }
  const completedUnixMs = now();
  assert.ok(Number.isSafeInteger(verifiedCa.afterObservedUnixMs) && verifiedCa.afterObservedUnixMs <= completedUnixMs,
    "Completion must follow the original signed CertSvc readback");
  const value = { schema: SCHEMA, binding, completedAt: new Date(completedUnixMs).toISOString(), target,
    sources: { caBefore: reference(verifiedCa.before), caAfter: reference(verifiedCa.after), inventory: inventory.reference,
      observationsDrained: terminal.reference }, original, recovery };
  completion(value);
  const bytes = wire(value);
  assert.ok(bytes.length <= LIMIT);
  const { publicKey, storeId, signal } = nativeRetention;
  assert.equal(storeId, sha256(publicKey.export({ format: "der", type: "spki" })), "Original completion custody key differs");
  const readback = await retainCaExportBytes({ ...nativeRetention, bytes, signal });
  assert.ok(now() < binding.expiresUnixMs, "Recovery lease ended before completion readback");
  return Object.freeze({ receiptId: readback.receiptId, nonce: readback.nonce, storeId,
    bytesBase64: readback.bytes.toString("base64"), signatureBase64: readback.signature.toString("base64"),
    publicKey: publicKey.export({ format: "pem", type: "spki" }) });
}

// The already verified independent trial signature approves the custody key,
// the exact completion readback and the original evidence reviewed off-host.
// The custody signature binds the reopened bytes to their receipt and nonce.
function verifyStoreRecoveryCompletion({ readback, prepared, collectorSha256, nativePublicKey, postAcceptance, reviewed }) {
  keys(readback, "receiptId nonce storeId bytesBase64 signatureBase64 publicKey");
  const key = readReviewKey(readback.publicKey);
  const storeId = sha256(key.export({ format: "der", type: "spki" }));
  assert.equal(storeId, readback.storeId, "Trial completion custody identity differs");
  assert.notEqual(storeId, sha256(readReviewKey(nativePublicKey).export({ format: "der", type: "spki" })),
    "Trial completion custody and reviewer must be independent");
  const bytes = decode(readback.bytesBase64, LIMIT);
  const signature = decode(readback.signatureBase64, 64);
  const { receiptId, nonce } = readback;
  verifyRetainedNativeBytes({ bytes, signature, receiptId, nonce }, { storeId, publicKey: key });
  const value = json(bytes);
  assert.ok(bytes.equals(wire(value)), "Exact recovery completion bytes required");
  const completed = completion(value);
  assert.equal(value.binding.preparationSha256, prepared.preparationDigest, "Recovery completion identifies another preparation");
  assert.equal(value.binding.expiresUnixMs, Date.parse(prepared.expiresAt), "Recovery completion identifies another lease");
  assert.equal(value.binding.collectorSha256, collectorSha256, "Recovery completion identifies another collector");
  assert.ok(completed <= reviewed && Date.parse(postAcceptance.observedAt) < completed,
    "Completion must follow the original post-acceptance observation");
  const { target, sources } = value;
  assert.deepEqual(postAcceptance.sources, { ca: sources.caAfter.contentSha256, controller: sources.inventory.contentSha256,
    member: sources.observationsDrained.contentSha256 }, "Trial recovery sources differ from the original completion readbacks");
  const { accepted } = postAcceptance;
  assert.equal(accepted.requestIdentitySha256, sha256(wire({ caManifestSha256: target.caManifestSha256, requestId: target.requestId })),
    "Trial RequestId differs from the verified CA completion");
  assert.equal(accepted.csrSha256, target.csrSha256);
  assert.equal(accepted.commonCsrLeafKeySpkiSha256, target.spkiSha256);
  assert.equal(accepted.certificateSha256, target.certificateSha256);
  for (const source of Object.values(sources)) assert.notEqual(source.receiptId, receiptId, "Completion must have its own readback");
  return completed;
}

module.exports = { retainStoreRecoveryCompletion, verifyStoreRecoveryCompletion };
