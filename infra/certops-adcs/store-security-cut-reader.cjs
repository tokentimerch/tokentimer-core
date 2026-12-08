"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { beforeAbort, checkpointHost, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { createProofOnlySourceRecorder } = require("./store-proof-only-source-attestation.cjs");
const { machineCngOpenProbe } = require("./store-cng-checkpoint-probe.cjs");

const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const RECORD = /^[1-9][0-9]{0,19}$/;
const MAX_BYTES = 8192;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const pin = key => hash(key.export({ type: "spki", format: "der" }));
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function createAuditCutContract(source, { binding, lifetimeId, nativeBinding, logIdentitySha256, startingBookmarkSha256,
  endingSecurityCursor, readerPublicKey, signal, startupNonce }) {
  const cng = source === "cng";
  binding = normalizeBinding(binding);
  assert.match(lifetimeId, ID);
  assert.match(logIdentitySha256, HASH);
  assert.match(startingBookmarkSha256, HASH);
  const { calibrationSha256 } = nativeBinding;
  assert.match(calibrationSha256, HASH);
  const original = Object.freeze({ runId: binding.observationRunId, captureId: binding.captureId,
    candidateSha256: binding.archiveSha256, calibrationSha256 });
  assert.deepEqual(nativeBinding, original, "Original Security calibration differs");
  const start = Object.freeze({ recordId: endingSecurityCursor.recordId, bookmarkSha256: endingSecurityCursor.bookmarkSha256 });
  assert.deepEqual(endingSecurityCursor, start);
  assert.match(start.recordId, RECORD);
  assert.match(start.bookmarkSha256, HASH);
  assert.notEqual(start.bookmarkSha256, startingBookmarkSha256, "Original Security calibration did not advance its bookmark");
  if (cng) assert.match(startupNonce, ID);
  const baselineSha256 = hash(wire({ schema: "certops-adcs-store-" + source + "-baseline-v1", binding, original, lifetimeId,
    logIdentitySha256, startingBookmarkSha256, endingSecurityCursor: start, ...(cng && { startupNonce }) }));
  const sourceKey = readReviewKey(readerPublicKey);
  assert.ok(signal instanceof AbortSignal);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original Security lease required");
  const revoke = new AbortController();
  const lifetime = AbortSignal.any([signal, revoke.signal, AbortSignal.timeout(remaining)]);

  function requestFor(value, ordinal) {
    const host = checkpointHost(value.host);
    const { challenge, previousSha256 } = value;
    assert.match(challenge, HASH);
    assert.match(previousSha256, HASH);
    if (ordinal === 1) assert.equal(previousSha256, baselineSha256, "Original Security baseline differs");
    const request = { binding, host, challenge, sequence: ordinal, source, lifetimeId, previousSha256 };
    assert.deepEqual(value, request, "Security cut changed its original Store binding");
    const nonce = hash(wire({ schema: "certops-adcs-store-" + source + "-cut-challenge-v1", ...request }));
    return { request, nonce };
  }

  function verifyProbe(probe, nonce, previous) {
    const { recordId, bookmarkSha256, eventSha256, receiptId } = probe;
    assert.match(recordId, RECORD);
    assert.ok(BigInt(recordId) > BigInt(previous.recordId), "Original Security cursor did not advance");
    for (const digest of [bookmarkSha256, eventSha256, receiptId]) assert.match(digest, HASH);
    assert.notEqual(bookmarkSha256, previous.bookmarkSha256, "Original Security bookmark did not advance");
    const originalProbe = { scope: cng ? "cng-positive-machine-open-v1" : "security-positive-idle-v1",
      ...original, lifetimeId, nonce, logIdentitySha256,
      afterRecordId: previous.recordId, recordId, eventId: cng ? 5061 : 4688, bookmarkSha256, eventSha256,
      ...(cng && { cng: machineCngOpenProbe(startupNonce, nonce) }) };
    const bytes = wire({ ...originalProbe, receiptId });
    assert.ok(bytes.equals(wire(probe)), "Positive Security delivery changed its original cursor, nonce or log");
    return { bytes, receiptId, retained: wire(originalProbe), cursor: { recordId, bookmarkSha256 } };
  }

  return { start, sourceKey, lifetime, baselineSha256, requestFor, verifyProbe, invalidate: error => revoke.abort(error) };
}

// The original Windows process opened a strict EvtSubscribe bookmark and
// retained and reopened each raw XML delivery before acknowledging it. Its
// protected launcher supplies the same process for startup and every probe.
async function createStoreAuditCutSource(source, { reader, verifyStartup, signCut, ...options }) {
  const { signal, lifetimeId, logIdentitySha256, startingBookmarkSha256 } = options;
  assert.ok(reader?.signal instanceof AbortSignal && reader.signal !== signal, "Original Security process lifetime required");
  assert.equal(reader.lifetimeId, lifetimeId);
  assert.equal(reader.logIdentitySha256, logIdentitySha256);
  assert.equal(reader.startingBookmarkSha256, startingBookmarkSha256);
  if (source === "cng") {
    assert.match(options.startupNonce, ID);
    assert.equal(reader.cngStartupNonce, options.startupNonce, "Original CNG startup and checkpoint must use the same child");
  } else assert.equal(reader.cngStartupNonce, undefined, "The original 4688 source requires its own child");
  for (const method of [verifyStartup, signCut, reader.requireCurrentCursor, reader.readApprovedProbe]) {
    assert.equal(typeof method, "function");
  }
  const contract = createAuditCutContract(source, { ...options, signal: AbortSignal.any([signal, reader.signal]) });
  const startup = await beforeAbort(contract.lifetime, () => verifyStartup({ signal: contract.lifetime }));
  assert.deepEqual(startup.endingSecurityCursor, contract.start, "Protected Security startup cursor differs");
  assert.equal(await beforeAbort(contract.lifetime, () => reader.requireCurrentCursor(contract.start, { signal: contract.lifetime })),
    true, "Original Security process lost its startup cursor");

  let previous = contract.start;
  let ordinal = 1;
  let reading = false;
  const recorder = createProofOnlySourceRecorder({ source, signCut, sourceKey: contract.sourceKey });

  async function read(value, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    try {
      assert.equal(reading, false, "Original Security cut is already in progress");
      reading = true;
      const { request, nonce } = contract.requestFor(value, ordinal);
      const probe = await beforeAbort(active, () => reader.readApprovedProbe({
        challenge: { nonce }, afterRecordId: previous.recordId, signal: active,
      }));
      const { bytes, cursor } = contract.verifyProbe(probe, nonce, previous);
      const evidenceSha256 = hash(bytes);
      const receipt = wire({ schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256, lostRecords: 0 });
      const signature = await beforeAbort(active, () => signCut(Buffer.from(receipt), { signal: active }));
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, contract.sourceKey, signature),
        "Security transport signer differs from the protected role");
      recorder.recordCut({ sequence: request.sequence, challenge: request.challenge, evidenceSha256,
        observedAt: new Date().toISOString() });
      previous = cursor;
      ordinal++;
      return { evidenceBase64: bytes.toString("base64"), receiptBase64: receipt.toString("base64"),
        signatureBase64: signature.toString("base64") };
    } catch (error) {
      contract.invalidate(error);
      throw error;
    } finally {
      reading = false;
    }
  }

  async function attestWindow(request, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    return recorder.attestOperationWindow(request, { signal: active });
  }

  return Object.freeze({
    signal: contract.lifetime,
    handlers: {
      ["/v1/store-" + source + "-cut"]: read,
      ["/v1/store-" + source + "-attest-window"]: attestWindow,
    },
  });
}

// The relay reads the Security role over its pinned transport and reopens the
// exact native probe body with the independent retained store, using a fresh
// challenge and the original cursor bound by the role's startup.
function createStoreAuditCutReader(source, { post, store, reviewerPublicKey, ...options }) {
  assert.equal(typeof post, "function");
  assert.equal(typeof store.readBack, "function");
  const contract = createAuditCutContract(source, options);
  const storeKey = store.publicKey;
  assert.equal(storeKey?.type, "public");
  assert.equal(storeKey.asymmetricKeyType, "ed25519");
  const storeId = pin(storeKey);
  assert.equal(new Set([pin(contract.sourceKey), storeId, pin(readReviewKey(reviewerPublicKey))]).size, 3,
    "Security transport, native retention and runtime reviewer must use distinct keys");
  let previous = contract.start;
  let ordinal = 1;
  let pending = false;

  async function read(value, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    try {
      assert.equal(pending, false, "Original Security cut is awaiting independent readback");
      pending = true;
      const { request } = contract.requestFor(value, ordinal);
      const { evidenceBase64, receiptBase64, signatureBase64, ...extra } =
        await beforeAbort(active, () => post("/v1/store-" + source + "-cut", request, { signal: active }));
      assert.deepEqual(extra, {});
      assert.ok(typeof evidenceBase64 === "string" && evidenceBase64.length > 0 &&
        evidenceBase64.length <= Math.ceil(MAX_BYTES / 3) * 4, "Bounded native Security probe required");
      const bytes = Buffer.from(evidenceBase64, "base64");
      assert.ok(bytes.length > 0 && bytes.length <= MAX_BYTES && bytes.toString("base64") === evidenceBase64,
        "Exact native Security probe bytes required");
      return { bytes, review: { receiptBase64, signatureBase64 } };
    } catch (error) {
      contract.invalidate(error);
      throw error;
    }
  }

  async function verifyEvidence(bytes, value, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    try {
      assert.equal(pending, true, "No Security cut awaiting independent readback");
      assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_BYTES);
      const { nonce } = contract.requestFor(value, ordinal);
      const probe = contract.verifyProbe(parse(bytes), nonce, previous);
      assert.ok(probe.bytes.equals(bytes), "Exact native Security probe bytes changed");
      const readNonce = randomBytes(32).toString("hex");
      const { bytes: retained, signature } = await beforeAbort(active, () => store.readBack({
        receiptId: probe.receiptId, nonce: readNonce, maxBytes: MAX_BYTES, signal: active,
      }));
      assert.ok(Buffer.isBuffer(retained) && retained.equals(probe.retained), "Independent Security probe readback differs");
      const receipt = wire({ receiptId: probe.receiptId, storeId, nonce: readNonce, contentSha256: hash(retained) });
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, storeKey, signature),
        "Independent Security readback signature differs");
      previous = probe.cursor;
      ordinal++;
      pending = false;
      return true;
    } catch (error) {
      contract.invalidate(error);
      throw error;
    }
  }

  async function attestOperationWindow(request, { signal } = {}) {
    const active = signal ? AbortSignal.any([contract.lifetime, signal]) : contract.lifetime;
    active.throwIfAborted();
    return beforeAbort(active, () => post("/v1/store-" + source + "-attest-window", request, { signal: active }));
  }

  return Object.freeze({ lifetimeId: options.lifetimeId, key: options.readerPublicKey, signal: contract.lifetime,
    baselineSha256: contract.baselineSha256, read, verifyEvidence, attestOperationWindow });
}

const createStoreSecurityCutSource = options => createStoreAuditCutSource("security", options);
const createStoreSecurityCutReader = options => createStoreAuditCutReader("security", options);
const createStoreCngCutSource = options => createStoreAuditCutSource("cng", options);
const createStoreCngCutReader = options => createStoreAuditCutReader("cng", options);

module.exports = { createStoreSecurityCutSource, createStoreSecurityCutReader, createStoreCngCutSource, createStoreCngCutReader };
