"use strict";

const assert = require("node:assert/strict");
const { createHash, verify } = require("node:crypto");
const { addAbortListener } = require("node:events");
const { beforeAbort, checkpointHost, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { createOriginalStoreStartupVerifier } = require("./store-etw-startup-verifier.cjs");
const { openProtectedEtwCheckpointWire } = require("./store-etw-checkpoint-wire.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { createProofOnlySourceRecorder } = require("./store-proof-only-source-attestation.cjs");

const ROUTE = "/v1/store-etw-cut";
const ATTEST_ROUTE = "/v1/store-etw-attest-window";
const SHA256 = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const MAX_NATIVE_BYTES = 8192;
const MAX_EVIDENCE_BYTES = 12000;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const keyPin = key => hash(key.export({ type: "spki", format: "der" }));
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function readBase64(value, limit) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= limit && bytes.toString("base64") === value, "Original bounded bytes required");
  return bytes;
}

function createEtwCutContract({ binding, memberVmId, nativeBinding, sessionGuid, baselineSha256,
  nativePublicKey, nativeSpkiSha256, readerPublicKey, signal }) {
  binding = normalizeBinding(binding);
  assert.match(memberVmId, GUID);
  assert.match(sessionGuid, GUID);
  assert.match(baselineSha256, SHA256);
  const { LifetimeID: lifetimeId, ControllerIdentitySHA256 } = nativeBinding;
  assert.match(lifetimeId, ID);
  assert.match(ControllerIdentitySHA256, SHA256);
  const original = Object.freeze({ VMID: memberVmId, RunID: binding.observationRunId, CaptureID: binding.captureId,
    LifetimeID: lifetimeId, CandidateSHA256: binding.archiveSha256, ControllerIdentitySHA256 });
  assert.deepEqual(nativeBinding, original);
  const nativeKey = readReviewKey(nativePublicKey);
  const readerKey = readReviewKey(readerPublicKey);
  assert.match(nativeSpkiSha256, SHA256);
  assert.equal(keyPin(nativeKey), nativeSpkiSha256, "Native ETW signer differs from its approved pin");
  assert.ok(!nativeKey.equals(readerKey), "Native ETW and source transport signers must differ");
  assert.ok(signal instanceof AbortSignal);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original ETW cut lease required");
  const invalid = new AbortController();
  const lifetime = AbortSignal.any([signal, invalid.signal, AbortSignal.timeout(remaining)]);

  function requireRequest(request) {
    const host = checkpointHost(request.host);
    const { challenge, sequence, previousSha256 } = request;
    assert.match(challenge, SHA256);
    assert.ok(Number.isSafeInteger(sequence) && sequence > 0);
    assert.match(previousSha256, SHA256);
    if (sequence === 1) assert.equal(previousSha256, baselineSha256, "The retained ETW baseline differs");
    const cut = { binding, host, challenge, sequence, source: "etw", lifetimeId, previousSha256 };
    assert.deepEqual(request, cut, "ETW cut changed its original Store binding");
    // The existing native signature commits to the complete Store request
    // through its nonce. It remains an original native witness envelope.
    const nonce = hash(wire({ schema: "certops-adcs-store-etw-cut-challenge-v1", ...cut, sessionGuid }));
    const nativeRequest = Object.freeze({ Binding: original, Sequence: sequence, Nonce: nonce });
    return { cut, nativeRequest };
  }

  function verifyNative({ bytes, signature }, request) {
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_NATIVE_BYTES);
    assert.ok(Buffer.isBuffer(signature) && signature.length === 64, "Original native ETW signature is required");
    bytes = Buffer.from(bytes);
    signature = Buffer.from(signature);
    assert.ok(verify(null, bytes, nativeKey, signature),
      "Original native ETW signature is invalid");
    const { Sample, ...challenge } = parse(bytes);
    assert.deepEqual(challenge, { Scope: "native-etw-window-v1", ...request });
    assert.equal(Sample.RunID, binding.observationRunId);
    assert.equal(Sample.SessionName, "TokenTimer-NamedADCS-" + binding.observationRunId);
    assert.ok([sessionGuid, "{" + sessionGuid + "}"].includes(Sample.SessionGUID.toLowerCase()), "Original ETW session differs");
    assert.ok(Number.isInteger(Sample.Mode) && Sample.Mode >= 0 && Sample.Mode <= 0xffffffff &&
      (Sample.Mode & 0x10000100) === 0x10000100,
      "The original shared-buffer realtime ETW session is required");
    for (const counter of ["EventsLost", "LogBuffersLost", "RealTimeBuffersLost"]) {
      assert.equal(Sample[counter], 0, "Original native ETW capture reported loss");
    }
    assert.match(Sample.QueryStarted, TIMESTAMP);
    assert.match(Sample.QueryCompleted, TIMESTAMP);
    const started = Date.parse(Sample.QueryStarted);
    const ended = Date.parse(Sample.QueryCompleted);
    assert.ok(Number.isFinite(started) && Number.isFinite(ended) && started <= ended && ended - started <= 750,
      "Original native ETW collection time is invalid");
    return { bytes, signature, observedAt: new Date(ended).toISOString() };
  }

  return { nativeKey, readerKey, nativeSpkiSha256, lifetime, lifetimeId, requireRequest, verifyNative,
    invalidate: error => invalid.abort(error) };
}

// Install on the protected ETW reader role using its pinned mTLS transport.
// ReadCheckpoint belongs to the original Go ProtectedEtwLaunch. Only this role
// can sign the outer source cut, after verifying its separate native witness.
function createStoreEtwCutSource({ readNativeCheckpoint, signCut, ...options }) {
  assert.equal(typeof readNativeCheckpoint, "function");
  assert.equal(typeof signCut, "function");
  const contract = createEtwCutContract(options);
  const recorder = createProofOnlySourceRecorder({ source: "etw", signCut, sourceKey: contract.readerKey });
  let sequence = 0;
  let pending = false;

  async function read(request, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    try {
      assert.equal(pending, false, "Overlapping ETW cut request");
      pending = true;
      const { cut, nativeRequest } = contract.requireRequest(request);
      assert.equal(cut.sequence, sequence + 1, "Original ETW sequence changed");
      const packet = await beforeAbort(active, () => readNativeCheckpoint(nativeRequest, { signal: active }));
      const { bytes, signature, observedAt } = contract.verifyNative(packet, nativeRequest);
      const evidence = wire({ nativeSpkiSha256: contract.nativeSpkiSha256, nativeBytes: bytes.toString("base64"),
        nativeSignature: signature.toString("base64") });
      const evidenceSha256 = hash(evidence);
      const receipt = wire({ schema: "certops-adcs-store-source-cut-v1", ...cut, evidenceSha256, lostRecords: 0 });
      const signed = await beforeAbort(active, () => signCut(Buffer.from(receipt), { signal: active }));
      active.throwIfAborted();
      assert.ok(Buffer.isBuffer(signed) && signed.length === 64 && verify(null, receipt, contract.readerKey, signed),
        "ETW source cut signer differs from its approved key");
      recorder.recordCut({ sequence: cut.sequence, challenge: cut.challenge, evidenceSha256, observedAt });
      sequence++;
      return { evidenceBase64: evidence.toString("base64"), receiptBase64: receipt.toString("base64"),
        signatureBase64: signed.toString("base64") };
    } catch (error) {
      contract.invalidate(error);
      throw error;
    } finally {
      pending = false;
    }
  }

  async function attestWindow(request, { signal }) {
    const active = AbortSignal.any([contract.lifetime, signal]);
    active.throwIfAborted();
    return recorder.attestOperationWindow(request, { signal: active });
  }

  return Object.freeze({ signal: contract.lifetime, handlers: { [ROUTE]: read, [ATTEST_ROUTE]: attestWindow } });
}

// The admitted native role owns these inherited pipes and the original ETW launch.
function openProtectedStoreEtwCutSource({ checkpointInput, checkpointOutput, ...options }) {
  const connection = openProtectedEtwCheckpointWire({
    input: checkpointInput, output: checkpointOutput, signal: options.signal,
  });
  try {
    const source = createStoreEtwCutSource({
      ...options, signal: connection.signal, readNativeCheckpoint: connection.readNativeCheckpoint,
    });
    addAbortListener(source.signal, connection.close);
    return Object.freeze({ ...source, close: connection.close });
  } catch (error) {
    connection.close();
    throw error;
  }
}

// Install on the relay using the original role's pinned peer and lifetime.
// Startup must match original open handle identities and a signed, freshly
// reopened native ETW start. Native health counters alone cannot admit a cut.
function createStoreEtwCutReader({ post, startup, reviewerPublicKey, ...options }) {
  assert.equal(typeof post, "function");
  const contract = createEtwCutContract(options);
  const { nativeBinding, sessionGuid, readerPublicKey, baselineSha256 } = options;
  const binding = normalizeBinding(options.binding);
  const { window, store, readStartupEvent, readOriginalHandles } = startup;
  assert.equal(window.sessionGuid, sessionGuid);
  assert.equal(window.controllerSha256, nativeBinding.ControllerIdentitySHA256);
  const keys = [contract.nativeKey, contract.readerKey, store.publicKey, readReviewKey(reviewerPublicKey)];
  assert.equal(new Set(keys.map(keyPin)).size, keys.length, "Native ETW, transport, retention and runtime reviewer roles must differ");
  const storeId = keyPin(store.publicKey);
  let startupReceipt;
  const verifyStartup = createOriginalStoreStartupVerifier({
    binding: { vmId: nativeBinding.VMID, captureId: nativeBinding.CaptureID, observationRunId: nativeBinding.RunID,
      candidateArchiveSha256: nativeBinding.CandidateSHA256 },
    window, signal: contract.lifetime, etwKey: contract.nativeKey, store, readStartupEvent, readOriginalHandles,
    onVerified(receipt) {
      const contentSha256 = receipt.contentSha256;
      assert.equal(receipt.receiptId, hash(wire({ stream: "native", binding, storeId, contentSha256 })),
        "Original ETW startup receipt ID differs from the retained native bytes");
      startupReceipt = receipt;
    },
  });
  let pending = false;
  let startedNonce;

  function signalFor(signal) {
    return AbortSignal.any([contract.lifetime, signal]);
  }

  async function read(request, { signal }) {
    const active = signalFor(signal);
    active.throwIfAborted();
    try {
      assert.ok(!pending && startedNonce === undefined, "Original ETW cut is already pending validation");
      pending = true;
      const { cut, nativeRequest } = contract.requireRequest(request);
      const { pid, createdFileTime } = cut.host;
      const client = { processId: pid, creationFileTime: BigInt("0x" + createdFileTime).toString(),
        imagePath: window.approvedImagePath };
      const [packet, verified] = await Promise.all([
        beforeAbort(active, () => post(ROUTE, cut, { signal: active })),
        beforeAbort(active, () => verifyStartup(client, { signal: active })),
      ]);
      active.throwIfAborted();
      assert.equal(verified, true);
      const { evidenceBase64, receiptBase64, signatureBase64, ...extra } = packet;
      assert.deepEqual(extra, {});
      const evidence = readBase64(evidenceBase64, MAX_EVIDENCE_BYTES);
      startedNonce = nativeRequest.Nonce;
      return { bytes: evidence, review: { receiptBase64, signatureBase64 } };
    } catch (error) {
      contract.invalidate(error);
      throw error;
    } finally {
      pending = false;
    }
  }

  function verifyEvidence(evidence, request, { signal }) {
    const active = signalFor(signal);
    active.throwIfAborted();
    try {
      const { nativeRequest } = contract.requireRequest(request);
      assert.equal(startedNonce, nativeRequest.Nonce, "Original ETW startup verification for this cut is unavailable");
      assert.ok(Buffer.isBuffer(evidence) && evidence.length > 0 && evidence.length <= MAX_EVIDENCE_BYTES);
      const packet = parse(evidence);
      const { nativeSpkiSha256, nativeBytes, nativeSignature } = packet;
      assert.ok(wire({ nativeSpkiSha256, nativeBytes, nativeSignature }).equals(evidence), "Original ETW envelope differs");
      assert.equal(nativeSpkiSha256, contract.nativeSpkiSha256);
      contract.verifyNative({ bytes: readBase64(nativeBytes, MAX_NATIVE_BYTES), signature: readBase64(nativeSignature, 64) }, nativeRequest);
      active.throwIfAborted();
      startedNonce = undefined;
      return true;
    } catch (error) {
      contract.invalidate(error);
      throw error;
    }
  }

  async function attestOperationWindow(request, { signal } = {}) {
    const active = signal ? signalFor(signal) : contract.lifetime;
    active.throwIfAborted();
    return beforeAbort(active, () => post(ATTEST_ROUTE, request, { signal: active }));
  }

  return Object.freeze({ lifetimeId: contract.lifetimeId, signal: contract.lifetime, key: readerPublicKey,
    baselineSha256, read, verifyEvidence, attestOperationWindow, get startupReceipt() { return startupReceipt; } });
}

module.exports = { createStoreEtwCutSource, openProtectedStoreEtwCutSource, createStoreEtwCutReader };
