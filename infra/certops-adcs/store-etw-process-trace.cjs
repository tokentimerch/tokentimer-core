"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const { addAbortListener } = require("node:events");

const { beforeAbort, normalizeBinding, writeFrame } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");

const SCOPE = "certops-adcs-store-native-process-trace-v1";
const MAX_WINDOW_BYTES = 4 * 1024 * 1024;
const MAX_FRAME_BYTES = Math.ceil(MAX_WINDOW_BYTES / 3) * 4 + 16384;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const FILE_TIME = /^[0-7][a-f0-9]{15}$/;
const ORDINAL = /^[1-9][0-9]{0,19}$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

// Separate inherited pipe from the same admitted native ETW process. The
// native signer binds arm and final transport replies. Final evidence is
// independently reopened by the existing process drainage verifier.
function openProtectedStoreProcessTrace({ input, output, binding, signal, nativePublicKey, nativeSpkiSha256,
  expectedComputer, expectedSessionGuid }) {
  binding = normalizeBinding(binding);
  assert.ok(input?.writable && output?.readable && signal instanceof AbortSignal);
  assert.match(nativeSpkiSha256, HASH);
  assert.equal(sha256(readReviewKey(nativePublicKey).export({ type: "spki", format: "der" })), nativeSpkiSha256);
  assert.match(expectedSessionGuid, GUID);
  assert.ok(typeof expectedComputer === "string" && expectedComputer.length > 0 && expectedComputer.length <= 255);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original process trace lease required");
  const invalid = new AbortController();
  const owner = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
  const lifetime = AbortSignal.any([owner, invalid.signal]);
  lifetime.throwIfAborted();

  const anchor = Object.freeze({ observationRunId: binding.observationRunId, sessionGuid: expectedSessionGuid,
    afterOrdinal: "0", computer: expectedComputer });
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  const terminal = Promise.withResolvers();
  let chunks = [], size = 0, pending, state = "arming", finalAuthenticated = false, ended = false;

  function stop(error) {
    if (invalid.signal.aborted) return;
    invalid.abort(error);
    revoked[Symbol.dispose]();
    input.destroy();
    if (output !== input) output.destroy();
  }

  const revoked = addAbortListener(owner, () => stop(owner.reason));
  input.on("error", stop);
  output.on("error", stop);
  input.once("close", () => {
    if (state !== "draining" && state !== "settled") stop(new Error("Original process trace input closed"));
  });
  output.once("end", () => {
    if (!finalAuthenticated) return stop(new Error("Original process trace ended before an authenticated final cut"));
    ended = true;
    terminal.resolve();
  });
  output.once("close", () => {
    if (!ended) stop(new Error("Original process trace output closed without a final EOF"));
  });

  function decode(frame, request) {
    const { receiptBase64, signatureBase64, windowBase64, ...names } = JSON.parse(utf8.decode(frame));
    assert.deepEqual(names, {});
    const receipt = readSignedReview({ receiptBase64, signatureBase64, publicKey: nativePublicKey });
    const expected = { scope: SCOPE, kind: request.kind, binding, nonce: request.nonce, anchor };
    if (request.kind === "arm") {
      assert.equal(windowBase64, undefined, "Original ETW arm contained terminal data");
      assert.deepEqual(receipt, expected, "Original ETW arm differs from the approved run and session");
      return anchor;
    }
    assert.ok(typeof windowBase64 === "string" && windowBase64.length <= Math.ceil(MAX_WINDOW_BYTES / 3) * 4);
    const windowBytes = Buffer.from(windowBase64, "base64");
    assert.ok(windowBytes.length > 0 && windowBytes.length <= MAX_WINDOW_BYTES && windowBytes.toString("base64") === windowBase64,
      "Expected bounded exact original final ETW bytes");
    assert.deepEqual(receipt, { ...expected, lossFileTime: request.lossFileTime, windowSha256: sha256(windowBytes) },
      "Final ETW reply differs from its original request or native bytes");
    const window = JSON.parse(utf8.decode(windowBytes));
    assert.deepEqual(Object.keys(window).sort(), [
      "afterOrdinal", "computer", "events", "finalDrainProven", "loss", "sessionGuid", "throughOrdinal",
    ]);
    assert.equal(window.sessionGuid, anchor.sessionGuid);
    assert.equal(window.afterOrdinal, anchor.afterOrdinal);
    assert.equal(window.computer, anchor.computer);
    assert.equal(window.finalDrainProven, true);
    assert.deepEqual(window.loss, { events: 0, logBuffers: 0, realtimeBuffers: 0 });
    assert.match(window.throughOrdinal, ORDINAL);
    assert.ok(Array.isArray(window.events) && window.events.length > 0 && window.events.length <= 65536 &&
      BigInt(window.throughOrdinal) === BigInt(window.events.length) &&
      window.events.every((event, index) => event.recordId === String(index + 1)),
    "Original ETW final delivery omitted or reordered native records");
    return { window, windowBytes, expectedNonce: request.nonce, signedReceipt: { receiptBase64, signatureBase64 } };
  }

  output.on("data", chunk => {
    if (lifetime.aborted) return;
    try {
      assert.ok(pending && !pending.replied && Buffer.isBuffer(chunk) && size + chunk.length <= MAX_FRAME_BYTES,
        "Unexpected or oversized original process trace frame");
      const newline = chunk.indexOf(10);
      if (newline === -1) {
        size += chunk.length;
        chunks.push(chunk);
        return;
      }
      assert.equal(newline, chunk.length - 1, "Unexpected data after the original process trace frame");
      chunks.push(chunk.subarray(0, newline));
      const value = decode(Buffer.concat(chunks, size + newline), pending.request);
      size = 0;
      chunks = [];
      pending.replied = true;
      finalAuthenticated = pending.request.kind === "final";
      pending.resolve(value);
    } catch (error) { stop(error); }
  });

  async function request(kind, extra, active) {
    active.throwIfAborted();
    assert.equal(pending, undefined);
    const payload = { scope: SCOPE, kind, binding, nonce: randomBytes(32).toString("hex"), ...extra };
    const reply = Promise.withResolvers();
    pending = { request: payload, resolve: reply.resolve, replied: false };
    try {
      const [result] = await beforeAbort(active, () => Promise.all([reply.promise, writeFrame(input, Buffer.from(JSON.stringify(payload)))]));
      active.throwIfAborted();
      return result;
    } finally { pending = undefined; }
  }

  const ready = request("arm", {}, AbortSignal.any([lifetime, AbortSignal.timeout(6000)])).then(value => {
    state = "armed";
    return value;
  });
  void ready.catch(stop);

  async function readFinalCut({ binding: expected, lossFileTime, signal: attempt, onAuthenticatedReceipt }) {
    try {
      assert.deepEqual(expected, binding, "Final process trace requested another campaign");
      assert.match(lossFileTime, FILE_TIME);
      assert.ok(attempt instanceof AbortSignal);
      const active = AbortSignal.any([lifetime, attempt, AbortSignal.timeout(5000)]);
      await beforeAbort(active, () => ready);
      assert.equal(state, "armed", "Original process trace was already finalized");
      state = "draining";
      const { window, windowBytes, expectedNonce, signedReceipt } = await request("final", { anchor, lossFileTime }, active);
      await beforeAbort(active, () => terminal.promise);
      active.throwIfAborted();
      state = "settled";
      onAuthenticatedReceipt?.(signedReceipt, Buffer.from(windowBytes), expectedNonce);
      return window;
    } catch (error) { stop(error); throw error; }
  }

  return Object.freeze({ signal: lifetime, ready, readFinalCut,
    close: () => stop(new Error("Original process trace closed")) });
}

module.exports = { openProtectedStoreProcessTrace };
