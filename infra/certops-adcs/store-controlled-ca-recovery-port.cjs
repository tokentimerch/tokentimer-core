"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { setTimeout: delay } = require("node:timers/promises");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { validateStoreControlledCaCampaign } = require("./store-controlled-ca-evidence.cjs");
const { storeCaExportPhases } = require("./store-controlled-ca-export-review.cjs");
const { openStoreCaLocalRecoveryProducer } = require("./store-controlled-ca-local-producer.cjs");

const SCOPE = "certops-adcs-store-ca-product-export-port-v1";
const FRAME_LIMIT = 44999;
const BLOCK_BYTES = 24 * 1024;
// Reserve the existing native retention envelope length and signature space.
const EXPORT_LIMIT = 400 * 1024 - 4098;
const MAX_ENVELOPE_BYTES = 4096;
const HASH = /^[a-f0-9]{64}$/;
const ROLE_ID = /^[a-f0-9]{32}$/;
const POLL_MS = 75;
const PRODUCT_TIMEOUT_MS = 40000;
const RESPONSE_FIELDS = Object.freeze({ pending: [], header: ["length", "blocks", "contentSha256", "envelope"], block: ["bytes"] });
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function readFrame(text, limit) {
  assert.ok(typeof text === "string" && text.length >= 2 && text.length <= limit && /^[\x20-\x7e]+$/.test(text),
    "Expected one bounded product CA frame");
  const frame = JSON.parse(text);
  assert.ok(text === JSON.stringify(frame), "Expected canonical product CA frame");
  return frame;
}

function openPortLease({ binding, campaign, lifetimeId, signal, now = Date.now, scenario = "recover-issued" }) {
  binding = normalizeBinding(binding);
  campaign = Object.freeze({ ...campaign });
  const phases = storeCaExportPhases(scenario);
  validateStoreControlledCaCampaign(campaign, scenario);
  assert.equal(campaign.expiresUnixMs, binding.expiresUnixMs);
  assert.match(lifetimeId, ROLE_ID);
  assert.ok(signal instanceof AbortSignal);
  function live() {
    signal.throwIfAborted();
    const current = now();
    assert.ok(current >= campaign.notBeforeUnixMs && current < binding.expiresUnixMs, "Original CA product lease ended");
    return current;
  }
  const fixed = { scope: SCOPE, lifetimeId, preparationSha256: binding.preparationSha256, manifestSha256: campaign.manifestSha256,
    ...(scenario === "approve-pending" && { scenario }) };
  function readChallenge({ challenge, issuedUnixMs, phase }, expectedPhase) {
    const current = live();
    assert.ok(expectedPhase && phase === expectedPhase, "Product CA phases must be consecutive");
    assert.match(challenge, HASH);
    assert.ok(Number.isSafeInteger(issuedUnixMs) && issuedUnixMs >= campaign.notBeforeUnixMs &&
      issuedUnixMs <= current && current - issuedUnixMs <= 60000, "Expected a fresh original CA product challenge");
    return { challenge, issuedUnixMs, phase };
  }
  live();
  return { fixed, live, readChallenge, phases };
}

function validateEnvelope(envelope) {
  assert.deepEqual(Object.keys(envelope ?? {}).sort(), ["receiptBase64", "signatureBase64"]);
  assert.equal(typeof envelope.receiptBase64, "string");
  assert.equal(typeof envelope.signatureBase64, "string");
  const receipt = Buffer.from(envelope.receiptBase64, "base64");
  assert.ok(receipt.length > 0 && receipt.toString("base64") === envelope.receiptBase64);
  const signature = Buffer.from(envelope.signatureBase64, "base64");
  assert.ok(signature.length === 64 && signature.toString("base64") === envelope.signatureBase64);
  assert.ok(Buffer.byteLength(JSON.stringify(envelope)) <= MAX_ENVELOPE_BYTES);
}

function encodeFrame(frame) {
  const text = JSON.stringify(frame);
  assert.ok(text.length <= FRAME_LIMIT && /^[\x20-\x7e]+$/.test(text));
  return text;
}

// Bind only the producer that was opened inside the original CA role. The
// remote request carries no CA name, request ID, script name or access grant.
function createStoreCaProductExportCommand({ captureOriginal, ...options }) {
  assert.equal(typeof captureOriginal, "function");
  const stop = new AbortController();
  const signal = AbortSignal.any([options.signal, stop.signal]);
  const lease = openPortLease({ ...options, signal });
  const challenges = new Set();
  let phaseIndex = 0, current;
  return function handle(frame) {
    try {
      const input = readFrame(frame, 4095);
      const challenge = lease.readChallenge(input, lease.phases[phaseIndex]);
      const request = { ...lease.fixed, ...challenge, operation: input.operation, index: input.index };
      assert.deepEqual(input, request, "Product CA request differs from the approved role and manifest");
      const reply = { ...lease.fixed, ...challenge, index: input.index };
      if (input.operation === "begin") {
        assert.ok(input.index === -1 && !current && !challenges.has(challenge.challenge), "Original CA export already requested");
        challenges.add(challenge.challenge);
        const run = current = { challenge, nextIndex: -1, bytes: undefined, failed: false };
        const active = AbortSignal.any([signal, AbortSignal.timeout(PRODUCT_TIMEOUT_MS)]);
        // Return a bounded acknowledgement to the role's existing pipe. Its
        // ordinary audit-cut loop remains available while CertView works.
        void beforeAbort(active, () => captureOriginal(challenge, { signal: active })).then(result => {
          lease.live();
          assert.ok(Buffer.isBuffer(result.bytes) && result.bytes.length > 0 && result.bytes.length <= EXPORT_LIMIT,
            "Original CA export exceeds the retained byte budget");
          validateEnvelope(result.envelope);
          run.bytes = Buffer.from(result.bytes);
          run.envelope = Object.freeze({ ...result.envelope });
          run.contentSha256 = sha256(run.bytes);
          run.blocks = Math.ceil(run.bytes.length / BLOCK_BYTES);
        }).catch(() => { run.failed = true; });
        return encodeFrame({ ...reply, type: "pending" });
      }
      assert.equal(input.operation, "read", "Unknown product CA operation");
      assert.ok(current && !current.failed, "Original CA export unavailable");
      assert.deepEqual(current.challenge, challenge, "Product CA export challenge changed");
      assert.equal(input.index, current.nextIndex, "Product CA export block cannot be skipped or replayed");
      if (!current.bytes) return encodeFrame({ ...reply, type: "pending" });
      if (current.nextIndex === -1) {
        current.nextIndex = 0;
        return encodeFrame({ ...reply, type: "header", length: current.bytes.length, blocks: current.blocks,
          contentSha256: current.contentSha256, envelope: current.envelope });
      }
      const from = current.nextIndex * BLOCK_BYTES;
      const bytes = current.bytes.subarray(from, from + BLOCK_BYTES).toString("base64");
      current.nextIndex++;
      if (current.nextIndex === current.blocks) {
        phaseIndex++;
        current = undefined;
      }
      return encodeFrame({ ...reply, type: "block", bytes });
    } catch {
      stop.abort();
      current = undefined;
      throw new Error("Original CA product command refused");
    }
  };
}

// A protected caller supplies the already-verified product identity from the
// original checkpoint. It is used locally and never taken from a wire frame.
async function openOriginalCaProductExportCommand(options) {
  const producer = await openStoreCaLocalRecoveryProducer(options);
  return createStoreCaProductExportCommand({ ...options, lifetimeId: options.reader.lifetimeId, captureOriginal: producer.capture });
}

// Connects only to the explicitly reviewed restricted product command. The
// caller passes this capture function to the existing retained CA proof, which
// independently verifies the original CA signature before retaining bytes.
function openStoreCaProductExportCapture({ exchange, ...options }) {
  assert.equal(typeof exchange, "function");
  const stop = new AbortController();
  const signal = AbortSignal.any([options.signal, stop.signal]);
  const lease = openPortLease({ ...options, signal });
  const challenges = new Set();
  let phaseIndex = 0, busy = false;
  return async function captureOriginal(input, { signal: attempt }) {
    const phase = lease.phases[phaseIndex];
    assert.ok(!busy && phase, "Original CA product capture is unavailable");
    busy = true;
    try {
      const challenge = lease.readChallenge(input, phase);
      assert.deepEqual(input, challenge);
      assert.ok(!challenges.has(challenge.challenge), "Original CA challenge was reused");
      challenges.add(challenge.challenge);
      const active = AbortSignal.any([signal, attempt, AbortSignal.timeout(PRODUCT_TIMEOUT_MS)]);
      async function send(operation, index) {
        lease.live();
        const context = { ...lease.fixed, ...challenge };
        const response = await beforeAbort(active, () => exchange(encodeFrame({ ...context, operation, index }), { signal: active }));
        lease.live();
        const reply = readFrame(response, FRAME_LIMIT);
        for (const [key, value] of Object.entries({ ...context, index })) assert.equal(reply[key], value);
        assert.ok(Object.hasOwn(RESPONSE_FIELDS, reply.type), "Unknown CA product response type");
        assert.deepEqual(Object.keys(reply).sort(), [...Object.keys(context), "index", "type", ...RESPONSE_FIELDS[reply.type]].sort());
        return reply;
      }
      assert.equal((await send("begin", -1)).type, "pending");
      let header = await send("read", -1);
      while (header.type === "pending") {
        await delay(POLL_MS, undefined, { signal: active });
        header = await send("read", -1);
      }
      assert.equal(header.type, "header");
      assert.match(header.contentSha256, HASH);
      assert.ok(Number.isInteger(header.length) && header.length > 0 && header.length <= EXPORT_LIMIT);
      assert.equal(header.blocks, Math.ceil(header.length / BLOCK_BYTES));
      validateEnvelope(header.envelope);
      const blocks = [];
      for (let index = 0; index < header.blocks; index++) {
        const block = await send("read", index);
        assert.equal(block.type, "block");
        assert.equal(typeof block.bytes, "string");
        const bytes = Buffer.from(block.bytes, "base64");
        assert.ok(bytes.length === Math.min(BLOCK_BYTES, header.length - index * BLOCK_BYTES) &&
          bytes.toString("base64") === block.bytes, "The original CA export block differs");
        blocks.push(bytes);
      }
      const bytes = Buffer.concat(blocks, header.length);
      assert.equal(sha256(bytes), header.contentSha256, "Original CA export digest differs after transport");
      phaseIndex++;
      return { bytes, envelope: header.envelope };
    } catch {
      stop.abort();
      throw new Error("The original CA product export could not be transferred");
    } finally { busy = false; }
  };
}

module.exports = { createStoreCaProductExportCommand, openOriginalCaProductExportCommand, openStoreCaProductExportCapture };
