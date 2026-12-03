"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { normalizeBinding, MAX_RETAINED_BYTES } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");

const WRITE = "/v1/store-cut/write";
const REOPEN = "/v1/store-cut/reopen";
const SHA256 = /^[a-f0-9]{64}$/;
const SOURCES = new Set(["ca", "cng", "etw", "security"]);
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

function encodeCut(bytes) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_RETAINED_BYTES,
    "Retained Store cut exceeds its byte bound");
  return bytes.toString("base64");
}

function decodeCut(value) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(MAX_RETAINED_BYTES / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.equal(encodeCut(bytes), value, "Canonical retained cut required");
  return bytes;
}

function readCut(bytes, binding) {
  const cut = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(wire(cut).equals(bytes), "Original canonical cut is required");
  const { claim } = cut;
  assert.equal(claim?.schema, "certops-adcs-store-source-cut-v1");
  assert.deepEqual(claim.binding, binding, "Retained cut is outside the original lease");
  assert.ok(SOURCES.has(claim.source) && Number.isSafeInteger(claim.sequence) && claim.sequence > 0);
  assert.match(claim.challenge, SHA256);
  assert.equal(claim.lostRecords, 0);
  return claim;
}

// Install these routes on the distinct custody host, using the protected mTLS
// server and its original append-and-flush/reopen store. This host alone holds
// the readback signing authority. The runtime relay only receives its PEM.
function createStoreCutCustodyRoutes({ binding, retainedStore, publicKey, signReadback }) {
  binding = normalizeBinding(binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original Store custody lease required");
  const lease = AbortSignal.timeout(remaining);
  const key = readReviewKey(publicKey);
  const storeId = hash(key.export({ type: "spki", format: "der" }));
  assert.equal(typeof signReadback, "function");
  assert.equal(typeof retainedStore.writeAndFlush, "function");
  assert.equal(typeof retainedStore.readBack, "function");

  function requireLease(signal) {
    signal.throwIfAborted();
    assert.ok(Date.now() < binding.expiresUnixMs, "Original Store custody lease expired");
  }

  return {
    [WRITE]: async (body, { signal }) => {
      signal = AbortSignal.any([signal, lease]);
      requireLease(signal);
      assert.deepEqual(Object.keys(body), ["bytes"]);
      const bytes = decodeCut(body.bytes);
      readCut(bytes, binding);
      const contentSha256 = hash(bytes);
      const receipt = await retainedStore.writeAndFlush({ bytes, contentSha256, signal });
      requireLease(signal);
      assert.match(receipt.receiptId, SHA256);
      assert.deepEqual(receipt, { receiptId: receipt.receiptId, contentSha256, storeId, flushCompleted: true });
      return { receiptId: receipt.receiptId };
    },
    [REOPEN]: async (body, { signal }) => {
      signal = AbortSignal.any([signal, lease]);
      requireLease(signal);
      assert.deepEqual(Object.keys(body), ["receiptId"]);
      const { receiptId } = body;
      assert.match(receiptId, SHA256);
      const nonce = randomBytes(32).toString("hex");
      const { bytes, signature } = await retainedStore.readBack({ receiptId, nonce, maxBytes: MAX_RETAINED_BYTES, signal });
      requireLease(signal);
      const evidenceBase64 = encodeCut(bytes);
      const retainedSha256 = hash(bytes);
      const reopen = wire({ receiptId, storeId, nonce, contentSha256: retainedSha256 });
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, reopen, key, signature),
        "Fresh original retention readback signature is invalid");
      const { source, sequence, challenge } = readCut(bytes, binding);
      const receipt = wire({ schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256,
        binding, source, sequence, challenge });
      const signed = await signReadback(Buffer.from(receipt), { signal });
      requireLease(signal);
      assert.ok(Buffer.isBuffer(signed) && signed.length === 64 && verify(null, receipt, key, signed),
        "Retained Store cut signer differs from the custody key");
      return { bytes: evidenceBase64, receiptBase64: receipt.toString("base64"), signatureBase64: signed.toString("base64") };
    },
  };
}

// post is supplied by the protected mTLS client with the custody host and TLS
// peer independently pinned. Caller-side relay verification still compares
// the returned bytes and the signed cut to its exact native source envelope.
function createStoreCutCustodyClient({ post, publicKey }) {
  assert.equal(typeof post, "function");
  readReviewKey(publicKey);
  return Object.freeze({
    publicKey,
    async writeAndFlush(bytes, { signal }) {
      const result = await post(WRITE, { bytes: encodeCut(bytes) }, { signal });
      assert.deepEqual(Object.keys(result), ["receiptId"]);
      assert.match(result.receiptId, SHA256);
      return result.receiptId;
    },
    async readBack(receiptId, { signal }) {
      assert.match(receiptId, SHA256);
      const { bytes, receiptBase64, signatureBase64, ...extra } = await post(REOPEN, { receiptId }, { signal });
      assert.deepEqual(extra, {});
      return { bytes: decodeCut(bytes), review: { receiptBase64, signatureBase64 } };
    },
  });
}

module.exports = { createStoreCutCustodyRoutes, createStoreCutCustodyClient };
