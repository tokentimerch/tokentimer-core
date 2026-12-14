"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");

const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const RECORD = /^[1-9][0-9]{0,19}$/;
const CONTAINER = /^tokentimer-enr-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const MAX_DELIVERY_BYTES = 96 * 1024;
const bytes = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");
const pin = key => hash(key.export({ type: "spki", format: "der" }));

// The original protected Windows 5061 reader publishes a receipt ID and
// delivery SHA-256 only after retaining the exact {Bookmark, Record, RawXML}
// delivery. This port is for that reader's receipts. The associated creation
// still needs the separate native call signer and the generation verifier.
function createStoreNamedCngAuditPublisher({ binding, lifetimeId, computer, signal, readerSignal, store,
  auditPublicKey, callsPublicKey, signAudit }) {
  binding = normalizeBinding(binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 4 * 60 * 60 * 1000);
  assert.match(lifetimeId, ID);
  assert.match(computer, /^[a-z0-9.-]{1,255}$/);
  assert.ok(signal instanceof AbortSignal && readerSignal instanceof AbortSignal && signal !== readerSignal,
    "Independent original named CNG reader lifetime required");
  assert.equal(typeof signAudit, "function");
  assert.equal(typeof store.readBack, "function");
  const auditKey = readReviewKey(auditPublicKey);
  const storeKey = store.publicKey;
  assert.equal(storeKey?.type, "public");
  assert.equal(storeKey.asymmetricKeyType, "ed25519");
  const storeId = pin(storeKey);
  assert.equal(new Set([pin(auditKey), pin(readReviewKey(callsPublicKey)), storeId]).size, 3,
    "Distinct named CNG audit, call and retention signers required");
  const revoked = new AbortController();
  const lifetime = AbortSignal.any([signal, readerSignal, revoked.signal, AbortSignal.timeout(remaining)]);
  let lastAudit = 0n;
  let pending = false;

  async function publish(scope, reference, { signal }) {
    const active = AbortSignal.any([lifetime, signal]);
    active.throwIfAborted();
    try {
      assert.ok(!pending, "Another named CNG audit delivery is being verified");
      pending = true;
      scope = structuredClone(scope);
      assert.deepEqual(scope.binding, binding);
      assert.equal(scope.lifetimeId, lifetimeId);
      assert.equal(scope.computer, computer);
      assert.match(scope.challenge, HASH);
      assert.match(scope.previousSha256, HASH);
      assert.ok(Number.isSafeInteger(scope.sequence) && scope.sequence > 0);
      assert.match(scope.containerName, CONTAINER);
      assert.match(scope.afterRecordId, RECORD);
      const { receiptId, contentSha256 } = reference;
      assert.match(receiptId, HASH);
      assert.match(contentSha256, HASH);
      const nonce = randomBytes(32).toString("hex");
      const { bytes: retained, signature: reopen } = await beforeAbort(active, () => store.readBack({
        receiptId, nonce, maxBytes: MAX_DELIVERY_BYTES, signal: active,
      }));
      assert.ok(Buffer.isBuffer(retained) && retained.length > 0 && retained.length <= MAX_DELIVERY_BYTES &&
        hash(retained) === contentSha256, "The original Windows CNG audit delivery differs");
      const receipt = bytes({ receiptId, storeId, nonce, contentSha256 });
      assert.ok(Buffer.isBuffer(reopen) && reopen.length === 64 && verify(null, receipt, storeKey, reopen),
        "Fresh independent Windows CNG audit readback signature required");
      const { Bookmark, RawXML, Record, ...extra } =
        JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(retained));
      assert.deepEqual(extra, {});
      assert.equal(Record.id, 5061);
      assert.equal(Record.channel, "Security");
      assert.equal(Record.computer.toLowerCase(), computer);
      assert.match(Record.recordId, RECORD);
      const index = BigInt(Record.recordId);
      assert.ok(index > BigInt(scope.afterRecordId) && index > lastAudit, "The original CNG audit cursor did not advance");
      const fields = Record.fields;
      assert.equal(fields.KeyName, scope.containerName);
      assert.equal(fields.KeyType, "%%2499");
      assert.equal(fields.ProviderName, "Microsoft Software Key Storage Provider");
      assert.equal(fields.SubjectUserSid, "S-1-5-18");
      assert.equal(fields.Operation, "%%2481");
      assert.equal(fields.ReturnCode, "0x0");
      for (const original of [Bookmark, RawXML]) assert.ok(typeof original === "string" && original.length > 0);
      const audit = bytes({ schema: "certops-adcs-store-named-cng-security-v1", scope,
        eventXml: Buffer.from(RawXML).toString("base64"), bookmark: Buffer.from(Bookmark).toString("base64") });
      const auditSignature = await beforeAbort(active, () => signAudit(Buffer.from(audit), { signal: active }));
      active.throwIfAborted();
      assert.ok(Buffer.isBuffer(auditSignature) && auditSignature.length === 64 &&
        verify(null, audit, auditKey, auditSignature), "Original named CNG audit signer required");
      lastAudit = index;
      return Object.freeze({ audit, auditSignature: Buffer.from(auditSignature) });
    } catch (error) {
      revoked.abort(error);
      throw error;
    } finally { pending = false; }
  }

  return Object.freeze({ signal: lifetime, publish });
}

module.exports = { createStoreNamedCngAuditPublisher };
