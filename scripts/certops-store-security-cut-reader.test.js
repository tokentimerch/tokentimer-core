"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { test } = require("node:test");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");
const { createStoreSecurityCutReader, createStoreSecurityCutSource } = require("../infra/certops-adcs/store-security-cut-reader.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const exported = key => key.export({ format: "pem", type: "spki" });

async function setup({ staleProbe = false, changedStoreBytes = false } = {}) {
  const sourceKeys = generateKeyPairSync("ed25519");
  const retentionKeys = generateKeyPairSync("ed25519");
  const reviewerKeys = generateKeyPairSync("ed25519");
  const original = new AbortController();
  const lease = new AbortController();
  const binding = { archiveSha256: hash("agent"), collectorSha256: hash("collector"), preparationSha256: hash("preparation"),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const nativeBinding = { runId: binding.observationRunId, captureId: binding.captureId, candidateSha256: binding.archiveSha256,
    calibrationSha256: hash("original verified startup") };
  const endingSecurityCursor = { recordId: "152", bookmarkSha256: hash("ending bookmark") };
  const options = { binding, nativeBinding, endingSecurityCursor, lifetimeId: "3".repeat(32), logIdentitySha256: hash("original log"),
    startingBookmarkSha256: hash("starting bookmark"), readerPublicKey: exported(sourceKeys.publicKey), signal: lease.signal };
  const retained = new Map();
  const readNonces = [];
  let started = false;
  const source = await createStoreSecurityCutSource({ ...options,
    async verifyStartup() {
      return { endingSecurityCursor };
    },
    reader: {
      signal: original.signal, lifetimeId: options.lifetimeId, logIdentitySha256: options.logIdentitySha256,
      startingBookmarkSha256: options.startingBookmarkSha256,
      async requireCurrentCursor(cursor) {
        assert.deepEqual(cursor, endingSecurityCursor);
        started = true;
        return true;
      },
      async readApprovedProbe({ challenge, afterRecordId }) {
        assert.equal(started, true);
        const recordId = staleProbe ? afterRecordId : (BigInt(afterRecordId) + 1n).toString();
        const body = { scope: "security-positive-idle-v1", ...nativeBinding, lifetimeId: options.lifetimeId, nonce: challenge.nonce,
          logIdentitySha256: options.logIdentitySha256, afterRecordId, recordId, eventId: 4688,
          bookmarkSha256: hash(recordId), eventSha256: hash("event" + recordId) };
        const receiptId = hash(wire(body));
        retained.set(receiptId, wire(body));
        return { ...body, receiptId };
      },
    },
    signCut: async bytes => sign(null, bytes, sourceKeys.privateKey),
  });
  const reader = createStoreSecurityCutReader({ ...options, signal: source.signal, reviewerPublicKey: exported(reviewerKeys.publicKey),
    post: (route, ...args) => source.handlers[route](...args),
    store: {
      publicKey: retentionKeys.publicKey,
      async readBack({ receiptId, nonce }) {
        readNonces.push(nonce);
        const bytes = changedStoreBytes ? Buffer.from("substituted delivery") : retained.get(receiptId);
        const storeId = hash(retentionKeys.publicKey.export({ format: "der", type: "spki" }));
        const receipt = wire({ receiptId, storeId, nonce, contentSha256: hash(bytes) });
        return { bytes, signature: sign(null, receipt, retentionKeys.privateKey) };
      },
    },
  });
  const request = { binding, host: { pid: 4242, createdFileTime: "01d91af17ee98401" }, challenge: hash("first challenge"),
    source: "security", sequence: 1, lifetimeId: options.lifetimeId, previousSha256: reader.baselineSha256 };
  return { reader, request, original, signal: lease.signal, readNonces };
}

test("Security adapter advances the original positive probe and independently reopens each exact cut", async () => {
  const { reader, request, signal, readNonces } = await setup();
  const first = await reader.read(request, { signal });
  assert.deepEqual(readSignedReview({ ...first.review, publicKey: reader.key }),
    { schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256: hash(first.bytes), lostRecords: 0 });
  assert.equal(await reader.verifyEvidence(first.bytes, request, { signal }), true);
  const later = { ...request, challenge: hash("second challenge"), sequence: 2, previousSha256: hash("retained cut") };
  const second = await reader.read(later, { signal });
  const probe = JSON.parse(second.bytes);
  assert.equal(probe.afterRecordId, "153");
  assert.equal(probe.recordId, "154");
  assert.equal(await reader.verifyEvidence(second.bytes, later, { signal }), true);
  assert.equal(new Set(readNonces).size, 2);
});

test("signed Security probe cannot be accepted with substituted retained bytes or a different challenge", async () => {
  const changed = await setup({ changedStoreBytes: true });
  const cut = await changed.reader.read(changed.request, { signal: changed.signal });
  await assert.rejects(changed.reader.verifyEvidence(cut.bytes, changed.request, { signal: changed.signal }),
    /Independent Security probe readback differs/);
  assert.equal(changed.reader.signal.aborted, true);
  const replay = await setup();
  const original = await replay.reader.read(replay.request, { signal: replay.signal });
  await assert.rejects(replay.reader.verifyEvidence(original.bytes, { ...replay.request, challenge: hash("new host challenge") },
    { signal: replay.signal }), /changed its original cursor, nonce or log/);
  assert.equal(replay.readNonces.length, 0);
});

test("a stalled original cursor or reader loss revokes Security authorization", async () => {
  const stale = await setup({ staleProbe: true });
  await assert.rejects(stale.reader.read(stale.request, { signal: stale.signal }), /cursor did not advance/);
  assert.equal(stale.reader.signal.aborted, true);
  const lost = await setup();
  lost.original.abort(new Error("original Security handle closed"));
  await assert.rejects(lost.reader.read(lost.request, { signal: lost.signal }), /original Security handle closed/);
});
