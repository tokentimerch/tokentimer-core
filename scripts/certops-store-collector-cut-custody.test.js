"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { createStoreCutCustodyClient, createStoreCutCustodyRoutes } = require("../infra/certops-adcs/store-collector-cut-custody.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

function fixture({ changeWrite, changeReopen } = {}) {
  const binding = {
    archiveSha256: hash("archive"), collectorSha256: hash("collector"), preparationSha256: hash("prepare"),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000,
  };
  const { privateKey, publicKey: key } = generateKeyPairSync("ed25519");
  const publicKey = key.export({ type: "spki", format: "pem" });
  const storeId = hash(key.export({ type: "spki", format: "der" }));
  const writes = [];
  const nonces = [];
  const signedReopens = [];
  const retainedStore = {
    async writeAndFlush({ bytes, contentSha256 }) {
      const receiptId = hash("retained " + contentSha256);
      writes.push({ receiptId, bytes });
      const receipt = { receiptId, contentSha256, storeId, flushCompleted: true };
      return changeWrite ? changeWrite(receipt) : receipt;
    },
    async readBack({ receiptId, nonce }) {
      nonces.push(nonce);
      const { bytes } = writes.find(record => record.receiptId === receiptId);
      const signature = sign(null, wire({ receiptId, storeId, nonce, contentSha256: hash(bytes) }), privateKey);
      const original = { bytes, signature };
      return changeReopen ? changeReopen(original) : original;
    },
  };
  const routes = createStoreCutCustodyRoutes({ binding, retainedStore, publicKey,
    signReadback(bytes) {
      signedReopens.push(bytes);
      return sign(null, bytes, privateKey);
    },
  });
  const client = createStoreCutCustodyClient({
    publicKey, post: (route, body, context) => routes[route](body, context),
  });
  const claim = { schema: "certops-adcs-store-source-cut-v1", binding, source: "etw", sequence: 4,
    challenge: hash("challenge"), lostRecords: 0 };
  const cut = wire({ claim, evidenceBase64: Buffer.from("original ETW window").toString("base64") });
  return { binding, client, publicKey, claim, cut, writes, nonces, signedReopens,
    context: { signal: new AbortController().signal } };
}

test("signs the original retained cut for the relay only after a fresh original-store readback", async () => {
  const { binding, claim, client, context, cut, nonces, publicKey, signedReopens } = fixture();
  const receiptId = await client.writeAndFlush(cut, context);
  assert.equal(signedReopens.length, 0);
  for (let count = 0; count < 2; count++) {
    const { bytes, review } = await client.readBack(receiptId, context);
    assert.ok(bytes.equals(cut));
    assert.deepEqual(readSignedReview({ ...review, publicKey }), {
      schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256: hash(cut), binding,
      source: claim.source, sequence: claim.sequence, challenge: claim.challenge,
    });
  }
  assert.equal(new Set(nonces).size, 2);
  assert.equal(signedReopens.length, 2);
});

test("rejects other leases and an unflushed receipt without claiming retention", async () => {
  const { claim, client, context, cut, writes } = fixture({
    changeWrite: receipt => ({ ...receipt, flushCompleted: false }),
  });
  const wrong = wire({ claim: { ...claim, binding: { ...claim.binding, expiresUnixMs: claim.binding.expiresUnixMs + 1 } } });
  await assert.rejects(client.writeAndFlush(wrong, context), /original lease/);
  assert.deepEqual(writes, []);
  await assert.rejects(client.writeAndFlush(cut, context), /flushCompleted/);
});

test("changed bytes or an invalid original-store signature cannot be signed as a readback", async () => {
  for (const changeReopen of [
    original => ({ ...original, bytes: Buffer.concat([original.bytes, Buffer.from(" ")]) }),
    original => ({ ...original, signature: Buffer.alloc(64) }),
  ]) {
    const { client, context, cut, signedReopens } = fixture({ changeReopen });
    const receiptId = await client.writeAndFlush(cut, context);
    await assert.rejects(client.readBack(receiptId, context), /signature is invalid/);
    assert.deepEqual(signedReopens, []);
  }
});
