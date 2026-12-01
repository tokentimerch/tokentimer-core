"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign, verify } = require("node:crypto");
const { Readable, Writable } = require("node:stream");
const { setTimeout: pause } = require("node:timers/promises");
const { createStoreCollectorCheckpointRelay, runStoreCollectorCheckpointRelay } =
  require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const json = value => Buffer.from(JSON.stringify(value));
const roles = ["ca", "cng", "etw", "security"];
const exportKey = key => key.export({ type: "spki", format: "pem" });
const signature = (raw, key) => sign(null, raw, key);
function signed(value, key) {
  const raw = json(value);
  return { receiptBase64: raw.toString("base64"), signatureBase64: signature(raw, key).toString("base64") };
}

function fixture({ changeClaim, changeReadback, validate, delay, signWith } = {}) {
  const binding = { archiveSha256: hash("archive"), collectorSha256: hash("collector"), preparationSha256: hash("prep"),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const host = { pid: 41, createdFileTime: "01deadbeef123456" };
  const reviewer = generateKeyPairSync("ed25519");
  const retained = new Map();
  const custody = generateKeyPairSync("ed25519");
  const lifetimes = new Map();
  const events = [];
  const readers = Object.fromEntries(roles.map((source, index) => {
    const key = generateKeyPairSync("ed25519");
    const lifetime = new AbortController();
    lifetimes.set(source, lifetime);
    return [source, {
      lifetimeId: String(index + 1).repeat(32), signal: lifetime.signal, key: exportKey(key.publicKey), baselineSha256: hash(source + " baseline"),
      async read(request, { signal }) {
        await delay?.(source, signal);
        const bytes = json({ source, exactWindow: request.challenge });
        const claim = { schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256: hash(bytes), lostRecords: 0 };
        return { bytes, review: signed(changeClaim?.(source, claim) || claim, key.privateKey) };
      },
      verifyEvidence(bytes, request) {
        return validate ? validate(source, bytes, request) : bytes.equals(json({ source, exactWindow: request.challenge }));
      },
    }];
  }));
  const options = {
    binding, readers, reviewerPublicKey: exportKey(reviewer.publicKey), signal: new AbortController().signal,
    signCheckpoint(bytes) {
      events.push("sign");
      return signature(bytes, signWith || reviewer.privateKey);
    },
    custody: {
      publicKey: exportKey(custody.publicKey),
      async writeAndFlush(bytes) {
        const id = hash(bytes);
        assert.ok(!retained.has(id));
        retained.set(id, bytes);
        return id;
      },
      async readBack(receiptId) {
        const original = retained.get(receiptId);
        const { claim } = JSON.parse(original);
        events.push(claim.source);
        return { bytes: changeReadback?.(claim.source, original) || original,
          review: signed({ schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256: hash(original), binding,
            source: claim.source, sequence: claim.sequence, challenge: claim.challenge }, custody.privateKey) };
      },
    },
  };
  return { options, binding, reviewer, lifetimes, events,
    request(value) { return { type: "checkpoint", binding, host, challenge: hash(value) }; } };
}

test("relays two collector challenges only after independently verifying all four exact retained cuts", async () => {
  const { options, binding, reviewer, request, events } = fixture();
  const relay = createStoreCollectorCheckpointRelay(options);
  const listening = json({ type: "listening", observationRunId: binding.observationRunId, captureId: binding.captureId });
  const output = Readable.from([listening.subarray(0, 12), Buffer.concat([listening.subarray(12), Buffer.from("\n")]),
    Buffer.concat([json(request("first")), Buffer.from("\n")]),
    Buffer.concat([json(request("second")), Buffer.from("\n")])]);
  const replies = [];
  const input = new Writable({ write(chunk, _, complete) {
    replies.push(JSON.parse(chunk));
    setTimeout(complete, 2);
  } });
  await runStoreCollectorCheckpointRelay({ input, output, relay });
  assert.ok(relay.signal.aborted);
  assert.equal(replies.length, 2);
  const receipts = replies.map(reply => {
    const raw = Buffer.from(reply.receipt, "base64");
    assert.equal(verify(null, raw, reviewer.publicKey, Buffer.from(reply.signature, "base64")), true);
    return JSON.parse(raw);
  });
  assert.equal(receipts[0].schema, "certops-adcs-store-observation-checkpoint-v1");
  assert.deepEqual(receipts.map(receipt => receipt.challenge), [hash("first"), hash("second")]);
  assert.deepEqual(receipts[0].sources.map(record => record.source), roles);
  assert.deepEqual(receipts[1].sources.map(record => record.sequence), [2, 2, 2, 2]);
  assert.deepEqual(receipts[1].sources.map(record => record.previousSha256), receipts[0].sources.map(record => record.retainedSha256));
  for (let start = 0; start < events.length; start += 5) {
    assert.deepEqual(events.slice(start, start + 4).sort(), roles);
    assert.equal(events[start + 4], "sign");
  }
});

test("loss, altered source binding, failed native validation and changed readback permanently revoke the relay", async () => {
  for (const changes of [
    { changeClaim: (source, claim) => source === "cng" ? { ...claim, lostRecords: 1 } : claim },
    { changeClaim: (source, claim) => source === "ca" ? { ...claim, lifetimeId: "9".repeat(32) } : claim },
    { validate: source => source !== "security" },
    { changeReadback: (source, bytes) => source === "etw" ? Buffer.concat([bytes, Buffer.from(" ")]) : bytes },
    { signWith: generateKeyPairSync("ed25519").privateKey },
  ]) {
    const { options, request } = fixture(changes);
    const relay = createStoreCollectorCheckpointRelay(options);
    await assert.rejects(relay.respond(request("first")));
    assert.equal(relay.signal.aborted, true);
    await assert.rejects(relay.respond(request("after refusal")));
  }
});

test("the new runtime reviewer cannot substitute any of the source or retention authorities", () => {
  const { options } = fixture();
  for (const publicKey of [options.custody.publicKey, ...Object.values(options.readers).map(reader => reader.key)]) {
    assert.throws(() => createStoreCollectorCheckpointRelay({ ...options, reviewerPublicKey: publicKey }), /keys must be distinct/);
  }
  const { security, ...missing } = options.readers;
  assert.throws(() => createStoreCollectorCheckpointRelay({ ...options, readers: missing }));
});

test("observer termination or an unanswered challenge closes the relay without signing", async () => {
  for (const terminate of [true, false]) {
    const { options, request, lifetimes, events } = fixture({
      delay: (source, signal) => source === "security" ? pause(1000, undefined, { signal }) : undefined,
    });
    const relay = createStoreCollectorCheckpointRelay(options);
    const response = assert.rejects(relay.respond(request("stalled")), /ended|deadline/);
    if (terminate) lifetimes.get("security").abort(new Error("Original reader ended"));
    await response;
    assert.ok(relay.signal.aborted);
    assert.ok(!events.includes("sign"));
  }
});

test("a listening message alone cannot complete the pipe or be reused", async () => {
  const { options, binding, request } = fixture();
  const relay = createStoreCollectorCheckpointRelay(options);
  const listening = { type: "listening", observationRunId: binding.observationRunId, captureId: binding.captureId };
  const output = Readable.from([Buffer.concat([json(listening), Buffer.from("\n")])]);
  const input = new Writable({ write() { assert.fail("unverified response sent"); } });
  await assert.rejects(runStoreCollectorCheckpointRelay({ input, output, relay }), /verified challenge/);
  await assert.rejects(relay.respond(request("after EOF")), /pipe closed/);
});
