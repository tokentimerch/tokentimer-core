"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, createPublicKey, generateKeyPairSync, sign, verify } = require("node:crypto");
const { Readable, Writable } = require("node:stream");
const { setTimeout: pause } = require("node:timers/promises");
const { armStoreCollectorCheckpointRelay, createStoreCollectorCheckpointRelay, runStoreCollectorCheckpointRelay } =
  require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { createStoreCollectorRuntime } = require("../infra/certops-adcs/store-calibration-collector-runtime.cjs");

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
  const listening = Buffer.concat([json({ type: "listening", observationRunId: binding.observationRunId, captureId: binding.captureId }), Buffer.from(" ")]);
  const firstRequest = Buffer.concat([json(request("first")), Buffer.from(" ")]);
  const output = Readable.from([listening.subarray(0, 12), Buffer.concat([listening.subarray(12), Buffer.from("\n")]),
    Buffer.concat([firstRequest, Buffer.from("\n")]),
    Buffer.concat([json(request("second")), Buffer.from("\n")])]);
  const replies = [];
  const input = new Writable({ write(chunk, _, complete) {
    replies.push(JSON.parse(chunk));
    setTimeout(complete, 2);
  } });
  let originalListening, firstExchange;
  await runStoreCollectorCheckpointRelay({ input, output, relay, onListening(bytes) { originalListening = bytes; },
    onRelayed(host, exchange) {
      if (exchange) {
        assert.equal(firstExchange, undefined);
        firstExchange = exchange;
      }
    },
  });
  assert.ok(relay.signal.aborted);
  assert.equal(replies.length, 2);
  assert.deepEqual(originalListening, listening);
  assert.deepEqual(firstExchange, { request: firstRequest, reply: replies[0] });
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

test("a pipe transcript alone cannot produce a collector runtime receipt", async () => {
  const { binding } = fixture();
  const runtime = createStoreCollectorRuntime({ binding, image: "C:\\Qualification\\store-collector.exe",
    collectorSha256: binding.collectorSha256, publisherLeafSha256: hash("publisher"),
    assertProgramsHeld() { assert.fail("No held process"); },
    store: { writeAndFlush() { assert.fail("No runtime receipt was admissible"); } },
  });
  await assert.rejects(runtime.retain({}, new AbortController().signal), /same-handle collector recheck/);
});

test("only the Store receipt challenge waits for the hold before forwarding the signed reply", async () => {
  for (const failed of [false, true]) {
    const { options, request, events } = fixture();
    const original = request("receipt");
    const relay = createStoreCollectorCheckpointRelay({ ...options, async beforeStoreReceiptReply({ host, signal }) {
      assert.deepEqual(host, original.host);
      signal.throwIfAborted();
      assert.equal(events.at(-1), "sign");
      await pause(1, undefined, { signal });
      events.push("hold");
      if (failed) throw new Error("Native hold refused");
    } });
    const check = async (kind, send) => {
      const challenge = { ...original, challenge: kind + original.challenge.slice(2) };
      await relay.respond(challenge, send);
    };
    await check("06", () => assert.ok(!events.includes("hold")));
    await pause(2);
    if (failed) {
      await assert.rejects(check("08", () => assert.fail("Reply forwarded without a hold")), /Native hold refused/);
      assert.equal(relay.signal.aborted, true);
    } else {
      await check("08", () => assert.equal(events.at(-1), "hold"));
      assert.equal(relay.signal.aborted, false);
      relay.close();
    }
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
  await assert.rejects(relay.respond(request("after EOF")), /verified challenge/);
});

test("a stalled collector write consumes the same checkpoint deadline and permanently revokes observation", async () => {
  const { options, binding, request } = fixture();
  const relay = createStoreCollectorCheckpointRelay(options);
  const output = Readable.from([
    wireLine({ type: "listening", observationRunId: binding.observationRunId, captureId: binding.captureId }),
    wireLine(request("stalled write")),
  ]);
  const input = new Writable({ write() {} });
  await assert.rejects(runStoreCollectorCheckpointRelay({ input, output, relay }), /deadline/);
  assert.equal(input.destroyed, true);
  await assert.rejects(relay.respond(request("after stalled write")), /deadline/);
});

const wireLine = value => Buffer.from(JSON.stringify(value) + "\n");

function collectorSelection(options) {
  const { binding, reviewerPublicKey } = options;
  const key = createPublicKey(reviewerPublicKey).export({ type: "spki", format: "der" });
  return { archiveSha256: binding.archiveSha256, observationRunId: binding.observationRunId, collector: {
    binding, reviewerPublicKey, reviewerSpkiSha256: hash(key),
    sourceBaselines: Object.fromEntries(roles.map(source => [source, options.readers[source].baselineSha256])),
  } };
}

test("refuses changed media, source baselines and reviewer pins before launching the collector", () => {
  const { options } = fixture();
  const original = collectorSelection(options);
  const launchCollector = () => assert.fail("collector must remain stopped");
  for (const selection of [
    { ...original, archiveSha256: hash("other archive") },
    { ...original, collector: { ...original.collector, reviewerSpkiSha256: hash("other reviewer") } },
    { ...original, collector: { ...original.collector,
      sourceBaselines: { ...original.collector.sourceBaselines, etw: hash("other baseline") } } },
  ]) {
    assert.throws(() => armStoreCollectorCheckpointRelay({ launchCollector, relayOptions: options, selection }),
      { code: "ERR_ASSERTION" });
  }
});

test("arms on the owned collector's exact pipe frame and terminates that process on idle reader loss", { timeout: 5000 }, async t => {
  const { options, binding, lifetimes, events } = fixture();
  const selection = collectorSelection(options);
  let child;
  const session = armStoreCollectorCheckpointRelay({
    selection, relayOptions: options,
    launchCollector() {
      child = spawn(process.execPath, ["-e", `
        const { createInterface } = require("node:readline");
        createInterface({ input: process.stdin }).once("line", line => {
          if (line !== process.argv[1]) process.exit(2);
          const { observationRunId, captureId } = JSON.parse(line).collector.binding;
          process.stdout.write(JSON.stringify({ type: "listening", observationRunId, captureId }) + "\\n");
        });
        setInterval(() => {}, 1000);
      `, JSON.stringify(selection)], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
      return child;
    },
  });
  t.after(() => session.close());
  assert.deepEqual(await session.ready, binding);
  assert.equal(session.signal.aborted, false);
  assert.equal(child.exitCode, null);
  assert.equal(child.signalCode, null);
  assert.deepEqual(events, []);
  const loss = new Error("Original native reader ended while the collector was idle");
  lifetimes.get("security").abort(loss);
  await assert.rejects(session.finished, error => error === loss);
  const exit = await session.exited;
  assert.ok(exit.code !== null || exit.signal !== null, "Original owned collector exit must be observed");
  assert.deepEqual(events, []);
});

test("a collector exit before arming rejects readiness", { timeout: 5000 }, async () => {
  const { options } = fixture();
  const session = armStoreCollectorCheckpointRelay({
    relayOptions: options,
    selection: collectorSelection(options),
    launchCollector: () => spawn(process.execPath, ["-e", "process.exit(2)"],
      { stdio: ["pipe", "pipe", "ignore"], windowsHide: true }),
  });
  await assert.rejects(session.ready);
  await assert.rejects(session.finished);
  assert.deepEqual(await session.exited, { code: 2, signal: null });
});
