"use strict";

const assert = require("node:assert/strict");
const { ChildProcess } = require("node:child_process");
const { createHash, verify } = require("node:crypto");
const { addAbortListener } = require("node:events");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");

const SOURCES = ["ca", "cng", "etw", "security"];
const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const MAX_EVIDENCE_BYTES = 256 * 1024;
const MAX_RETAINED_BYTES = Math.ceil(MAX_EVIDENCE_BYTES / 3) * 4 + 16384;
const MAX_FRAME_BYTES = 16384;
const DEADLINE_MS = 320;
const sha256 = data => createHash("sha256").update(data).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

function writeFrame(input, data) {
  assert.ok(Buffer.isBuffer(data) && data.length > 0 && data.length < MAX_FRAME_BYTES, "Collector frame exceeds its bound");
  return new Promise((resolve, reject) => {
    input.write(Buffer.concat([data, Buffer.from("\n")]), error => error ? reject(error) : resolve());
  });
}

async function* readStoreCollectorFrames(output, limit = MAX_FRAME_BYTES, includeBytes = false) {
  let remaining = Buffer.alloc(0);
  for await (const chunk of output) {
    assert.ok(Buffer.isBuffer(chunk));
    let start = 0;
    for (let end = chunk.indexOf(10); end >= 0; end = chunk.indexOf(10, start)) {
      const length = remaining.length + end - start;
      assert.ok(length > 0 && length < limit, "Collector relay frame exceeds its bound");
      const bytes = Buffer.concat([remaining, chunk.subarray(start, end)], length);
      remaining = Buffer.alloc(0);
      start = end + 1;
      const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const value = JSON.parse(json);
      yield includeBytes ? { value, bytes } : value;
    }
    const length = remaining.length + chunk.length - start;
    assert.ok(length < limit, "Collector relay frame exceeds its bound");
    remaining = Buffer.concat([remaining, chunk.subarray(start)], length);
  }
  assert.ok(remaining.length === 0, "Native collector closed before a complete frame");
}

function readBytes(value, limit) {
  assert.ok(Buffer.isBuffer(value) && value.length > 0 && value.length <= limit, "Expected bounded original evidence bytes");
  return Buffer.from(value);
}

function normalizeBinding(binding) {
  const { archiveSha256, collectorSha256, preparationSha256, observationRunId, captureId, expiresUnixMs } = binding;
  for (const value of [archiveSha256, collectorSha256, preparationSha256]) assert.match(value, HASH);
  for (const value of [observationRunId, captureId]) assert.match(value, ID);
  assert.ok(Number.isSafeInteger(expiresUnixMs));
  const pinned = { archiveSha256, collectorSha256, preparationSha256, observationRunId, captureId, expiresUnixMs };
  assert.deepEqual(binding, pinned);
  return Object.freeze(pinned);
}

function checkpointHost(host) {
  const { pid, createdFileTime } = host;
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.match(createdFileTime, FILETIME);
  assert.notEqual(createdFileTime, "0000000000000000");
  assert.deepEqual(host, { pid, createdFileTime });
  return Object.freeze({ pid, createdFileTime });
}

async function beforeAbort(signal, action) {
  signal.throwIfAborted();
  let subscription;
  const aborted = new Promise((_, reject) => {
    subscription = addAbortListener(signal, () => reject(signal.reason));
  });
  try {
    return await Promise.race([aborted, Promise.resolve().then(() => {
      signal.throwIfAborted();
      return action();
    })]);
  } finally {
    subscription[Symbol.dispose]();
  }
}

// The protected runner supplies the original native readers, separate retained
// evidence custody, the runtime review signer, and the independently approved
// lease binding. No reply is produced from telemetry summaries alone.
function createStoreCollectorCheckpointRelay({ binding, readers, custody, reviewerPublicKey, signCheckpoint, signal, beforeStoreReceiptReply }) {
  binding = normalizeBinding(binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original Store lease required");
  assert.ok(signal instanceof AbortSignal);
  assert.equal(typeof signCheckpoint, "function");
  if (beforeStoreReceiptReply !== undefined) assert.equal(typeof beforeStoreReceiptReply, "function");
  const reviewerKey = readReviewKey(reviewerPublicKey);
  assert.deepEqual(Object.keys(readers ?? {}).sort(), SOURCES, "All four original native readers are required");
  const sources = SOURCES.map(source => {
    const { lifetimeId, signal: lifetime, key: pem, baselineSha256, read, verifyEvidence } = readers[source];
    assert.match(lifetimeId, ID);
    assert.match(baselineSha256, HASH);
    assert.ok(lifetime instanceof AbortSignal && lifetime !== signal);
    assert.equal(typeof read, "function");
    assert.equal(typeof verifyEvidence, "function");
    return Object.freeze({ source, lifetimeId, lifetime, key: readReviewKey(pem), pem, baselineSha256, read, verifyEvidence });
  });
  for (const field of ["lifetime", "lifetimeId", "baselineSha256", "read"]) {
    assert.equal(new Set(sources.map(source => source[field])).size, SOURCES.length, "Independent native readers required");
  }
  const { writeAndFlush, readBack, publicKey: custodyPEM, signal: custodyLifetime } = custody;
  assert.ok(typeof writeAndFlush === "function" && typeof readBack === "function" && writeAndFlush !== readBack,
    "Independent retained evidence readback required");
  assert.ok(custodyLifetime === undefined || custodyLifetime instanceof AbortSignal,
    "Custody transport lifetime must be an AbortSignal");
  const custodyKey = readReviewKey(custodyPEM);
  const keys = [reviewerKey, custodyKey, ...sources.map(source => source.key)];
  assert.equal(new Set(keys.map(key => sha256(key.export({ type: "spki", format: "der" })))).size, keys.length,
    "Reader, custody, and runtime review keys must be distinct");

  const revoke = new AbortController();
  const lifetimes = [signal, revoke.signal, AbortSignal.timeout(remaining), ...sources.map(source => source.lifetime)];
  if (custodyLifetime) lifetimes.push(custodyLifetime);
  const live = AbortSignal.any(lifetimes);
  const leaseEnd = performance.now() + remaining;
  let originalHost, originalChallenge, pending = false, sequence = 0;
  let previous = sources.map(source => ({ retainedSha256: source.baselineSha256 }));
  let lastIssuedMs = 0;

  async function readSource(reader, original, prior, active) {
    const request = Object.freeze({ ...original, source: reader.source, lifetimeId: reader.lifetimeId, previousSha256: prior.retainedSha256 });
    const result = await beforeAbort(active, () => reader.read(request, { signal: active }));
    const raw = readBytes(result.bytes, MAX_EVIDENCE_BYTES);
    const evidenceSha256 = sha256(raw);
    assert.notEqual(evidenceSha256, prior.evidenceSha256, "Native source did not advance its observed cut");
    const expected = { schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256, lostRecords: 0 };
    assert.deepEqual(readSignedReview({ ...result.review, publicKey: reader.pem }), expected);
    assert.equal(await beforeAbort(active, () => reader.verifyEvidence(Buffer.from(raw), request, { signal: active })), true,
      "Independently observed native evidence failed validation");

    const retained = wire({ claim: expected, receiptBase64: result.review.receiptBase64,
      signatureBase64: result.review.signatureBase64, evidenceBase64: raw.toString("base64") });
    const retainedSha256 = sha256(retained);
    const receiptId = await beforeAbort(active, () => writeAndFlush(Buffer.from(retained), { signal: active }));
    assert.match(receiptId, HASH);
    const record = await beforeAbort(active, () => readBack(receiptId, { signal: active }));
    const bytes = readBytes(record.bytes, MAX_RETAINED_BYTES);
    assert.ok(bytes.equals(retained), "Off-host readback returned changed bytes");
    assert.deepEqual(readSignedReview({ ...record.review, publicKey: custodyPEM }), {
      schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256,
      binding, source: reader.source, sequence: original.sequence, challenge: original.challenge,
    });
    return { source: reader.source, sequence: original.sequence, previousSha256: prior.retainedSha256,
      retainedSha256, lostRecords: 0, receiptId, evidenceSha256 };
  }

  async function respond(request, sendReply) {
    live.throwIfAborted();
    if (pending) {
      revoke.abort(new Error("Overlapping collector challenge"));
      throw revoke.signal.reason;
    }
    pending = true;
    const timed = new AbortController();
    const timer = setTimeout(() => timed.abort(new Error("Store evidence deadline elapsed")), DEADLINE_MS);
    const deadline = performance.now() + DEADLINE_MS;
    const active = AbortSignal.any([live, timed.signal]);
    function requireCurrent() {
      active.throwIfAborted();
      assert.ok(Date.now() < binding.expiresUnixMs && performance.now() < Math.min(leaseEnd, deadline), "Signed Store response expired");
    }
    try {
      const host = checkpointHost(request.host);
      const { challenge } = request;
      assert.match(challenge, HASH);
      assert.notEqual(challenge, originalChallenge, "Store challenge was reused");
      assert.deepEqual(request, { type: "checkpoint", binding, host, challenge });
      if (originalHost) assert.deepEqual(host, originalHost, "Original Windows service lifetime changed");
      assert.ok(Date.now() < binding.expiresUnixMs && performance.now() < leaseEnd, "Store lease elapsed");
      const original = Object.freeze({ binding, host, challenge, sequence: sequence + 1 });
      const records = await Promise.all(sources.map((reader, index) => readSource(reader, original, previous[index], active)));
      assert.equal(new Set(records.map(record => record.receiptId)).size, SOURCES.length, "Independent retained source receipts required");
      assert.equal(new Set(records.map(record => record.retainedSha256)).size, SOURCES.length, "Independent retained source cuts required");
      const issuedUnixMs = Date.now();
      assert.ok(issuedUnixMs > lastIssuedMs && issuedUnixMs < binding.expiresUnixMs, "Runtime review time regressed or expired");
      const payload = wire({ schema: "certops-adcs-store-observation-checkpoint-v1", binding, host, challenge, issuedUnixMs,
        sources: records.map(({ receiptId, evidenceSha256, ...record }) => ({ ...record, observedUnixMs: issuedUnixMs })) });
      const signature = await beforeAbort(active, () => signCheckpoint(Buffer.from(payload), { signal: active }));
      requireCurrent();
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, payload, reviewerKey, signature),
        "Runtime signer differs from the protected reviewer");
      // Operation 8 is the authenticated Windows host's actual Store receipt request.
      if (beforeStoreReceiptReply && challenge.startsWith("08")) {
        assert.equal(typeof sendReply, "function", "Live Store receipt reply channel required");
        await beforeAbort(active, () => beforeStoreReceiptReply({ host, signal: active }));
        requireCurrent();
      }
      const reply = { receipt: payload.toString("base64"), signature: signature.toString("base64") };
      if (sendReply) {
        await beforeAbort(active, () => {
          requireCurrent();
          return sendReply(reply);
        });
        requireCurrent();
      }
      previous = records;
      originalHost = host;
      originalChallenge = challenge;
      sequence++;
      lastIssuedMs = issuedUnixMs;
      return reply;
    } catch (error) {
      revoke.abort(error);
      throw error;
    } finally {
      clearTimeout(timer);
      pending = false;
    }
  }

  return { binding, respond, signal: live, close: (reason = new Error("Original collector pipe closed")) => revoke.abort(reason) };
}

// Consume the signed native collector's bounded standard-output protocol and
// return signed replies on its inherited input. On any error or source exit,
// closing the pipe withdraws authorization from the installed service.
async function runStoreCollectorCheckpointRelay({ output, input, relay, onListening = () => {}, onRelayed = () => {} }) {
  const { binding, signal } = relay;
  const dispose = addAbortListener(signal, () => {
    input.destroy();
    output.destroy();
  });
  let listening = false;
  let replies = 0;
  try {
    for await (const { value: frame, bytes } of readStoreCollectorFrames(output, undefined, true)) {
      signal.throwIfAborted();
      if (!listening) {
        assert.deepEqual(frame, { type: "listening", observationRunId: binding.observationRunId, captureId: binding.captureId });
        listening = true;
        onListening(bytes);
      } else {
        const reply = await relay.respond(frame, response => writeFrame(input, wire(response)));
        onRelayed(checkpointHost(frame.host), replies === 0 ? { request: bytes, reply } : undefined);
        replies++;
      }
    }
    assert.ok(replies > 0, "Native collector closed before a verified challenge");
    signal.throwIfAborted();
  } catch (error) {
    relay.close(error);
    throw error;
  } finally {
    dispose[Symbol.dispose]();
    relay.close();
    input.destroy();
    output.destroy();
  }
}

function prepareStoreCollectorCheckpointRelay({ selection, relayOptions }) {
  const relay = createStoreCollectorCheckpointRelay(relayOptions);
  try {
    relay.signal.throwIfAborted();
    const { binding, readers, reviewerPublicKey } = relayOptions;
    const { collector, archiveSha256, observationRunId } = selection;
    assert.deepEqual(collector?.binding, binding);
    assert.equal(archiveSha256, binding.archiveSha256);
    assert.equal(observationRunId, binding.observationRunId);
    assert.deepEqual(collector.sourceBaselines,
      Object.fromEntries(SOURCES.map(source => [source, readers[source].baselineSha256])));
    const reviewer = readReviewKey(reviewerPublicKey).export({ type: "spki", format: "der" });
    assert.ok(readReviewKey(collector.reviewerPublicKey).export({ type: "spki", format: "der" }).equals(reviewer));
    assert.equal(collector.reviewerSpkiSha256, sha256(reviewer));
    const frame = wire(selection);
    assert.ok(frame.length > 0 && frame.length < MAX_FRAME_BYTES, "Collector selection exceeds its bound");
    return { relay, frame };
  } catch (error) {
    relay.close(error);
    throw error;
  }
}

// The protected launcher owns the reviewed LocalSystem executable. It must
// wait for readiness and check the live signal before enabling the stopped,
// disabled SCM service.
// Closing this session withdraws observation. Service/descendant drainage
// still needs the original process handles and the independent ETW readback.
function armStoreCollectorCheckpointRelay({ launchCollector, selection, relayOptions }) {
  assert.equal(typeof launchCollector, "function");
  const { relay, frame } = prepareStoreCollectorCheckpointRelay({ selection, relayOptions });
  const child = launchCollector();
  assert.ok(child instanceof ChildProcess, "Original owned Store collector process required");
  const readiness = Promise.withResolvers();
  const firstCheckpoint = Promise.withResolvers();
  const firstTranscript = Promise.withResolvers();
  const exited = Promise.withResolvers();
  let listening;
  const stop = addAbortListener(relay.signal, () => {
    if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
  });
  child.once("exit", () => relay.close(new Error("Original Store collector exited")));
  child.once("close", (code, signal) => {
    stop[Symbol.dispose]();
    relay.close(new Error("Original Store collector streams closed"));
    exited.resolve({ code, signal });
  });
  for (const peer of [child, child.stdin, child.stdout]) {
    peer?.on("error", error => relay.close(error));
  }
  const finished = (async () => {
    try {
      assert.ok(child.stdin && child.stdout && child.exitCode === null && child.signalCode === null,
        "Live Store collector with owned pipes required");
      await beforeAbort(relay.signal, () => writeFrame(child.stdin, frame));
      await runStoreCollectorCheckpointRelay({
        input: child.stdin, output: child.stdout, relay,
        onListening(bytes) {
          listening = bytes;
          readiness.resolve(relay.binding);
        },
        onRelayed(host, first) {
          if (!first) return;
          firstTranscript.resolve({ listening, ...first });
          firstCheckpoint.resolve(host);
        },
      });
      relay.signal.throwIfAborted();
    } catch (error) {
      relay.close(error);
      readiness.reject(relay.signal.reason);
      firstCheckpoint.reject(relay.signal.reason);
      firstTranscript.reject(relay.signal.reason);
      throw relay.signal.reason;
    }
  })();
  void readiness.promise.catch(() => {});
  void firstCheckpoint.promise.catch(() => {});
  void firstTranscript.promise.catch(() => {});
  void finished.catch(() => {});
  return { processId: child.pid, signal: relay.signal, ready: readiness.promise, firstCheckpoint: firstCheckpoint.promise,
    firstTranscript: firstTranscript.promise, finished, exited: exited.promise, close: relay.close };
}

module.exports = { createStoreCollectorCheckpointRelay, runStoreCollectorCheckpointRelay, armStoreCollectorCheckpointRelay,
  prepareStoreCollectorCheckpointRelay, normalizeBinding, checkpointHost, beforeAbort, writeFrame,
  readStoreCollectorFrames, MAX_RETAINED_BYTES };
