"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { addAbortListener } = require("node:events");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { createProofOnlySourceRecorder } = require("./store-proof-only-source-attestation.cjs");

const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const LONG = /^[1-9][0-9]{0,18}$/;
const MAX_FRAME = 24576;
const MAX_RECORDS = 256;
const INVALIDATING_EVENTS = new Set([1100, 1101, 1102, 1104, 1108, 4719, 4875, 4878, 4879,
  4880, 4881, 4882, 4884, 4885, 4891, 4892, 4896]);
const REQUEST_EVENTS = new Set([4868, 4869, 4886, 4887, 4888, 4889]);
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

// Wire protocol of the original Windows CA audit cut process. The launcher
// establishes that process's role and media. The Windows process measures the
// original service and file handles, audit policy, and contiguous log records.
// The resulting bytes are audit evidence. They do not identify the active ESE
// generation, supply RequestIds, or implement the relay's CA reader.
function openStoreCaAuditCutProcess({ child, binding, signal }) {
  const { lifetimeId, floor, pid, creationFileTime, fileIdentitySha256, logCreationUtcTicks } = binding;
  assert.ok(Number.isInteger(child?.pid) && child.pid > 0 && child.stdin && child.stdout && child.stderr);
  assert.ok(signal instanceof AbortSignal);
  assert.match(lifetimeId, ID);
  for (const value of [floor, creationFileTime, logCreationUtcTicks]) {
    assert.match(value, LONG);
    assert.ok(BigInt(value) <= 0x7fffffffffffffffn);
  }
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.match(fileIdentitySha256, HASH);
  assert.equal(child.exitCode, null, "Original CA audit process already exited");
  assert.equal(child.signalCode, null, "Original CA audit process already exited");
  signal.throwIfAborted();

  const terminal = new AbortController();
  const live = AbortSignal.any([signal, terminal.signal]);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const usedNonces = new Set();
  let floorRecordId = floor;
  let sequence = 0;
  let buffer = Buffer.alloc(0);
  let pending;
  let reading = false;

  function stop(error) {
    if (terminal.signal.aborted) return;
    terminal.abort(error);
    if (child.exitCode === null && child.signalCode === null) child.kill();
  }

  const lease = addAbortListener(signal, () => stop(signal.reason));
  child.once("error", stop);
  child.once("exit", () => stop(new Error("Original CA audit process exited")));
  child.once("close", () => {
    lease[Symbol.dispose]();
    stop(new Error("Original CA audit stream closed"));
  });
  child.stdin.on("error", stop);
  child.stdout.on("error", stop);
  child.stderr.on("error", stop);
  child.stderr.on("data", () => stop(new Error("Original CA audit process reported a fault")));

  function expect(active, check) {
    assert.equal(pending, undefined, "A CA audit response is already outstanding");
    active.throwIfAborted();
    let request;
    const result = new Promise(resolve => { request = { resolve, check }; });
    pending = request;
    return beforeAbort(active, () => result).finally(() => {
      if (pending === request) pending = undefined;
    });
  }

  child.stdout.on("data", bytes => {
    if (live.aborted) return;
    try {
      assert.ok(Buffer.isBuffer(bytes) && pending && buffer.length + bytes.length <= MAX_FRAME,
        "Unexpected or oversized original CA audit reply");
      buffer = Buffer.concat([buffer, bytes]);
      const end = buffer.indexOf(10);
      if (end < 0) return;
      assert.equal(end, buffer.length - 1, "Unexpected second original CA audit reply");
      const raw = Buffer.from(buffer.subarray(0, end));
      buffer = Buffer.alloc(0);
      const request = pending;
      pending = undefined;
      request.resolve(request.check(JSON.parse(decoder.decode(raw)), raw));
    } catch (error) { stop(error); }
  });

  const ready = expect(AbortSignal.any([live, AbortSignal.timeout(6000)]), value => {
    assert.deepEqual(value, { scope: "native-ca-audit-cut-ready-v1", lifetimeId, last: floor,
      auditMask: 3, filter: 127, nativeAdmission: false });
  });
  void ready.catch(stop);

  async function read({ nonce, signal: attempt }) {
    try {
      assert.equal(reading, false, "Concurrent CA audit cuts are not continuous");
      reading = true;
      assert.ok(attempt instanceof AbortSignal);
      assert.match(nonce, HASH);
      assert.ok(!usedNonces.has(nonce), "Original CA audit cut nonce was already used");
      usedNonces.add(nonce);
      const active = AbortSignal.any([live, attempt, AbortSignal.timeout(320)]);
      await beforeAbort(active, () => ready);
      const request = { scope: "native-ca-audit-cut-request-v1", lifetimeId, sequence: sequence + 1,
        nonce, afterRecordId: floorRecordId };
      const { scope: _, ...windowBinding } = request;
      const response = expect(active, (value, raw) => {
        const { throughRecordId, oldestRecordId, records } = value;
        for (const number of [throughRecordId, oldestRecordId]) assert.match(number, LONG);
        const previous = BigInt(floorRecordId);
        const through = BigInt(throughRecordId);
        const count = through - previous;
        assert.ok(BigInt(oldestRecordId) <= previous && through <= 0x7fffffffffffffffn &&
          count >= 0n && count <= BigInt(MAX_RECORDS), "Original CA audit bounds or bookmark changed");
        assert.deepEqual(value, { scope: "native-ca-audit-cut-response-v1", ...windowBinding,
          throughRecordId, oldestRecordId, logCreationUtcTicks, originalPid: pid,
          originalCreationFileTime: creationFileTime, fileIdentitySha256, auditMask: 3, filter: 127,
          records, nativeAdmission: false }, "Original CA service, file, log or challenge changed");
        assert.ok(Array.isArray(records) && records.length === Number(count), "Original CA audit records were lost");
        for (const [index, row] of records.entries()) {
          assert.deepEqual(Object.keys(row).sort(), ["eventId", "recordId"]);
          assert.equal(row.recordId, String(previous + BigInt(index + 1)), "Original CA audit record order changed");
          assert.ok(Number.isInteger(row.eventId) && row.eventId > 0 && row.eventId <= 65535 &&
            !INVALIDATING_EVENTS.has(row.eventId), "Original CA audit continuity invalidated by event");
        }
        return { bytes: raw, throughRecordId };
      });
      void response.catch(() => {});
      active.throwIfAborted();
      child.stdin.write(JSON.stringify(request) + "\n", error => { if (error) stop(error); });
      const cut = await response;
      active.throwIfAborted();
      floorRecordId = cut.throughRecordId;
      sequence = request.sequence;
      return Object.freeze(cut);
    } catch (error) { stop(error); throw error; }
    finally { reading = false; }
  }

  return Object.freeze({ ready, read, signal: live,
    close: () => stop(new Error("Original CA audit process closed")) });
}

// Keeps the CA observation slot live in the paused, empty calibration. The
// CA audit reader measures continuity in the delivered Security log. Issuance
// uniqueness uses a separate request and certificate comparison.
function openStoreCalibrationCaReader({ child, auditBinding, binding, signal, publicKey, signCut }) {
  binding = normalizeBinding(binding);
  assert.equal(typeof signCut, "function");
  readReviewKey(publicKey);
  const audit = openStoreCaAuditCutProcess({ child, binding: auditBinding, signal });
  const { lifetimeId } = auditBinding;
  const baselineSha256 = sha256(JSON.stringify({ scope: "controlled-store-calibration-ca-v1", binding, auditBinding }));
  const recorder = createProofOnlySourceRecorder({ source: "ca", signCut, sourceKey: publicKey });
  let pending;
  let sequence = 0;

  return Object.freeze({
    lifetimeId, baselineSha256, signal: audit.signal, key: publicKey, ready: audit.ready, close: audit.close,
    async read(request, { signal: attempt }) {
      try {
        assert.equal(pending, undefined, "Previous controlled CA cut was not verified");
        assert.deepEqual(request.binding, binding);
        assert.equal(request.source, "ca");
        assert.equal(request.lifetimeId, lifetimeId);
        assert.equal(request.sequence, sequence + 1);
        assert.match(request.previousSha256, HASH);
        if (sequence === 0) assert.equal(request.previousSha256, baselineSha256);
        const active = AbortSignal.any([audit.signal, attempt]);
        const { bytes } = await audit.read({ nonce: request.challenge, signal: active });
        const observed = JSON.parse(bytes.toString("utf8"));
        const requestEvents = observed.records.filter(record => REQUEST_EVENTS.has(record.eventId)).length;
        assert.equal(requestEvents, 0, "Observed a CA request during the no-issuance calibration");
        const evidenceSha256 = sha256(bytes);
        const receipt = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-source-cut-v1", ...request,
          evidenceSha256, lostRecords: 0 }));
        const signature = await beforeAbort(active, () => signCut(Buffer.from(receipt), { signal: active }));
        assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
        active.throwIfAborted();
        recorder.recordCut({ sequence: request.sequence, challenge: request.challenge, evidenceSha256,
          observedEffects: { caRetrievals: requestEvents } });
        pending = { request, evidenceSha256 };
        return { bytes, review: { receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") } };
      } catch (error) {
        audit.close();
        throw error;
      }
    },
    verifyEvidence(bytes, request, { signal: attempt }) {
      try {
        AbortSignal.any([audit.signal, attempt]).throwIfAborted();
        assert.deepEqual(request, pending?.request);
        assert.equal(sha256(bytes), pending.evidenceSha256, "CA audit bytes changed between capture and verification");
        sequence++;
        pending = undefined;
        return true;
      } catch (error) {
        audit.close();
        throw error;
      }
    },
    attestOperationWindow(request, { signal: attempt } = {}) {
      const active = attempt ? AbortSignal.any([audit.signal, attempt]) : audit.signal;
      active.throwIfAborted();
      return recorder.attestOperationWindow(request, { signal: active });
    },
  });
}

module.exports = { openStoreCaAuditCutProcess, openStoreCalibrationCaReader };
