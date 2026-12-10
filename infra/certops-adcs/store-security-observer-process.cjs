"use strict";

const assert = require("node:assert/strict");
const { addAbortListener } = require("node:events");
const { createHash, randomBytes, verify } = require("node:crypto");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { machineCngOpenProbe } = require("./store-cng-checkpoint-probe.cjs");
const { StoreAuditWriteError } = require("./store-calibration-retention.cjs");

const SCOPE = "protected-security-observer-process-v1";
const HASH = /^[a-f0-9]{64}$/;
const RECORD = /^[1-9][0-9]{0,19}$/;
const ID = /^[a-f0-9]{32}$/;
const CONTAINER = /^tokentimer-enr-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const MAX_FRAME = 600 << 10;
const MAX_DELIVERY_BYTES = 400 << 10;
const MAX_STARTUP_DIAGNOSTIC = 96;
const READER_TERMINATED = "protected Security observer terminated";
const STARTUP_PEER_STEPS = new Map([
  ["CERTOPS_STORE_AUDIT_ROLE_FAILED", "startup-peer-broker"],
  [READER_TERMINATED, "startup-peer-reader"],
  ...["input-unavailable", "input-wire", "event-signal", "evt-next", "evt-next-stale", "evt-next-invalid-position",
    "evt-next-access-denied", "evt-next-invalid-handle", "evt-next-invalid-parameter", "evt-next-incomplete-result",
    "event-render", "event-validation", "audit-transition", "cursor", "output-wire", "deadline"].map(code => [READER_TERMINATED + ": " + code, "startup-peer-" + code]),
]);
const originalChildren = new WeakSet();
const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const decimalTime = (hex) => { assert.match(hex, /^[a-f0-9]{16}$/); return BigInt("0x" + hex).toString(); };

class StoreAuditRetentionError extends Error {
  constructor(step, cause) {
    super(cause?.message, { cause });
    this.step = step;
    this.startupStep = step === "receipt-flush" && cause instanceof StoreAuditWriteError ? cause.step : step;
  }
}

class StoreAuditStartupError extends Error {
  constructor(step, cause) {
    super("Original Security startup failed", { cause });
    this.step = step;
  }
}

function startupFailure(step, cause) {
  if (cause instanceof StoreAuditRetentionError || cause instanceof StoreAuditStartupError) return cause;
  return new StoreAuditStartupError(step, cause);
}

async function beforeStop(signal, operation) {
  const result = await beforeAbort(signal, operation);
  signal.throwIfAborted();
  return result;
}

// Connect to the reviewed security-observer-reader child under its original
// protected identity. The launcher proves its image, role and lease and
// supplies the approved benign probe and separately pinned retention role.
function openStoreAuditObserverProcess(source, { child, protectedBinding, startupProfile, binding, roleSid, baseline,
  certreqImage, leaseExpiryUtc, leaseSignal, store, approvedStoreKeySha256, publishCalibration, emitProbe, trace,
  captureEarlyStartupPeer = false }) {
  const cng = source === "cng";
  protectedBinding = structuredClone(protectedBinding);
  startupProfile = structuredClone(startupProfile);
  binding = structuredClone(binding);
  const { lifetimeId, computer, securityFloor: floor, securityBookmarkSha256: startingBookmarkSha256,
    securityLogSha256: logIdentitySha256, nonce: startupNonce } = protectedBinding;
  assert.ok(Number.isSafeInteger(child?.pid) && child.pid > 0 && child.stdin && child.stdout && child.stderr);
  assert.equal(child.exitCode, null);
  assert.equal(child.signalCode, null);
  assert.ok(leaseSignal instanceof AbortSignal);
  leaseSignal.throwIfAborted();
  const remaining = Date.parse(leaseExpiryUtc) - Date.now();
  assert.ok(remaining > 0 && remaining <= 4 * 60 * 60 * 1000, "Exact original Security lease required");
  assert.match(lifetimeId, ID);
  assert.match(startupNonce, ID);
  for (const id of [binding.runId, binding.captureId]) assert.match(id, ID);
  for (const hash of [binding.candidateSha256, binding.calibrationSha256]) assert.match(hash, HASH);
  assert.match(computer, /^[a-z0-9.-]{1,255}$/);
  assert.match(roleSid, /^S-1-[0-9]+(?:-[0-9]+)+$/);
  assert.match(floor, RECORD);
  assert.equal(typeof baseline, "string", "Original Security bookmark must be wire text");
  assert.equal(digest(baseline), startingBookmarkSha256, "Original Security bookmark bytes differ");
  assert.match(logIdentitySha256, HASH);
  assert.equal(startupProfile.Nonce, startupNonce);
  if (cng) assert.equal(startupProfile.CNGCheckpointProbes, true, "Original CNG checkpoint role required");
  else assert.notEqual(startupProfile.CNGCheckpointProbes, true, "Security requires its own 4688 checkpoint role");
  const storeKey = store.publicKey;
  assert.equal(storeKey?.type, "public");
  assert.equal(storeKey.asymmetricKeyType, "ed25519");
  const storeId = digest(storeKey.export({ type: "spki", format: "der" }));
  assert.equal(storeId, approvedStoreKeySha256, "Original Security retention signer differs from its approved pin");
  for (const callback of [store.writeAndFlush, store.readBack, publishCalibration, emitProbe]) {
    assert.equal(typeof callback, "function");
  }
  assert.notEqual(store.writeAndFlush, store.readBack);
  assert.ok(!originalChildren.has(child), "Each audit source requires its own original child");
  originalChildren.add(child);

  const fail = new AbortController();
  const deadline = AbortSignal.timeout(remaining);
  const lease = AbortSignal.any([leaseSignal, deadline]);
  const signal = AbortSignal.any([lease, fail.signal]);
  const closed = new Promise((resolve) => child.once("close", (code, kill) => resolve({ code, kill })));
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  const expectedKey = "tokentimer-audit-calibration-" + startupNonce;
  const startupEvents = [];
  const startupRetained = Promise.withResolvers();
  let bytes = Buffer.alloc(0);
  let expected;
  let retaining = false;
  let sequence = 0;
  let armed = false;
  let receivedDeliveries = 0;
  let lastAckWritten = 0;
  let previousDeliveryTrace, finalProbeTrace;
  let captureStartupPeer = false;
  let startupStderr = Buffer.alloc(0);
  let captureBindPeer = false;
  let bindStderr = Buffer.alloc(0);
  let firstBindFailure;
  let writingRetentionAck = false;
  let lastRecordId = BigInt(floor);
  let current = floor;
  let calibrationClosed = false;
  let startupEstablished = false;
  let finalProbe;
  let idle;
  let namedCreation;
  let drained = false;

  function stop(error, step) {
    if (fail.signal.aborted) return;
    if (startupEstablished) firstBindFailure = step;
    fail.abort(error);
    if (child.exitCode === null && child.signalCode === null) child.kill();
  }
  const revoked = addAbortListener(lease, () =>
    stop(lease.reason, deadline.aborted && lease.reason === deadline.reason ? "deadline" : "owner-ended"));
  const duringStartup = (step, error) => startupEstablished || idle ? error : startupFailure(step, error);
  function markStartupPeerFailure() {
    if (!signal.aborted && (armed || captureEarlyStartupPeer) && !startupEstablished && !idle &&
        receivedDeliveries === lastAckWritten) captureStartupPeer = true;
  }
  function markBindPeerFailure() {
    if (!signal.aborted && startupEstablished && !idle) captureBindPeer = true;
  }
  const childError = error => stop(duringStartup("startup-child-error", error), "broker-error");
  const pipeError = error => stop(duringStartup("startup-child-error", error), "pipe-error");
  child.on("error", childError);
  child.once("exit", () => {
    if (drained) return;
    markStartupPeerFailure();
    markBindPeerFailure();
    stop(duringStartup("startup-child-exit", new Error("Original Security child exited early")), "broker-exit");
  });
  child.stdin.on("error", error => {
    if (writingRetentionAck) stop(duringStartup("startup-child-error", error), "ack-write");
    else pipeError(error);
  });
  child.stdout.on("error", pipeError);
  child.stderr.on("error", pipeError);
  child.stderr.on("data", (chunk) => {
    markStartupPeerFailure();
    markBindPeerFailure();
    if (captureStartupPeer && startupStderr) {
      startupStderr = Buffer.isBuffer(chunk) && startupStderr.length + chunk.length <= MAX_STARTUP_DIAGNOSTIC
        ? Buffer.concat([startupStderr, chunk]) : undefined;
    }
    if (captureBindPeer && bindStderr) {
      bindStderr = Buffer.isBuffer(chunk) && bindStderr.length + chunk.length <= MAX_STARTUP_DIAGNOSTIC
        ? Buffer.concat([bindStderr, chunk]) : undefined;
    }
    let step = "startup-child-stderr";
    if (armed) {
      if (receivedDeliveries === 0) step = "startup-child-stderr-before-delivery";
      else if (lastAckWritten < receivedDeliveries) step = "startup-child-stderr-delivery-pending";
      else step = "startup-child-stderr-ack-written";
    }
    const bindStep = lastAckWritten < receivedDeliveries ? "stderr-ack-pending" : "stderr-ack-written";
    stop(duringStartup(step, new Error("Original Security child fault")), bindStep);
  });
  child.once("close", () => {
    revoked[Symbol.dispose]();
    if (!drained) stop(duringStartup("startup-child-close", new Error("Original Security child closed early")), "broker-close");
  });

  function send(kind, values = {}, onWritten) {
    signal.throwIfAborted();
    const isAck = kind === "retained";
    if (isAck) writingRetentionAck = true;
    child.stdin.write(JSON.stringify({ scope: SCOPE, kind, lifetimeId, ...values }) + "\n",
      (error) => {
        if (isAck) writingRetentionAck = false;
        if (error) stop(error, isAck ? "ack-write" : "command-write");
        else onWritten?.();
      });
  }

  function expect(kind, active, accept = (v) => v) {
    active.throwIfAborted();
    assert.equal(expected, undefined, "Concurrent commands on original Security reader");
    let request;
    const result = new Promise((resolve, reject) => {
      const listener = addAbortListener(active, () => reject(active.reason));
      request = { kind, accept, resolve, cleanup: () => listener[Symbol.dispose]() };
      expected = request;
    });
    return result.finally(() => { request.cleanup(); if (expected === request) expected = undefined; });
  }

  async function flush(bytes, contentSha256, active) {
    const result = await beforeStop(active, () => store.writeAndFlush({ bytes: Buffer.from(bytes), contentSha256, signal: active }));
    const { receiptId } = result;
    assert.match(receiptId, HASH);
    assert.deepEqual(result, { receiptId, contentSha256, storeId, flushCompleted: true });
    return result;
  }

  async function retain(payload) {
    assert.ok(!retaining, "Overlapping original Security deliveries");
    assert.deepEqual(Object.keys(payload).sort(), ["delivery", "deliverySha256", "sequence"]);
    assert.equal(payload.sequence, sequence + 1);
    assert.equal(typeof payload.delivery, "string");
    const exact = Buffer.from(payload.delivery, "base64");
    assert.ok(exact.length > 0 && exact.length <= MAX_DELIVERY_BYTES && exact.toString("base64") === payload.delivery);
    assert.equal(digest(exact), payload.deliverySha256, "Exact Security delivery changed");
    const data = JSON.parse(utf8.decode(exact));
    assert.deepEqual(Object.keys(data).sort(), ["Bookmark", "RawXML", "Record"]);
    assert.ok(typeof data.Bookmark === "string" && data.Bookmark.length > 0);
    assert.equal(typeof data.RawXML, "string");
    const record = data.Record;
    if (record) {
      assert.equal(record.channel, "Security");
      assert.equal(record.computer.toLowerCase(), computer);
      assert.equal(record.provider.toLowerCase(), "{54849625-5478-4994-a5ba-3e3b0328c30d}");
      assert.ok(record.id === 4688 || record.id === 5061);
      assert.match(record.recordId, RECORD);
      assert.ok(BigInt(record.recordId) > lastRecordId && data.RawXML.length > 0);
    } else assert.equal(data.RawXML, "");
    let cngProof;
    const checkpoint = idle;
    if (cng && record?.id === 5061 && typeof record.fields.KeyName === "string" &&
      record.fields.KeyName.startsWith(expectedKey + "-")) {
      assert.ok(checkpoint?.emitted && !checkpoint.retained, "Original CNG checkpoint arrived before its armed probe or repeated");
      cngProof = machineCngOpenProbe(startupNonce, checkpoint.nonce);
      const fields = record.fields;
      assert.deepEqual({
        startupNonce, keyName: fields.KeyName, subjectSid: fields.SubjectUserSid, provider: fields.ProviderName,
        keyType: fields.KeyType, operation: fields.Operation, status: fields.ReturnCode?.toLowerCase(), keywords: fields.Keywords,
      }, cngProof, "Original 5061 differs from the approved absent machine-key Open");
    }
    retaining = true;
    let retentionStep = "receipt-flush";
    const started = performance.now();
    const recordDelivery = (event, extra) => trace?.({ event, source, sequence: payload.sequence,
      deliverySha256: payload.deliverySha256, elapsedMs: performance.now() - started, ...extra });
    previousDeliveryTrace?.("reader-next-delivery", { nextSequence: payload.sequence });
    previousDeliveryTrace = undefined;
    const namedCng = cng && !calibrationClosed && record?.id === 5061 && record.fields.KeyName === expectedKey;
    recordDelivery("delivery-validated", { eventId: record?.id, recordId: record?.recordId, ...(namedCng && { namedCng: true }) });
    const active = AbortSignal.any([signal, AbortSignal.timeout(600)]);
    try {
      const { receiptId, contentSha256 } = await flush(exact, payload.deliverySha256, active);
      recordDelivery("delivery-flushed", { receiptId, contentSha256 });
      retentionStep = "receipt-readback";
      const nonce = randomBytes(32).toString("hex");
      const recovered = await beforeStop(active, () => store.readBack({ receiptId, nonce, maxBytes: MAX_DELIVERY_BYTES, signal: active }));
      const proof = Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256 }));
      assert.ok(Buffer.isBuffer(recovered?.bytes) && recovered.bytes.equals(exact) &&
        Buffer.isBuffer(recovered.signature) && recovered.signature.length === 64 && verify(null, proof, storeKey, recovered.signature),
      "Independent Security delivery readback differs");
      recordDelivery("readback-verified", { receiptId });
      retentionStep = undefined;
      let namedReference;
      if (record) {
        lastRecordId = BigInt(record.recordId);
        const dataHash = { recordId: record.recordId, eventId: record.id, bookmarkSha256: digest(data.Bookmark),
          eventSha256: digest(data.RawXML), time: decimalTime(record.auditTimeFileTime) };
        if (!calibrationClosed && record.id === 5061 && record.fields.KeyName === expectedKey) {
          assert.ok(startupEvents.length < 32, "Original named Security calibration exceeded the evidence bound");
          startupEvents.push({ ...dataHash, record });
        }
        if (record.id === 4688) {
          const command = (nonce) => startupProfile.ProbeCommandBeforeNonce + nonce + startupProfile.ProbeCommandAfterNonce;
          if (!calibrationClosed && record.fields.CommandLine === command(startupNonce) &&
              record.fields.NewProcessName?.toLowerCase() === startupProfile.ProbeImage.toLowerCase() &&
              record.fields.SubjectUserSid === "S-1-5-18") {
            assert.equal(finalProbe, undefined, "Original positive Security ending probe repeated");
            finalProbe = dataHash;
            if (trace) finalProbeTrace = recordDelivery;
          }
          if (!cng && idle && record.fields.CommandLine === command(idle.nonce)) {
            assert.equal(idle.retained, undefined, "Original positive Security idle probe repeated");
            idle.retained = dataHash;
          }
        }
        if (cngProof) {
          assert.equal(idle, checkpoint, "Original CNG checkpoint changed during retention");
          idle.retained = dataHash;
          idle.cng = cngProof;
        }
        if (namedCreation && record.id === 5061 && record.fields.KeyName === namedCreation.containerName &&
          record.fields.Operation === "%%2481") {
          assert.equal(namedCreation.reference, undefined, "Original named CNG creation was delivered twice");
          namedReference = namedCreation.reference = Object.freeze({ receiptId, contentSha256 });
        }
      }
      sequence++;
      if (trace) previousDeliveryTrace = recordDelivery;
      send("retained", { sequence, deliverySha256: payload.deliverySha256, receiptId }, () => {
        lastAckWritten = payload.sequence;
        recordDelivery("ack-written", { receiptId });
        if (namedReference) namedCreation.retained.resolve(namedReference);
      });
      if (record && finalProbe?.recordId === record.recordId) startupRetained.resolve();
    } catch (error) {
      recordDelivery("delivery-failed", { step: error.step ?? retentionStep, code: error.code, kind: error.name });
      if (retentionStep && !signal.aborted) {
        const cause = retentionStep === "receipt-flush" && active.aborted ?
          new StoreAuditWriteError("window", error) : error;
        throw new StoreAuditRetentionError(retentionStep, cause);
      }
      throw error;
    } finally { retaining = false; }
  }

  child.stdout.on("data", (chunk) => {
    if (signal.aborted) return;
    try {
      assert.ok(Buffer.isBuffer(chunk) && bytes.length + chunk.length <= MAX_FRAME, "Oversized original Security frame");
      bytes = Buffer.concat([bytes, chunk]);
      for (let end = bytes.indexOf(10); end >= 0; end = bytes.indexOf(10)) {
        const { scope, kind, lifetimeId: observed, ...payload } = JSON.parse(utf8.decode(bytes.subarray(0, end)));
        bytes = bytes.subarray(end + 1);
        assert.equal(scope, SCOPE);
        assert.equal(observed, lifetimeId);
        if (kind === "retain") {
          receivedDeliveries++;
          void retain(payload).catch(error => stop(duringStartup("startup-framing", error),
            error instanceof StoreAuditRetentionError ? error.step : "protocol"));
          continue;
        }
        assert.equal(kind, expected?.kind, "Unexpected reply from original Security process");
        const request = expected;
        const result = request.accept(payload);
        expected = undefined;
        if (kind === "drained") drained = true;
        request.resolve(result);
      }
    } catch (error) { stop(duringStartup("startup-framing", error), "protocol"); }
  });

  const ready = expect("armed", AbortSignal.any([signal, AbortSignal.timeout(10000)]), (ack) => {
    assert.deepEqual(ack, { pid: child.pid, roleSid, floor });
    armed = true;
    return true;
  });
  void ready.catch(stop);
  send("open", { roleSid, computer, certreqImage, baseline, floor, startupProfile, leaseExpiryUtc });

  async function command(reply, kind, params, options, check, startupStep) {
    const active = AbortSignal.any([signal, options.signal]);
    const result = expect(reply, active, startupStep ? payload => {
      try { return check(payload); }
      catch (error) { throw startupFailure(startupStep, error); }
    } : check);
    void result.catch(() => {});
    try { send(kind, params); return await result; }
    catch (error) {
      const failure = startupStep ? startupFailure(startupStep, error) : error;
      stop(failure);
      throw failure;
    }
  }

  async function arm(candidate, { signal: attempt }) {
    try {
      assert.deepEqual(candidate, protectedBinding);
      return await beforeStop(AbortSignal.any([signal, attempt]), () => ready);
    } catch (error) { stop(error); throw error; }
  }

  async function closeAndPublishWindow(candidate, options) {
    try { return await publishStartup(candidate, options); }
    catch (error) { stop(error); throw error; }
  }

  async function publishStartup(candidate, options) {
    assert.deepEqual(candidate, protectedBinding);
    assert.equal(calibrationClosed, false);
    const active = AbortSignal.any([signal, options.signal]);
    // The native subscription drains on its own. Request its boundary only
    // after the exact ending probe has been independently reopened.
    try { await beforeStop(active, () => startupRetained.promise); }
    catch (error) {
      if (!signal.aborted && options.signal.aborted && options.signal.reason?.name === "TimeoutError") {
        throw startupFailure("startup-catchup-timeout", error);
      }
      throw error;
    }
    const ended = await command("startup", "await-startup", {}, options, (reported) => {
      assert.ok(finalProbe && reported.eventId === 4688);
      const { time: _, ...expectedProbe } = finalProbe;
      assert.deepEqual(reported, expectedProbe);
      finalProbeTrace?.("reader-startup-reply");
      finalProbeTrace = undefined;
      return finalProbe;
    }, "startup-ending-ack");
    const creates = startupEvents.filter((r) => r.record.fields.Operation === "%%2481" && r.record.fields.ReturnCode === "0x0");
    if (creates.length !== 1) throw startupFailure("startup-create");
    const opens = startupEvents.filter((r) => BigInt(r.recordId) < BigInt(creates[0].recordId) &&
      r.record.fields.Operation === "%%2480" && r.record.fields.ReturnCode.toLowerCase() === "0x80090016");
    if (opens.length !== 1) throw startupFailure("startup-open");
    const row = ({ record, recordId, eventSha256, time }) => {
      const f = record.fields;
      return { eventId: 5061, providerGuid: record.provider, computer: record.computer.toLowerCase(),
        subjectSid: f.SubjectUserSid, provider: f.ProviderName, keyName: f.KeyName, keyType: f.KeyType,
        operation: f.Operation, status: f.ReturnCode.toLowerCase(), algorithm: f.AlgorithmName,
        success: f.Keywords === "0x8020000000000000", failure: f.Keywords === "0x8010000000000000",
        recordId, observedFileTime: time, rawEventSha256: eventSha256 };
    };
    calibrationClosed = true;
    current = ended.recordId;
    try {
      return await beforeStop(active, () => publishCalibration({ logSha256: logIdentitySha256, startingBookmarkSha256,
        startingRecordId: floor, throughRecordId: ended.recordId, originalStrictSubscription: true, lossCount: 0,
        openFailure: row(opens[0]), create: row(creates[0]), endingProbe: { eventId: 4688,
          providerGuid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", computer, nonce: startupNonce,
          recordId: ended.recordId, observedFileTime: ended.time, bookmarkSha256: ended.bookmarkSha256,
          rawEventSha256: ended.eventSha256 } }, { signal: active }));
    } catch (error) { throw startupFailure("startup-publication", error); }
  }

  async function requireCurrentCursor(cursor, options) {
    return command("cursor", "require-cursor", cursor, options, (reply) => {
      assert.deepEqual(reply, cursor);
      startupEstablished = true;
      return true;
    }, "startup-cursor");
  }

  async function readApprovedProbe({ challenge, afterRecordId, signal: attempt }) {
    try {
      assert.equal(afterRecordId, current);
      assert.match(challenge.nonce, HASH);
      assert.equal(idle, undefined);
      if (cng) assert.ok(calibrationClosed, "Original CNG startup proof required before ongoing cuts");
      idle = { nonce: challenge.nonce };
      const active = AbortSignal.any(cng ? [signal, attempt, AbortSignal.timeout(320)] : [signal, attempt]);
      await command("probe-armed", cng ? "read-cng-probe" : "read-probe", { nonce: challenge.nonce, after: current }, { signal: active },
        (ack) => assert.deepEqual(ack, { nonce: challenge.nonce, after: current }));
      const delivered = expect("probe", active, (e) => {
        assert.ok(idle.retained);
        const { time: _, ...original } = idle.retained;
        assert.deepEqual(e, { ...original, nonce: challenge.nonce });
        return e;
      });
      void delivered.catch(() => {});
      await beforeStop(active, () => {
        idle.emitted = true;
        const approved = cng ? { nonce: challenge.nonce, keyName: machineCngOpenProbe(startupNonce, challenge.nonce).keyName } : challenge;
        return emitProbe(approved, { signal: active });
      });
      const probe = await delivered;
      assert.equal(probe.eventId, cng ? 5061 : 4688);
      assert.ok(BigInt(probe.recordId) > BigInt(current));
      const body = { scope: cng ? "cng-positive-machine-open-v1" : "security-positive-idle-v1", ...binding, lifetimeId,
        nonce: challenge.nonce, logIdentitySha256, afterRecordId: current, recordId: probe.recordId,
        eventId: probe.eventId, bookmarkSha256: probe.bookmarkSha256, eventSha256: probe.eventSha256,
        ...(cng && { cng: idle.cng }) };
      const persisted = Buffer.from(JSON.stringify(body));
      const contentSha256 = digest(persisted);
      const retained = await flush(persisted, contentSha256, active);
      current = probe.recordId;
      return { ...body, receiptId: retained.receiptId };
    } catch (error) { stop(error); throw error; }
    finally { idle = undefined; }
  }

  // Watch one approved enrollment on the original CNG delivery pipe after
  // startup. The result is only the audit side of the named CNG proof.
  function armNamedCngCreation(containerName) {
    signal.throwIfAborted();
    assert.ok(cng && startupEstablished && !retaining && receivedDeliveries === lastAckWritten && !namedCreation,
      "Original named CNG audit window is unavailable");
    assert.match(containerName, CONTAINER);
    const retained = Promise.withResolvers();
    namedCreation = { containerName, retained };
    return Object.freeze({
      afterRecordId: lastRecordId.toString(),
      async read({ signal: attempt }) {
        assert.ok(attempt instanceof AbortSignal);
        return beforeStop(AbortSignal.any([signal, attempt]), () => retained.promise);
      },
    });
  }

  async function stopAndDrain(options) {
    try {
      if (!signal.aborted && !drained) await command("drained", "stop", {}, options, (ack) => assert.deepEqual(ack, { last: current }));
      const result = await beforeStop(options.signal, () => closed);
      const completed = !signal.aborted && drained && result.code === 0 && result.kill === null;
      if (completed) fail.abort(new Error("Original Security observation was drained"));
      return completed;
    } catch (error) { stop(error); throw error; }
  }

  async function startupPeerDiagnostic() {
    await closed;
    if (!captureStartupPeer || !startupStderr) return undefined;
    const line = startupStderr.toString("latin1");
    if (!line.endsWith("\n")) return undefined;
    return STARTUP_PEER_STEPS.get(line.replace(/\r?\n$/, ""));
  }

  function bindFailureDiagnostic() {
    // The protected caller reads this after its existing cleanup so an exact
    // peer line can finish draining without delaying the original abort.
    if (captureBindPeer && bindStderr) {
      const line = bindStderr.toString("latin1");
      const known = line.endsWith("\n") && STARTUP_PEER_STEPS.get(line.replace(/\r?\n$/, ""));
      if (known) return known.slice("startup-".length);
    }
    return firstBindFailure;
  }

  const reader = Object.freeze({ signal, lifetimeId, logIdentitySha256, startingBookmarkSha256, requireCurrentCursor, readApprovedProbe,
    ...(cng && { cngStartupNonce: startupNonce, armNamedCngCreation }) });
  return Object.freeze({ reader, arm, closeAndPublishWindow, stopAndDrain, startupPeerDiagnostic, bindFailureDiagnostic });
}

function openStoreSecurityObserverProcess(options) {
  return openStoreAuditObserverProcess("security", options);
}

function openStoreCngObserverProcess({ emitCngProbe, ...options }) {
  return openStoreAuditObserverProcess("cng", { ...options, emitProbe: emitCngProbe });
}

module.exports = { openStoreSecurityObserverProcess, openStoreCngObserverProcess, StoreAuditRetentionError, StoreAuditStartupError };
