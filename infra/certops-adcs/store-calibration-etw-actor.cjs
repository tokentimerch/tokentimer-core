"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, randomBytes } = require("node:crypto");
const { once } = require("node:events");
const { createConnection } = require("node:net");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");
const { createStoreEtwCutReader, openProtectedStoreEtwCutSource } = require("./store-etw-cut-reader.cjs");
const { openProtectedStoreProcessTrace } = require("./store-etw-process-trace.cjs");
const { holdStoreNativeReaderFiles } = require("./store-native-reader-process.cjs");
const { readSignedReview } = require("./store-native-proof-review.cjs");

const SCOPE = "certops-adcs-store-etw-actor-v1";
const LOSS_RECEIPT_SCHEMA = "certops-adcs-store-original-loss-signal-v1";
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const ROLES = ["checkpoint", "loss", "processTrace", "retention", "startup"];
const PIPE_PREFIX = ["", "", ".", "pipe", ""].join(String.fromCharCode(92));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const nonce = () => randomBytes(32).toString("hex");

const ACTOR_FAILURE_PREFIX = "protected ETW actor failed: ";
const BIND_FAILURES = new Map([
  ["invalid protected ETW wire frame", "bind-loss-wire"],
  ["noncanonical or unexpected protected ETW wire fields", "bind-loss-wire"],
  ["original reader loss scope, phase or selection differs", "bind-loss-wire"],
  ["original reader process identity required before arming loss", "bind-loss-identity"],
  ["original process PID differs", "bind-loss-pid"],
  ["original process creation FILETIME differs", "bind-loss-filetime"],
  ["original process image differs", "bind-loss-image"],
  ["original process SID differs", "bind-loss-sid"],
  ["original process token SID unavailable", "bind-loss-sid"],
  ["original audit reader broker is unavailable", "bind-loss-broker"],
  ["original audit reader broker PID differs", "bind-loss-broker"],
  ["audit reader predates its claimed original broker", "bind-loss-broker"],
  ["original audit reader parent identity is invalid", "bind-loss-ancestry"],
  ["selected reader process chain differs from the protected parent", "bind-loss-ancestry"],
  ["the original protected audit reader process chain is unavailable", "bind-loss-ancestry"],
]);
const PENDING_BIND_FAILURES = new Map([
  ["original ETW source ended before the owned final request", "bind-loss-trace"],
  ["original process trace request is incomplete or oversized", "bind-loss-trace"],
  ["truncated or oversized protected ETW wire frame", "bind-loss-wire"],
]);

function createEtwBindLossDiagnostics(reportStep) {
  const limit = 1024;
  let state = "idle", pending = Buffer.alloc(0), remaining = limit, lineCount = 0, admittedPrefix = false;
  let startedDuringBind = false, nativeStep, pendingBindStep, readerEnded = false;

  function stderr(chunk) {
    if (state === "idle" || state === "complete" || remaining === 0 || readerEnded) return;
    if (pending.length === 0) startedDuringBind = state === "binding";
    const part = chunk.subarray(0, remaining);
    remaining -= part.length;
    pending = Buffer.concat([pending, part]);
    for (let end; lineCount < 4 && (end = pending.indexOf(10)) !== -1;) {
      const original = startedDuringBind;
      startedDuringBind = state === "binding";
      let line = pending.subarray(0, end).toString("utf8");
      pending = pending.subarray(end + 1);
      if (++lineCount === 1) {
        admittedPrefix = line.startsWith(ACTOR_FAILURE_PREFIX);
        line = line.slice(ACTOR_FAILURE_PREFIX.length);
      }
      if (!admittedPrefix) break;
      const step = BIND_FAILURES.get(line);
      if (step && !nativeStep) {
        nativeStep = step;
        if (state === "failed") reportStep(step);
      }
      // Generic close/trace errors can also result from cleanup. They only
      // classify the primary failure if that line started during the bind.
      const pendingStep = PENDING_BIND_FAILURES.get(line);
      if (original && !pendingBindStep && pendingStep) {
        pendingBindStep = pendingStep;
        if (state === "failed" && !nativeStep) reportStep(pendingStep);
      }
    }
    if ((!admittedPrefix && lineCount > 0) || lineCount === 4 || remaining === 0) {
      pending = Buffer.alloc(0);
      remaining = 0;
    }
  }

  async function bind(run, caller, actor, reader) {
    state = "binding";
    const signal = AbortSignal.any([caller, actor, reader]);
    let stage = "bind-loss-identity";
    try {
      signal.throwIfAborted();
      await run({ signal, onBindStage: next => { stage = next; } });
      signal.throwIfAborted();
      state = "complete";
    } catch (error) {
      state = "failed";
      const callerEnded = caller.aborted && signal.reason === caller.reason;
      readerEnded = reader.aborted && signal.reason === reader.reason && !callerEnded;
      const fallback = signal.aborted ?
        (callerEnded && caller.reason?.name === "TimeoutError" ?
          "bind-loss-timeout" : "bind-loss-actor") : stage;
      reportStep(readerEnded ? "bind-loss-reader-ended" : nativeStep ?? pendingBindStep ?? fallback);
      throw error;
    }
  }

  return Object.freeze({ stderr, bind });
}

function decode(value, limit) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length <= limit && bytes.toString("base64") === value);
  return bytes;
}

function exchange(stream, limit, includeBytes = false) {
  const frames = readStoreCollectorFrames(stream, limit, includeBytes)[Symbol.asyncIterator]();
  return Object.freeze({
    async read(signal) {
      const { value, done } = await beforeAbort(signal, () => frames.next());
      assert.equal(done, false, "The original ETW actor closed a control pipe");
      return value;
    },
    send(value, signal) {
      return beforeAbort(signal, () => writeFrame(stream, wire(value)));
    },
    frames,
  });
}

function openStoreEtwLoss({ socket, binding, sourceName, lifetimeId, sessionGuid, nativePublicKey, store }) {
  const loss = exchange(socket, undefined, true);
  let bound, armed, exited, interrupted, retained;

  return Object.freeze({
    async bindLossReader({ pid, createdFileTime, brokerPid }, { signal, onBindStage = () => {} }) {
      assert.equal(bound, undefined);
      assert.ok(Number.isInteger(pid) && pid > 0);
      assert.ok(Number.isInteger(brokerPid) && brokerPid > 0 && brokerPid !== pid);
      assert.match(createdFileTime, FILETIME);
      const request = { scope: SCOPE, kind: "bindLoss", binding, source: sourceName, lifetimeId,
        pid, createdFileTime, brokerPid, nonce: nonce() };
      onBindStage("bind-loss-wire");
      await loss.send(request, signal);
      onBindStage("bind-loss-ack");
      const reply = await loss.read(signal);
      assert.deepEqual(reply.value, { ...request, kind: "bound" });
      bound = reply.bytes;
    },
    async interruptOriginalReader({ fault, signal }, interrupt) {
      assert.ok(bound);
      assert.equal(interrupted, undefined);
      assert.equal(fault.source, sourceName);
      assert.equal(fault.lifetimeId, lifetimeId);
      interrupted = true;
      const request = { scope: SCOPE, kind: "arm", binding, source: sourceName, lifetimeId,
        faultStartedFileTime: fault.faultStartedFileTime, nonce: nonce() };
      await loss.send(request, signal);
      const reply = await loss.read(signal);
      assert.deepEqual(reply.value, { ...request, kind: "armed" });
      armed = reply.bytes;
      await interrupt();
      const exit = await loss.read(signal);
      const { lossFileTime, ...receipt } = exit.value;
      assert.match(lossFileTime, FILETIME);
      assert.deepEqual(receipt, { ...request, kind: "exited" });
      exited = exit;
      return { ...fault, lossFileTime };
    },
    async retain({ finalReceipt, lossFileTime, signal }) {
      signal.throwIfAborted();
      assert.ok(bound && armed && exited, "Original loss pipe replies are incomplete");
      assert.equal(retained, undefined);
      assert.equal(exited.value.lossFileTime, lossFileTime);
      const final = readSignedReview({ ...finalReceipt, publicKey: nativePublicKey });
      assert.equal(final.scope, "certops-adcs-store-native-process-trace-v1");
      assert.equal(final.kind, "final");
      assert.deepEqual(final.binding, binding);
      assert.equal(final.anchor.sessionGuid, sessionGuid);
      assert.equal(final.lossFileTime, lossFileTime);
      // Custody reopens these exact pipe bytes. Only the final cut receipt bears
      // a native signature, which binds the loss time but not the role pipe replies.
      const bytes = wire({ schema: LOSS_RECEIPT_SCHEMA, binding,
        pipeRepliesBase64: [bound, armed, exited.bytes].map(reply => reply.toString("base64")),
        finalReceipt });
      retained = true;
      const contentSha256 = hash(bytes);
      const { receiptId } = await store.writeAndFlush({ bytes, contentSha256, signal });
      const reopened = await store.readBack({ receiptId, nonce: nonce(), maxBytes: bytes.length, signal });
      assert.ok(reopened.bytes.equals(bytes), "Off-host reopen changed the original loss signal");
      return Object.freeze({ receiptId, contentSha256 });
    },
  });
}

async function openStoreCalibrationEtwActor({ config, program, signerSeed, nativePublicKey, readerPublicKey,
  reviewerPublicKey, signCut, store, approvedImageSha256, signal, reportStep = () => {} }) {
  assert.equal(process.platform, "win32");
  assert.ok(Buffer.isBuffer(signerSeed) && signerSeed.length === 32);
  const { binding, etwBinding, computer } = config;
  const terminal = new AbortController();
  const live = AbortSignal.any([signal, terminal.signal]);
  reportStep("file-guard");
  const files = await holdStoreNativeReaderFiles({ files: [program], signal: live });
  const active = AbortSignal.any([live, files.signal]);
  const sockets = new Map();
  const bindDiagnostics = createEtwBindLossDiagnostics(reportStep);
  let child, exited, release, shuttingDown = false, finalRequested = false;

  function stop(error) {
    if (!shuttingDown) terminal.abort(error);
  }

  function finish() {
    return release ??= (async () => {
      shuttingDown = true;
      for (const socket of sockets.values()) socket.destroy();
      child?.stdin.end();
      const exit = child?.pid && await beforeAbort(AbortSignal.timeout(9000), () => exited);
      await files.release();
      if (exit) assert.deepEqual(exit, [0, null], "Original ETW actor release was not verified");
    })();
  }

  try {
    reportStep("actor-spawn");
    active.throwIfAborted();
    const configuration = wire(config);
    child = spawn(program.path, ["--stdio", "--config-sha256=" + hash(configuration)], {
      windowsHide: true, stdio: ["overlapped", "overlapped", "pipe"],
    });
    exited = once(child, "close");
    void exited.catch(() => {});
    child.once("error", stop);
    child.once("exit", (code, signal) => {
      if (!(finalRequested && code === 0 && signal === null)) stop(new Error("Original ETW actor exited"));
    });
    for (const stream of [child.stdin, child.stdout, child.stderr]) stream.on("error", stop);
    child.stderr.on("data", chunk => {
      bindDiagnostics.stderr(chunk);
      stop(new Error("Original ETW actor reported a native failure"));
    });
    active.addEventListener("abort", () => void finish().catch(() => {}), { once: true });
    const startup = AbortSignal.any([active, AbortSignal.timeout(15000)]);
    const actor = exchange(child.stdout);
    reportStep("actor-config");
    await beforeAbort(startup, () => writeFrame(child.stdin, wire({ scope: SCOPE,
      configuration: configuration.toString("base64"), signerSeed: signerSeed.toString("base64") })));
    signerSeed.fill(0);
    reportStep("actor-ready");
    const ready = await actor.read(startup);
    assert.equal(ready.scope, SCOPE);
    assert.equal(ready.kind, "ready");
    assert.deepEqual(ready.binding, binding);
    assert.deepEqual(ready.etwBinding, etwBinding);
    assert.equal(ready.computer.toLowerCase(), computer.toLowerCase());
    const originalComputer = ready.computer;
    assert.equal(ready.etwSpkiSha256, config.etwSpkiSha256);
    assert.match(ready.sessionGuid, GUID);
    reportStep("actor-pipes");
    assert.deepEqual(Object.keys(ready.pipes).sort(), ROLES);
    assert.equal(new Set(Object.values(ready.pipes)).size, ROLES.length);
    await Promise.all(ROLES.map(async role => {
      const endpoint = ready.pipes[role];
      assert.ok(endpoint.startsWith(PIPE_PREFIX));
      assert.match(endpoint.slice(PIPE_PREFIX.length), /^[a-zA-Z0-9_-]{12,160}$/);
      const socket = createConnection(endpoint);
      socket.on("error", stop);
      sockets.set(role, socket);
      await beforeAbort(startup, () => once(socket, "connect"));
    }));

    const retained = exchange(sockets.get("retention"), 24576);
    const retaining = (async () => {
      for await (const request of retained.frames) {
        assert.equal(request.scope, SCOPE);
        assert.ok(request.kind === "record" || request.kind === "startup");
        const bytes = decode(request.bytes, 16384);
        assert.equal(hash(bytes), request.contentSha256);
        const attempt = AbortSignal.any([active, AbortSignal.timeout(600)]);
        const receipt = await store.writeAndFlush({ bytes, contentSha256: request.contentSha256, signal: attempt });
        await retained.send(receipt, attempt);
      }
    })();
    void retaining.catch(stop);

    const trace = openProtectedStoreProcessTrace({ binding, signal: active,
      input: sockets.get("processTrace"), output: sockets.get("processTrace"),
      nativePublicKey, nativeSpkiSha256: config.etwSpkiSha256, expectedComputer: originalComputer, expectedSessionGuid: ready.sessionGuid });
    const checkpoint = sockets.get("checkpoint");
    const baselineSha256 = hash(wire({ scope: SCOPE, binding, etwBinding, sessionGuid: ready.sessionGuid, computer: originalComputer }));
    const options = { binding, memberVmId: etwBinding.VMID, nativeBinding: etwBinding, sessionGuid: ready.sessionGuid,
      baselineSha256, nativePublicKey, nativeSpkiSha256: config.etwSpkiSha256, readerPublicKey, signal: active };
    const source = openProtectedStoreEtwCutSource({ ...options, checkpointInput: checkpoint, checkpointOutput: checkpoint, signCut });
    const startupPipe = exchange(sockets.get("startup"));
    let originalHost;
    const window = {
      computer: originalComputer, approvedImagePath: config.serviceImage, approvedImageSha256, expectedEtwImage: config.expectedEtwImage,
      sessionGuid: ready.sessionGuid, launchIntentSha256: config.launchIntentSha256,
      controllerSha256: etwBinding.ControllerIdentitySHA256, armedFiletime: config.armedFiletime,
      finalStartupFiletime: config.finalStartupFiletime, afterOrdinal: "0", scmProcess: ready.services,
    };
    const reader = createStoreEtwCutReader({ ...options, post: (route, body, attempt) => {
      assert.ok(Object.hasOwn(source.handlers, route));
      return source.handlers[route](body, attempt);
    }, reviewerPublicKey, startup: { window, store,
      async readOriginalHandles(host, { signal }) {
        const createdFileTime = BigInt(host.CreatedFiletime).toString(16).padStart(16, "0");
        const candidate = { pid: host.Pid, createdFileTime };
        if (originalHost) assert.deepEqual(candidate, originalHost);
        await startupPipe.send({ scope: SCOPE, kind: "readHandles", ...candidate }, signal);
        const { scope, kind, scm, host: observed } = await startupPipe.read(signal);
        assert.equal(scope, SCOPE);
        assert.equal(kind, "handles");
        originalHost = candidate;
        return { scm, host: observed };
      },
      async readStartupEvent(challenge, { signal }) {
        assert.equal(challenge.pid, originalHost?.pid);
        await startupPipe.send({ scope: SCOPE, kind: "bindService", ...originalHost, challenge }, signal);
        const receipt = await startupPipe.read(signal);
        return { bytes: decode(receipt.bytes, 8192), signature: decode(receipt.signature, 64),
          retainedReceiptId: receipt.retainedReceiptId };
      },
    } });

    const { lossSource: sourceName, lossLifetimeId: lifetimeId } = config;
    const loss = openStoreEtwLoss({ socket: sockets.get("loss"), binding, sourceName, lifetimeId,
      sessionGuid: ready.sessionGuid, nativePublicKey, store });
    let lossSignalReceipt;
    return Object.freeze({ reader, processTrace: Object.freeze({
      ...trace,
      get lossSignalReceipt() { return lossSignalReceipt; },
      async readFinalCut(options) {
        finalRequested = true;
        let authenticated;
        const final = await trace.readFinalCut({ ...options, onAuthenticatedReceipt: (...record) => { authenticated = record; } });
        const completed = AbortSignal.any([options.signal, active, AbortSignal.timeout(9000)]);
        assert.deepEqual(await beforeAbort(completed, () => exited), [0, null], "Original ETW actor did not drain after its final cut");
        lossSignalReceipt = await loss.retain({ finalReceipt: authenticated[0], lossFileTime: options.lossFileTime, signal: options.signal });
        options.onAuthenticatedReceipt?.(...authenticated);
        return final;
      },
    }), bindLossReader: (identity, { signal, readerSignal }) =>
      bindDiagnostics.bind(attempt => loss.bindLossReader(identity, attempt), signal, active, readerSignal),
    interruptOriginalReader: loss.interruptOriginalReader, release: finish });
  } catch (error) {
    signerSeed.fill(0);
    try { await finish(); }
    catch (releaseError) { throw new AggregateError([error, releaseError], "Original ETW setup and release failed"); }
    throw error;
  }
}

module.exports = { createEtwBindLossDiagnostics, openStoreCalibrationEtwActor, openStoreEtwLoss };
