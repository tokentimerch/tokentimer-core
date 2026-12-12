"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { spawn } = require("node:child_process");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { calibrateInstalledStoreService } = require("../infra/certops-adcs/store-service-calibration.cjs");
const { prepareStoreCalibrationWithOriginalSources } = require("../infra/certops-adcs/store-calibration-member.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const bytes = value => Buffer.from(JSON.stringify(value));
const pem = ({ publicKey }) => publicKey.export({ type: "spki", format: "pem" });
const signed = (raw, key) => ({ receiptBase64: raw.toString("base64"), signatureBase64: sign(null, raw, key.privateKey).toString("base64") });
const roles = ["ca", "cng", "etw", "security"];
const windowsTime = 134406432000000000n;
const fileTime = offset => (windowsTime + BigInt(offset)).toString(16).padStart(16, "0");
const installedApp = "C:\\Program Files\\TokenTimerAgent\\app";
const hostImage = installedApp + "\\bin\\tokentimer-agent-host-amd64.exe";
const workerImage = installedApp + "\\runtime\\amd64\\node.exe";
const command = '"' + hostImage + '" "' + workerImage + '" "' + installedApp + '\\bin\\tokentimer-agent.js"';
const provider = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}";

// These are separate benign children exercising the actual relay/handle
// protocols. SCM, native data and independent-role custody are fixture inputs.
function calibrationFixture(t, overrides = {}) {
  const controller = new AbortController();
  const rolesLive = Object.fromEntries(roles.map(source => [source, new AbortController()]));
  const reviewer = generateKeyPairSync("ed25519");
  const custodian = generateKeyPairSync("ed25519");
  const retention = new Map();
  const binding = {
    archiveSha256: hash("archive"), collectorSha256: hash("collector"), preparationSha256: hash("prepare"),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000,
  };
  const scope = { archiveSha256: binding.archiveSha256, observationRunId: binding.observationRunId };
  const host = { pid: 81, createdFileTime: fileTime(2) };
  const pair = {
    ...scope, armedFileTime: fileTime(1), hostPid: host.pid, hostCreatedFileTime: host.createdFileTime,
    workerPid: 82, workerCreatedFileTime: fileTime(3),
  };
  const readers = Object.fromEntries(roles.map((source, index) => {
    const key = generateKeyPairSync("ed25519");
    return [source, { lifetimeId: String(index + 1).repeat(32), signal: rolesLive[source].signal, key: pem(key),
      baselineSha256: hash("baseline " + source),
      read(request) {
        const evidence = bytes({ source, challenge: request.challenge });
        return { bytes: evidence, review: signed(bytes({ schema: "certops-adcs-store-source-cut-v1", ...request,
          evidenceSha256: hash(evidence), lostRecords: 0 }), key) };
      },
      verifyEvidence(evidence, request) { return evidence.equals(bytes({ source, challenge: request.challenge })); },
    }];
  }));
  const custody = {
    publicKey: pem(custodian),
    writeAndFlush(raw) {
      const receiptId = hash(raw);
      retention.set(receiptId, raw);
      return receiptId;
    },
    readBack(receiptId) {
      const raw = retention.get(receiptId);
      const { claim } = JSON.parse(raw);
      return { bytes: raw, review: signed(bytes({ schema: "certops-adcs-store-cut-readback-v1", receiptId,
        retainedSha256: hash(raw), binding, source: claim.source, sequence: claim.sequence, challenge: claim.challenge }), custodian) };
    },
  };
  const selection = { ...scope, collector: {
    binding, reviewerPublicKey: pem(reviewer), reviewerSpkiSha256: hash(reviewer.publicKey.export({ format: "der", type: "spki" })),
    sourceBaselines: Object.fromEntries(roles.map(source => [source, readers[source].baselineSha256])),
  } };
  const events = [];
  const children = [];
  let collector, witness;
  let status = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  function launch(code, vars) {
    const child = spawn(process.execPath, ["-e", code, JSON.stringify(vars)],
      { stdio: ["pipe", "pipe", "ignore", "ipc"], windowsHide: true });
    children.push(child);
    return child;
  }
  t.after(() => {
    controller.abort();
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
  });
  const control = {
    readService({ service }) { return { ...service, ...status }; },
    verifyIssuanceDisabled({ phase }) { events.push("no issuance " + phase); return true; },
    enableAndStart({ signal }) {
      signal.throwIfAborted();
      assert.equal(status.startType, "Disabled");
      events.push("start");
      status = { state: "Running", startType: "Manual", ...host };
      collector.send("start");
    },
    readNativeFileTime() {
      if (overrides.unplannedLoss) rolesLive.cng.abort(new Error("Unexpected CNG reader exit"));
      if (overrides.witnessLoss) {
        return new Promise(resolve => {
          witness.once("close", () => resolve(fileTime(4)));
          witness.kill();
        });
      }
      return fileTime(4);
    },
    interruptOriginalReader({ fault }) {
      events.push("interrupt");
      rolesLive[fault.source].abort(new Error("Original role ended"));
      return { ...fault, lossFileTime: fileTime(overrides.earlyLoss ? 3 : 5) };
    },
    disableAfterLoss({ originalHost }) {
      assert.deepEqual(originalHost, host);
      assert.ok(collector.exitCode !== null || collector.signalCode !== null);
      events.push("disable without stop");
      status = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
    },
    restoreAfterFailure() {
      events.push("fallback stop");
      if (overrides.restoreDenied) throw new Error("Protected SCM could not confirm control of the original service");
      status = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
    },
  };
  const trace = { observationRunId: binding.observationRunId, sessionGuid: "77e93575-96f4-46e4-9bf8-36dc86e082f5",
    afterOrdinal: "1", computer: "owned-member" };
  function event(id, ordinal, process, image, parent) {
    const { pid, createdFileTime } = process;
    return { id, provider, computer: trace.computer, recordId: String(ordinal), fields: {
      pid, createdFileTime, image, processSequence: String(pid), parentProcessSequence: String(parent), parentPid: parent,
    } };
  }
  const worker = { pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime };
  const workerChild = { pid: 83, createdFileTime: pair.workerCreatedFileTime };
  const etw = { ...trace, throughOrdinal: "7", finalDrainProven: true, loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 },
    events: [event(1, 2, host, hostImage, 1), event(1, 3, worker, workerImage, host.pid),
      event(1, 4, workerChild, workerImage, worker.pid), event(2, 5, workerChild, workerImage, worker.pid),
      event(2, 6, worker, workerImage, host.pid), event(2, 7, host, hostImage, 1)] };
  if (overrides.undrained) etw.events.splice(3, 1);
  const options = {
    installedApp, expectedServiceCommand: command, selection, lossSource: "security", control,
    relayOptions: { binding, readers, custody, reviewerPublicKey: pem(reviewer), signal: controller.signal,
      signCheckpoint: raw => sign(null, raw, reviewer.privateKey) },
    processTrace: { signal: new AbortController().signal, ready: Promise.resolve(trace),
      readFinalCut() { events.push("ETW final cut"); return etw; } },
    retention: {
      publicKey: pem(custodian),
      writeAndFlush(raw) { events.push("flush"); return custody.writeAndFlush(raw); },
      readBack(receiptId) {
        events.push("reopen");
        const raw = retention.get(receiptId);
        return { bytes: overrides.changedReadback ? Buffer.concat([raw, Buffer.from(" ")]) : raw,
          signature: sign(null, raw, custodian.privateKey) };
      },
    },
    launchCollector() {
      collector = launch(`
        const { createInterface } = require("node:readline");
        const { binding, host, wrongArming, challenge } = JSON.parse(process.argv[1]);
        const lines = createInterface({input: process.stdin});
        lines.once("line", () => {
          const observationRunId = wrongArming ? "wrong" : binding.observationRunId;
          process.stdout.write(JSON.stringify({type:"listening",observationRunId,captureId:binding.captureId})+"\\n");
        });
        process.on("message", () => {
          process.stdout.write(JSON.stringify({type:"checkpoint",binding,host,challenge})+"\\n");
        });
      `, { binding, host, challenge: hash("challenge"), wrongArming: overrides.wrongArming });
      return collector;
    },
    launchWitness() {
      witness = launch(`
        const { createInterface } = require("node:readline");
        const { scope, pair, hostExitFileTime, workerExitFileTime } = JSON.parse(process.argv[1]);
        const lines = createInterface({input: process.stdin});
        const write = value => process.stdout.write(JSON.stringify(value)+"\\n");
        lines.on("line", line => {
          const message = JSON.parse(line);
          switch (message.type) {
            case undefined: if (message.collector) process.exit(4); write({type:"armed", ...scope}); break;
            case "bind": write({type:"bound", ...pair}); break;
            case "await-exits": write({type:"original-pair-exited", ...pair,hostExitFileTime,workerExitFileTime}); break;
            case "release": process.disconnect(); lines.close(); process.stdin.destroy(); break;
            default: process.exit(4);
          }
        });
      `, { scope, pair: overrides.otherHost ? { ...pair, hostPid: 90 } : pair,
        hostExitFileTime: fileTime(7), workerExitFileTime: fileTime(6) });
      return witness;
    },
  };
  return { options, events, currentWitness: () => witness };
}

test("installation requires original source and custody configuration and rolls back if custody is lost", { timeout: 10000 }, async t => {
  const { options } = calibrationFixture(t);
  const custody = new AbortController();
  const started = Promise.withResolvers();
  const operations = [];
  const runtime = { ...options, scmSignal: new AbortController().signal, installationSupervisor: {
    async prepareWithinLease(request, { signal }) {
      operations.push("prepare");
      started.resolve(signal);
      await new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
    },
    cancelAndVerifyRollback() { operations.push("verified rollback"); },
  } };
  const { binding, signal, readers } = runtime.relayOptions;
  const preparation = { command: "fixture", args: [], binding, signal };
  await assert.rejects(prepareStoreCalibrationWithOriginalSources(runtime, preparation), /off-host cut custody lifetime/);
  assert.deepEqual(operations, []);

  runtime.relayOptions = { ...runtime.relayOptions, custody: { ...runtime.relayOptions.custody, signal: custody.signal } };
  const { ca: absent, ...partial } = readers;
  await assert.rejects(prepareStoreCalibrationWithOriginalSources({
    ...runtime, relayOptions: { ...runtime.relayOptions, readers: partial },
  }, preparation), /All four original native readers/);
  assert.deepEqual(operations, []);

  const phases = [];
  const traceFailure = new Error("Original process trace did not arm");
  await assert.rejects(prepareStoreCalibrationWithOriginalSources({
    ...runtime, processTrace: { ...runtime.processTrace, ready: Promise.reject(traceFailure) },
  }, { ...preparation, reportPhase: (...phase) => phases.push(phase) }), error => error === traceFailure);
  assert.deepEqual(phases, [["checkpoint-relay"], ["etw", null, "process-trace-ready"]]);
  assert.deepEqual(operations, []);

  const prepared = prepareStoreCalibrationWithOriginalSources(runtime, preparation);
  const refused = assert.rejects(prepared, /supervisor verified rollback/);
  const installerLifetime = await started.promise;
  custody.abort(new Error("Original custody connection closed"));
  assert.ok(installerLifetime.aborted);
  await refused;
  assert.deepEqual(operations, ["prepare", "verified rollback"]);
});

test("completed preparation does not signal a false loss of original custody", async t => {
  const { options } = calibrationFixture(t);
  const custody = new AbortController();
  const { binding, signal } = options.relayOptions;
  let installerLifetime;
  await prepareStoreCalibrationWithOriginalSources({
    ...options, scmSignal: new AbortController().signal,
    relayOptions: { ...options.relayOptions, custody: { ...options.relayOptions.custody, signal: custody.signal } },
    installationSupervisor: {
      prepareWithinLease(request, { signal }) { installerLifetime = signal; },
      cancelAndVerifyRollback() { assert.fail("Unexpected rollback during successful preparation"); },
    },
  }, { command: "fixture", args: [], binding, signal });

  assert.equal(installerLifetime.aborted, false);
  custody.abort();
  assert.equal(installerLifetime.aborted, true);
});

test("calibration releases media only after a deliberate source loss and independently reopened original descendant proof", { timeout: 10000 }, async t => {
  const { options, events } = calibrationFixture(t);
  const result = await calibrateInstalledStoreService(options);
  assert.equal(result.scope, "store-service-loss-drainage");
  assert.equal(result.sourceLost, "security");
  assert.equal(result.originalHost.pid, 81);
  assert.match(result.evidenceSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(events, ["no issuance before", "start", "interrupt", "disable without stop", "ETW final cut",
    "flush", "reopen", "no issuance after"]);
});

test("instrumented calibration refuses missing loss or runtime receipt references", { timeout: 10000 }, async t => {
  for (const missingLoss of [true, false]) {
    const { options, events } = calibrationFixture(t);
    if (!missingLoss) options.processTrace.lossSignalReceipt = { receiptId: "a".repeat(64), contentSha256: "b".repeat(64) };
    options.collectorRuntime = {
      async hold(pid) {
        assert.ok(pid > 0);
        return { confirm() {}, release() {}, [Symbol.asyncDispose]() {} };
      },
      async retain(transcript) {
        assert.equal(missingLoss, false);
        assert.ok(transcript.listening.length && transcript.request.length && transcript.reply.signature);
      },
    };
    await assert.rejects(calibrateInstalledStoreService(options),
      missingLoss ? /Original loss and runtime evidence required/ : /Original collector runtime receipt required/);
    assert.equal(events.at(-1), "fallback stop");
    assert.ok(!events.includes("no issuance after"));
  }
});

test("an invalid collector ready frame leaves the service disabled", { timeout: 10000 }, async t => {
  const { options, events } = calibrationFixture(t, { wrongArming: true });
  await assert.rejects(calibrateInstalledStoreService(options), /listening|observationRunId/);
  assert.deepEqual(events, ["no issuance before"]);
});

test("the instrumented runtime measures drainage verification after the exact readback", { timeout: 10000 }, async t => {
  const { options } = calibrationFixture(t);
  const etwStartup = { receiptId: "1".repeat(64), contentSha256: "2".repeat(64) };
  options.relayOptions.readers.etw.startupReceipt = etwStartup;
  options.processTrace.lossSignalReceipt = { receiptId: "3".repeat(64), contentSha256: "4".repeat(64) };
  let reopenedAt, retainStartedAt;
  const reopen = options.retention.readBack;
  options.retention.readBack = id => {
    const proof = reopen(id);
    reopenedAt = Date.now();
    return proof;
  };
  options.collectorRuntime = {
    async hold() { return { confirm() {}, release() {}, [Symbol.asyncDispose]() {} }; },
    async retain() {
      retainStartedAt = Date.now();
      return { receiptId: "5".repeat(64), contentSha256: "6".repeat(64) };
    },
  };
  const { nativeObservationReadback: observed } = await calibrateInstalledStoreService(options);
  assert.deepEqual(observed.etwStartup, etwStartup);
  assert.ok(observed.lossDetectedUnixMs < observed.drainageVerifiedUnixMs &&
    reopenedAt <= observed.drainageVerifiedUnixMs && observed.drainageVerifiedUnixMs <= retainStartedAt);
});

test("a different original process, spontaneous loss or incomplete drainage fails calibration and invokes owned restoration", { timeout: 10000 }, async t => {
  for (const [overrides, expected] of [
    [{ otherHost: true }, /first verified client/],
    [{ unplannedLoss: true }, /Unexpected CNG reader exit/],
    [{ witnessLoss: true }, /Original Store media witness exited/],
    [{ earlyLoss: true }, /preceded the intended interruption/],
    [{ undrained: true }, /descendants remain active/],
    [{ changedReadback: true }, /drainage bytes were not reopened/],
  ]) {
    const { options, events } = calibrationFixture(t, overrides);
    await assert.rejects(calibrateInstalledStoreService(options), expected);
    assert.equal(events.at(-1), "fallback stop");
    assert.ok(!events.includes("no issuance after"));
  }
});

test("unproven SCM restoration preserves the original media witness for investigation", { timeout: 10000 }, async t => {
  const { options, currentWitness } = calibrationFixture(t, { undrained: true, restoreDenied: true });
  await assert.rejects(calibrateInstalledStoreService(options), error => {
    assert.ok(error instanceof AggregateError);
    assert.match(error.errors[0].message, /descendants remain active/);
    assert.match(error.errors[1].message, /could not confirm control/);
    return true;
  });
  assert.equal(currentWitness().exitCode, null);
  assert.equal(currentWitness().signalCode, null);
});
