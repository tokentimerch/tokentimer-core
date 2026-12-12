"use strict";

const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const test = require("node:test");
const { bindAdcsRecoveryLossCut, runAdcsRecoveryLossCut } = require("../infra/certops-adcs/store-adcs-recovery-loss-cut.cjs");

const pem = key => key.export({ format: "pem", type: "spki" });
const fileTime = milliseconds => ((BigInt(milliseconds) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");

function fixture(scenario = "recover-issued") {
  const signals = Array.from({ length: 7 }, () => new AbortController());
  const [lease, trace, witness, relay, security, ca, cng] = signals;
  const keys = Array.from({ length: 5 }, () => generateKeyPairSync("ed25519"));
  const now = Date.now();
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: now + 120000 };
  const installedApp = "C:\\fixture\\app";
  const host = { pid: 100, createdFileTime: fileTime(now - 100), image: installedApp + "\\bin\\tokentimer-agent-host-amd64.exe" };
  const worker = { pid: 200, createdFileTime: fileTime(now - 90), image: installedApp + "\\runtime\\amd64\\node.exe" };
  const descendant = { pid: 300, createdFileTime: fileTime(now - 80), image: "C:\\Windows\\System32\\certreq.exe" };
  const { image, ...originalHost } = host;
  const anchor = { observationRunId: binding.observationRunId, sessionGuid: "00000000-0000-0000-0000-000000000000",
    afterOrdinal: "10", computer: "fixture" };
  const event = (id, ordinal, process, sequence, parentPid = 0, parentSequence = "0") => ({
    provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: anchor.computer, id, recordId: String(ordinal),
    fields: { ...process, processSequence: sequence, parentPid, parentProcessSequence: parentSequence },
  });
  const window = { ...anchor, throughOrdinal: "16", loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 },
    finalDrainProven: true, events: [event(1, 11, host, "1"), event(1, 12, worker, "2", host.pid, "1"),
      event(1, 13, descendant, "3", worker.pid, "2"), event(2, 14, descendant, "3"),
      event(2, 15, worker, "2"), event(2, 16, host, "1")] };
  const loss = fileTime(now + 1);
  const receiptId = "1".repeat(64);
  const seen = [];
  let stopped = false, raw;
  const input = { scenario, binding, expectedServiceCommand: "fixture", installedApp, signal: lease.signal,
    readers: Object.fromEntries(["security", "ca", "cng", "etw"].map((source, i) => [source, {
      lifetimeId: "f".repeat(32), signal: [security, ca, cng, trace][i].signal, key: pem(keys[i].publicKey),
    }])),
    relay: { signal: relay.signal, ready: Promise.resolve(binding), firstCheckpoint: Promise.resolve(originalHost),
      exited: Promise.resolve(), close: error => relay.abort(error) },
    processTrace: { signal: trace.signal, ready: Promise.resolve(anchor),
      lossSignalReceipt: { receiptId: "2".repeat(64), contentSha256: "3".repeat(64) },
      readFinalCut(options) { assert.equal(options.lossFileTime, loss); options.signal.throwIfAborted(); seen.push("etw"); return window; } },
    media: { signal: witness.signal, bind: () => ({ archiveSha256: binding.archiveSha256,
      observationRunId: binding.observationRunId, hostPid: host.pid, hostCreatedFileTime: host.createdFileTime,
      workerPid: worker.pid, workerCreatedFileTime: worker.createdFileTime }),
    readStopped(value) { assert.equal(value, loss); seen.push("exits"); return { hostExitFileTime: fileTime(now + 10),
      workerExitFileTime: fileTime(now + 8) }; },
    release() { seen.push("release"); } },
    scm: {
      readService({ service }) { return { ...service, ...(stopped ? { state: "Stopped", startType: "Disabled", pid: 0,
        createdFileTime: null } : { state: "Running", startType: "Manual", ...originalHost }) }; },
      readNativeFileTime: () => fileTime(now),
      disableAfterLoss({ originalHost: target, signal }) {
        assert.deepEqual(target, originalHost); signal.throwIfAborted(); stopped = true; seen.push("disable");
      },
      restoreAfterFailure() { stopped = true; seen.push("emergency"); },
    },
    async interruptOriginalReader({ fault, signal }) {
      signal.throwIfAborted();
      seen.push("interrupt");
      const reason = new Error("original reader ended");
      security.abort(reason);
      relay.abort(reason);
      return { ...fault, lossFileTime: loss };
    },
    retention: { publicKey: pem(keys[4].publicKey),
      writeAndFlush(bytes) { raw = bytes; seen.push("flush"); return receiptId; },
      readBack(id) { assert.equal(id, receiptId); seen.push("reopen"); return { bytes: raw, signature: sign(null, raw, keys[4].privateKey) }; } },
  };
  return { input, seen, ca, security, relay, window, receiptId };
}

for (const scenario of ["recover-issued", "approve-pending"]) {
  test(`${scenario} cuts the original reader before SCM disable and verifies retained drainage`, async () => {
    const { input, seen, receiptId } = fixture(scenario);
    const cut = await bindAdcsRecoveryLossCut(input);
    const result = await cut.interruptAtCheckpoint(checkpoint => {
      assert.equal(checkpoint.scenario, scenario);
      assert.deepEqual(checkpoint.binding, input.binding);
      assert.equal(checkpoint.host.pid, 100);
      assert.equal(checkpoint.worker.pid, 200);
      checkpoint.signal.throwIfAborted();
      seen.push("checkpoint");
    });
    assert.deepEqual(seen, ["checkpoint", "interrupt", "disable", "exits", "etw", "flush", "reopen", "release"]);
    assert.equal(result.receiptId, receiptId);
    assert.equal(result.drained.host.pid, 100);
    assert.equal(result.qualificationPassed, false);
    await assert.rejects(cut.interruptAtCheckpoint(() => {}), /single-use/);
  });
}

test("CA loss actively invalidates a blocked boundary and cannot become a cut", async () => {
  const { input, seen, ca } = fixture();
  const cut = await bindAdcsRecoveryLossCut(input);
  const started = Promise.withResolvers();
  const attempt = cut.interruptAtCheckpoint(() => { started.resolve(); return new Promise(() => {}); });
  await started.promise;
  ca.abort(new Error("CA coverage lost"));
  await assert.rejects(attempt, /CA coverage lost/);
  assert.deepEqual(seen, ["emergency"]);
});

test("the wrong relay loss, incomplete ETW, and invalid custody all reject after emergency restoration", async () => {
  for (const change of [
    ({ input, relay, security }) => { input.interruptOriginalReader = ({ fault }) => {
      relay.abort(new Error("wrong relay shutdown"));
      security.abort(new Error("late reader shutdown"));
      return { ...fault, lossFileTime: fault.faultStartedFileTime };
    }; },
    ({ window }) => { window.events.splice(3, 1); },
    ({ input }) => { input.retention.readBack = () => ({ bytes: Buffer.from("different") }); },
  ]) {
    const run = fixture();
    change(run);
    const cut = await bindAdcsRecoveryLossCut(run.input);
    await assert.rejects(cut.interruptAtCheckpoint(() => {}));
    assert.equal(run.seen.at(-1), "emergency");
    assert.ok(!run.seen.includes("release"));
  }
});

test("a different installed host cannot bind", async () => {
  const { input } = fixture();
  input.relay.firstCheckpoint = Promise.resolve({ pid: 999, createdFileTime: fileTime(Date.now()) });
  await assert.rejects(bindAdcsRecoveryLossCut(input), /Installed media identifies another service/);
});

test("the protected entry refuses a missing product CA provider before launching local roles",
  { skip: process.platform !== "win32" || process.arch !== "x64" }, async t => {
    const original = process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB = "1";
    t.after(() => {
      if (original === undefined) delete process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
      else process.env.CERTOPS_ADCS_DISPOSABLE_LAB = original;
    });
    const { input } = fixture();
    const launchScmController = () => assert.fail("Must refuse before launching SCM");
    await assert.rejects(runAdcsRecoveryLossCut({ scenario: input.scenario, readHeldCheckpoint() {},
      expectedServiceCommand: input.expectedServiceCommand, installedApp: input.installedApp,
      runtime: { relayOptions: { binding: input.binding, readers: input.readers, signal: input.signal }, launchScmController },
    }), /Original AD CS product CA reader required/);
  });
