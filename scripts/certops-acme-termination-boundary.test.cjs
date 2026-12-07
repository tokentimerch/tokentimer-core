"use strict";

const assert = require("node:assert/strict");
const { ChildProcess, spawn } = require("node:child_process");
const { once } = require("node:events");
const { test } = require("node:test");
const { preserveAcmeContinuationOutcome } = require("../infra/certops-adcs/store-acme-outcome.cjs");
const { observeAcmeCampaignTermination } = require("../infra/certops-adcs/store-acme-termination-contract.cjs");
const { armStoreScmController } = require("../infra/certops-adcs/store-scm-controller.cjs");
const { runStagedAcmeInterruptionPilot, runStagedAcmeProtectedReadiness } =
  require("../infra/certops-adcs/store-acme-original-interruption.cjs");
const { withAcmeStagedMemberPebble } = require("../infra/certops-adcs/store-acme-staged-pebble.cjs");
const { readAcmeRestart } = require("../infra/certops-adcs/store-acme-restart-readbacks.cjs");

function openExit() {
  const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: "ignore", windowsHide: true });
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, pid: child.pid }));
  });
  return { child, exited };
}

function liveProcess() {
  return spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
}

test("standalone staging and pilot refuse before opening any resource", async () => {
  let opened = false;
  const run = () => { opened = true; };
  await assert.rejects(withAcmeStagedMemberPebble({}, run), /termination and isolation are not proven/);
  await assert.rejects(runStagedAcmeInterruptionPilot({ openOriginalPhase: run }),
    /termination and isolation are not proven/);
  await assert.rejects(runStagedAcmeProtectedReadiness({
    openOriginalPhase: run, scenario: { phase: "after-finalization-before-save" },
    memberReview: { original: {}, restart: {}, processBinding: {}, reviewerPublicKey: "", reviewerSpkiSha256: "" },
    signal: new AbortController().signal,
    runDirectory: "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "1".repeat(32),
    handoffPath: "C:\\nonexistent-handoff",
  }), /termination and isolation are not proven/);
  assert.equal(opened, false);
});

test("restart refuses before selection, SCM, readers or cleanup", async () => {
  let calls = 0;
  const action = () => { calls++; };
  await assert.rejects(readAcmeRestart({
    recovery: { selectContinuation: action, readHeldCheckpoint: action },
    signal: new AbortController().signal,
    scm: { readService: action, enableAndStart: action, restoreAfterFailure: action },
  }), /termination and isolation are not proven/);
  assert.equal(calls, 0);
});

test("a timeout leaves the reader running and does not resume", async t => {
  const live = liveProcess();
  t.after(() => { if (live.exitCode === null) live.kill(); });
  let resumed = false;
  let serviceReads = 0;
  await assert.rejects(observeAcmeCampaignTermination({
    scope: "acme-restart", lease: AbortSignal.timeout(40), readers: [live], handles: [live],
    compensation: new Promise(() => {}),
    scm: { exited: new Promise(() => {}), async readService() { serviceReads++; } },
  }).then(() => { resumed = true; }), error => error.code === "ACME_TERMINATION_UNPROVEN");
  assert.equal(resumed, false);
  assert.equal(serviceReads, 0);
  assert.equal(live.exitCode, null);
  live.kill();
  await once(live, "close");
});

test("an unspawned ChildProcess prototype does not resume", async () => {
  const fake = Object.create(ChildProcess.prototype);
  const blank = new ChildProcess();
  const stopped = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  let resumed = false;
  let reads = 0;
  const campaign = child => observeAcmeCampaignTermination({
    scope: "acme-restart", lease: new AbortController().signal, readers: [child], handles: [child],
    compensation: Promise.resolve(),
    scm: { exited: new Promise(() => {}), async readService() { reads++; return { ...stopped }; } },
  }).then(() => { resumed = true; });
  await assert.rejects(campaign(fake), error => error.code === "ACME_TERMINATION_UNPROVEN" &&
    error.evidence?.exitCode === undefined);
  await assert.rejects(campaign(blank), error => error.code === "ACME_TERMINATION_UNPROVEN");
  assert.equal(resumed, false);
  assert.equal(reads, 0);
});

test("caller-built labels, empty handles and a lost lease are not termination", async () => {
  const unproven = pattern => error => error.code === "ACME_TERMINATION_UNPROVEN" && pattern.test(error.message);
  await assert.rejects(observeAcmeCampaignTermination(), unproven(/native termination and isolation are not proven$/));
  await assert.rejects(observeAcmeCampaignTermination({
    scope: "acme-restart", lease: new AbortController().signal, terminationKind: "observed-exit",
    reader: { terminationKind: "observed-exit", exitedAtUnixMs: Date.now() }, handles: [],
    scm: { stoppedAtUnixMs: 1, compensationAtUnixMs: 2 },
  }), unproven(/caller-built witness/));
  const lost = new AbortController();
  lost.abort();
  const reader = openExit();
  const handle = openExit();
  await Promise.all([reader.exited, handle.exited]);
  await assert.rejects(observeAcmeCampaignTermination({
    scope: "acme-restart", lease: lost.signal, readers: [reader.child], handles: [handle.child],
    compensation: handle.exited, scm: { exited: reader.exited, async readService() { throw new Error("read"); } },
  }), unproven(/lease lost/));
  await assert.rejects(observeAcmeCampaignTermination({
    scope: "acme-unknown", lease: new AbortController().signal, readers: [reader.child], handles: [handle.child],
    compensation: handle.exited, scm: { exited: reader.exited, async readService() {} },
  }), unproven(/unknown scope/));
  await assert.rejects(observeAcmeCampaignTermination({
    scope: "acme-restart", lease: new AbortController().signal, readers: [reader.child], handles: [],
    compensation: handle.exited, scm: { exited: reader.exited, async readService() {} },
  }), unproven(/native handle exit was not observed/));
});

test("the barrier resumes only after real process exits, SCM compensation and a stopped read", { timeout: 10000 }, async t => {
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const command = "\"C:\\Program Files\\TokenTimerAgent\\app\\bin\\tokentimer-agent-host-amd64.exe\"";
  const service = { name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command, observationRunId: binding.observationRunId, automaticRecovery: false };
  const origin = "https://controller.example.test";
  const host = { pid: 85, createdFileTime: "01deadbeef123456" };
  const owner = new AbortController();
  let child;
  const control = armStoreScmController({ binding, expectedServiceCommand: command, preparedOrigin: origin,
    signal: owner.signal, launchController() {
      child = spawn(process.execPath, ["-e", `
        const { createInterface } = require("node:readline");
        const options = JSON.parse(process.argv[1]);
        const input = createInterface({ input: process.stdin });
        const send = value => process.stdout.write(JSON.stringify(value) + "\\n");
        let initial = true, heldOnce = false, ackRestore = null, reads = 0;
        process.on("message", message => {
          if (message === "ack-restore" && ackRestore) ackRestore();
        });
        input.on("line", line => {
          const request = JSON.parse(line);
          if (initial) {
            initial = false;
            send({ type: "ready", observationRunId: options.run });
            return;
          }
          if (request.type === "restore") {
            if (!heldOnce) {
              heldOnce = true;
              process.send("restore-held");
              ackRestore = () => { ackRestore = null; send({ type: "restore" }); };
              return;
            }
            send({ type: "restore" });
            return;
          }
          if (request.type === "read") {
            reads += 1;
            process.send("read");
            const running = reads > 1;
            send({ type: "read", snapshot: { ...options.service, state: running ? "Running" : "Stopped",
              startType: running ? "Manual" : "Disabled", pid: running ? 51 : 0,
              createdFileTime: running ? "01dc000000000001" : null } });
          }
        });
      `, JSON.stringify({ run: binding.observationRunId, service })],
      { stdio: ["pipe", "pipe", "ignore", "ipc"], windowsHide: true });
      return child;
    } });
  t.after(() => { owner.abort(); if (child?.exitCode === null) child.kill(); });
  const reader = openExit();
  const handle = openExit();
  await Promise.all([control.ready, reader.exited, handle.exited]);
  const campaign = { scope: "acme-restart", readers: [reader.child], handles: [handle.child], scm: control };
  const operation = new AbortController();
  const heldNotice = once(child, "message");
  const held = control.restoreAfterFailure({ binding, service, signal: operation.signal, originalHost: host });
  const lease = new AbortController();
  let resumed = false;
  const blocked = observeAcmeCampaignTermination({
    ...campaign, lease: lease.signal, compensation: held, readContext: { binding, service, signal: operation.signal },
  }).then(() => { resumed = true; });
  assert.equal((await heldNotice)[0], "restore-held");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(resumed, false);
  assert.equal(child.exitCode, null);
  lease.abort();
  await assert.rejects(blocked, error => error.code === "ACME_TERMINATION_UNPROVEN" && /compensation still running/.test(error.message));
  assert.equal(resumed, false);
  assert.equal(child.exitCode, null);
  child.send("ack-restore");
  await held;

  const again = new AbortController();
  const compensation = control.restoreAfterFailure({ binding, service, signal: again.signal, originalHost: host });
  const receipt = await observeAcmeCampaignTermination({
    ...campaign, lease: again.signal, compensation, readContext: { binding, service, signal: again.signal },
  });
  resumed = true;
  assert.equal(receipt.scope, "acme-restart");
  assert.equal(receipt.scm.state, "Stopped");
  assert.equal(receipt.scm.pid, 0);
  assert.equal(receipt.scm.controllerLive, true);
  assert.equal(receipt.compensation, "completed");
  assert.equal(receipt.readers[0].code, 0);
  assert.equal(receipt.handles[0].pid, handle.child.pid);
  assert.equal(child.exitCode, null);
  assert.throws(() => { receipt.scm.state = "Running"; }, /read only|Cannot assign|not extensible/i);

  const runningLease = new AbortController();
  const running = control.restoreAfterFailure({ binding, service, signal: runningLease.signal, originalHost: host });
  await assert.rejects(observeAcmeCampaignTermination({
    ...campaign, lease: runningLease.signal, compensation: running,
    readContext: { binding, service, signal: runningLease.signal },
  }), error => error.code === "ACME_TERMINATION_UNPROVEN" && /scm actor has not stopped/.test(error.message) &&
    error.evidence?.snapshot?.state === "Running");
  assert.equal(child.exitCode, null);
});

test("unknown continuation survives nested disposal and aggregate cleanup errors", () => {
  const unknown = Object.assign(new Error("POST may commit"), { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  const close = new Error("phase close failed");
  const fixture = new Error("fixture release failed");
  const wrapped = new Error("outer wrapper", {
    cause: new AggregateError([new SuppressedError(close, unknown), fixture]),
  });
  const classified = preserveAcmeContinuationOutcome(wrapped);
  assert.equal(classified.code, unknown.code);
  assert.equal(classified.cause, wrapped);
  assert.equal(classified.cause.cause.errors[0].suppressed, unknown);
  assert.equal(classified.cause.cause.errors[0].error, close);
  assert.equal(classified.cause.cause.errors[1], fixture);
  assert.equal(preserveAcmeContinuationOutcome(unknown), unknown);
  const unrelated = new Error("ordinary error");
  unrelated.cause = unrelated;
  assert.equal(preserveAcmeContinuationOutcome(unrelated), unrelated);
});
