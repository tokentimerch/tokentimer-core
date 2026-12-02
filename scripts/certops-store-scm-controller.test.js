"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { armStoreScmController } = require("../infra/certops-adcs/store-scm-controller.cjs");
const { openStoreCalibrationCngProbe } = require("../infra/certops-adcs/store-calibration-cng-probe.cjs");

const expectedHost = { pid: 85, createdFileTime: "01deadbeef123456" };
const origin = "https://controller.example.test";
const expectedCommand = '"C:\\Program Files\\TokenTimerAgent\\app\\bin\\tokentimer-agent-host-amd64.exe"';

// Deliberately simulate native protocol responses in a benign owned child.
// The tests never issue a service control request to Windows.
function fixture(t, mode) {
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const owner = new AbortController();
  const events = [];
  let child;
  const control = armStoreScmController({ binding, expectedServiceCommand: expectedCommand, preparedOrigin: origin,
    signal: owner.signal, launchController() {
      child = spawn(process.execPath, ["-e", `
        const { createInterface } = require("node:readline");
        const options = JSON.parse(process.argv[1]);
        const input = createInterface({ input: process.stdin });
        const send = value => process.stdout.write(JSON.stringify(value) + "\\n");
        let initial = true;
        input.on("line", line => {
          const request = JSON.parse(line);
          if (initial) {
            initial = false;
            if (request.serviceCommand !== options.command || request.preparedOrigin !== options.origin ||
                request.observationRunId !== options.run) process.exit(4);
            send({ type: "ready", observationRunId: options.mode === "wrong-ready" ? "wrong" : options.run });
          } else if (request.type === "start") {
            process.send("start issued");
            if (options.mode === "wrong-reply") send({ type: "unexpected" });
            else setTimeout(() => { process.send("start acknowledged"); send({ type: "start" }); }, 20);
          } else if (request.type === "restore" || request.type === "disable-after-loss") {
            if (JSON.stringify(request.originalHost) !== JSON.stringify(options.host)) process.exit(5);
            process.send(request.type);
            send({ type: request.type });
          } else if (["release", "retire", "retire-after-failure"].includes(request.type)) {
            if (request.type === "retire") {
              if (JSON.stringify(request.originalHost) !== JSON.stringify(options.host)) process.exit(5);
              process.send("retire original");
            }
            if (request.type === "retire-after-failure") {
              if (request.originalHost) process.exit(5);
              process.send("retire failed installation");
            }
            send({ type: request.type });
            input.close();
            process.stdin.destroy();
          } else {
            process.exit(6);
          }
        });
        input.on("close", () => {
          if (process.connected) process.disconnect();
        });
      `, JSON.stringify({ command: expectedCommand, origin, run: binding.observationRunId, host: expectedHost, mode })],
      { stdio: ["pipe", "pipe", "ignore", "ipc"], windowsHide: true });
      child.on("message", message => events.push(message));
      return child;
    } });
  t.after(() => { owner.abort(); });
  const service = { name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command: expectedCommand, observationRunId: binding.observationRunId, automaticRecovery: false };
  return { control, child, service, binding, events };
}

test("native SCM transport serializes compensation until an in-flight start has settled", { timeout: 5000 }, async t => {
  const { control, child, service, binding, events } = fixture(t);
  const start = new AbortController();
  const started = once(child, "message");
  const pending = control.enableAndStart({ binding, service, signal: start.signal });
  assert.equal((await started)[0], "start issued");
  start.abort();
  const cleanup = new AbortController().signal;
  const restored = control.restoreAfterFailure({ binding, service, originalHost: expectedHost, signal: cleanup });
  await Promise.all([pending, restored]);
  assert.deepEqual(events, ["start issued", "start acknowledged", "restore"]);
  await control.release();
});

test("SCM does not write start if observation ends just before the native request", { timeout: 5000 }, async t => {
  const { control, service, binding, events } = fixture(t);
  await control.ready;
  const start = new AbortController();
  const loss = new Error("Original observation ended before the native write");
  const pending = control.enableAndStart({ binding, service, signal: start.signal });
  queueMicrotask(() => start.abort(loss));

  await assert.rejects(pending, error => error === loss);
  await control.restoreAfterFailure({ binding, service, originalHost: expectedHost, signal: new AbortController().signal });
  await control.release();
  assert.deepEqual(events, ["restore"]);
});

test("completed Store calibration can retire only its original observed host", { timeout: 5000 }, async t => {
  const { control, events } = fixture(t);
  await control.ready;
  await control.release(expectedHost);
  assert.deepEqual(events, ["retire original"]);
  assert.deepEqual(await control.exited, { code: 0, signal: null });
});

test("failed Store calibration uses its distinct retirement command", { timeout: 5000 }, async t => {
  const { control, events } = fixture(t);
  await control.ready;
  await control.retireAfterFailure();
  assert.deepEqual(events, ["retire failed installation"]);
  assert.deepEqual(await control.exited, { code: 0, signal: null });
});

test("a foreign Store run cannot control the prepared service", { timeout: 5000 }, async t => {
  const { control, service, binding, events } = fixture(t);
  await control.ready;
  await assert.rejects(control.enableAndStart({ binding, service: { ...service, observationRunId: "2".repeat(32) },
    signal: new AbortController().signal }));
  assert.deepEqual(events, []);
  await control.release();
});

test("a mismatched native acknowledgment withdraws the pipe and leaves cleanup to the original actor", { timeout: 5000 }, async t => {
  const { control, binding, service, events } = fixture(t, "wrong-reply");
  await assert.rejects(control.enableAndStart({ binding, service, signal: new AbortController().signal }), /different operation/);
  assert.deepEqual(await control.exited, { code: 0, signal: null });
  assert.deepEqual(events, ["start issued"]);
});

test("an SCM actor armed for another run never receives the start request", { timeout: 5000 }, async t => {
  const { control, binding, service, events } = fixture(t, "wrong-ready");
  await assert.rejects(control.enableAndStart({ binding, service, signal: new AbortController().signal }), /wrong/);
  assert.deepEqual(await control.exited, { code: 0, signal: null });
  assert.deepEqual(events, []);
});

test("the separate machine CNG emitter issues only the admitted missing-key Open", { timeout: 5000 }, async t => {
  const startupNonce = "1".repeat(32);
  const nonce = "2".repeat(64);
  const keyName = "tokentimer-audit-calibration-" + startupNonce + "-" + nonce;
  const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const owner = new AbortController();
  t.after(() => owner.abort());
  const port = await openStoreCalibrationCngProbe({ binding, startupNonce, signal: owner.signal,
    launchCngProbe() {
      return spawn(process.execPath, ["-e", `
        const { createInterface } = require("node:readline");
        const [startupNonce, cutNonce, keyName, expiresUnixMs] = process.argv.slice(1);
        const input = createInterface({ input: process.stdin });
        let armed = false;
        input.on("line", line => {
          const request = JSON.parse(line);
          if (!armed) {
            if (request.startupNonce !== startupNonce || request.expiresUnixMs !== Number(expiresUnixMs)) process.exit(2);
            armed = true;
            console.log(JSON.stringify({ type: "ready", pid: process.pid }));
            return;
          }
          if (JSON.stringify(request) !== JSON.stringify({ nonce: cutNonce })) process.exit(3);
          console.log(JSON.stringify({ type: "opened-absent", nonce: cutNonce, keyName }));
        });
      `, startupNonce, nonce, keyName, String(binding.expiresUnixMs)], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
    } });
  await port.emitCngProbe({ nonce, keyName }, { signal: owner.signal });
  await assert.rejects(port.emitCngProbe({ nonce, keyName: "foreign" }, { signal: owner.signal }));
  assert.equal(port.signal.aborted, true);
  await port.release();
});
