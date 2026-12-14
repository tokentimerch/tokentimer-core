"use strict";

const assert = require("node:assert/strict");
const { ChildProcess } = require("node:child_process");
const { addAbortListener } = require("node:events");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");

const FILETIME = /^[0-7][a-f0-9]{15}$/;

function fileTime(value) {
  assert.match(value, FILETIME);
  const ticks = BigInt("0x" + value);
  assert.ok(ticks > 0n);
  return ticks;
}

function pid(value) {
  assert.ok(Number.isInteger(value) && value > 0 && value <= 0xffffffff);
  return value;
}

// Launch a second instance of the independently verified, signed Store
// executable in its media witness mode. The protected launcher
// supplies the owned LocalSystem child and keeps this lifetime independent of
// the collector pipe's lifetime. The witness never controls the SCM service.
function armStoreInstalledMediaWitness({ launchWitness, selection, signal, receiptHold = false }) {
  const { collector, ...media } = selection;
  const { archiveSha256, observationRunId } = media;
  assert.match(archiveSha256, /^[a-f0-9]{64}$/);
  assert.match(observationRunId, /^[a-f0-9]{32}$/);
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  const child = receiptHold ? launchWitness(true) : launchWitness();
  assert.ok(child instanceof ChildProcess, "Owned Store media witness process required");
  const terminal = new AbortController();
  const lifetime = AbortSignal.any([terminal.signal, signal]);
  const exited = Promise.withResolvers();
  const stop = addAbortListener(lifetime, () => {
    child.stdin?.destroy();
    child.stdout?.destroy();
    if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
  });
  child.once("close", (code, signal) => {
    stop[Symbol.dispose]();
    exited.resolve({ code, signal });
  });
  for (const peer of [child, child.stdin, child.stdout]) {
    peer?.on("error", error => terminal.abort(error));
  }
  const frames = child.stdout && readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  let phase = "initial";
  let original;
  child.once("exit", () => {
    if (phase !== "released") terminal.abort(new Error("Original Store media witness exited"));
  });

  async function exchange(request, expectedPhase, nextPhase, validate) {
    assert.equal(phase, expectedPhase, "Store media witness command is out of order");
    phase = "pending";
    try {
      assert.ok(child.stdin && frames, "Owned Store media witness streams required");
      await beforeAbort(lifetime, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(request))));
      const { value, done } = await beforeAbort(lifetime, () => frames.next());
      assert.equal(done, false, "Store media witness exited before returning its evidence");
      lifetime.throwIfAborted();
      const result = validate(value);
      phase = nextPhase;
      return result;
    } catch (error) {
      terminal.abort(error);
      throw error;
    }
  }

  const ready = exchange(media, "initial", "armed", frame => {
    assert.deepEqual(frame, { type: "armed", archiveSha256, observationRunId });
    return Object.freeze({ archiveSha256, observationRunId });
  });
  void ready.catch(() => {});

  async function bind() {
    return exchange({ type: "bind" }, "armed", "bound", frame => {
      const { type, armedFileTime, hostPid, hostCreatedFileTime, workerPid, workerCreatedFileTime, ...identity } = frame;
      assert.equal(type, "bound");
      assert.deepEqual(identity, { archiveSha256, observationRunId });
      assert.notEqual(pid(hostPid), pid(workerPid));
      assert.ok(fileTime(armedFileTime) < fileTime(hostCreatedFileTime));
      assert.ok(fileTime(hostCreatedFileTime) <= fileTime(workerCreatedFileTime));
      original = Object.freeze({ archiveSha256, observationRunId, armedFileTime,
        hostPid, hostCreatedFileTime, workerPid, workerCreatedFileTime });
      return original;
    });
  }

  function receiptHoldCommand(type, expected) {
    assert.equal(receiptHold, true, "Original AD CS receipt hold is not enabled");
    return exchange({ type }, expected, "held", frame => {
      assert.deepEqual(frame, { type: "receipt-held", ...original });
      return original;
    });
  }

  async function readStopped(lossFileTime) {
    const loss = fileTime(lossFileTime);
    assert.ok(original && fileTime(original.workerCreatedFileTime) < loss, "Observation loss must follow original startup");
    return exchange({ type: "await-exits", lossFileTime }, receiptHold ? "held" : "bound", "exited", frame => {
      const { type, hostExitFileTime, workerExitFileTime, ...bound } = frame;
      assert.equal(type, "original-pair-exited");
      assert.deepEqual(bound, original, "Exit evidence identifies different original processes");
      assert.ok(fileTime(hostExitFileTime) >= loss && fileTime(workerExitFileTime) >= loss);
      return Object.freeze({ ...original, hostExitFileTime, workerExitFileTime });
    });
  }

  async function release() {
    assert.equal(phase, "exited", "Prove original exits before releasing the installed media");
    phase = "released";
    try {
      await beforeAbort(lifetime, () => writeFrame(child.stdin, Buffer.from('{"type":"release"}')));
      const tail = await beforeAbort(lifetime, () => frames.next());
      assert.equal(tail.done, true, "Unexpected Store media witness output after release");
      assert.deepEqual(await beforeAbort(lifetime, () => exited.promise), { code: 0, signal: null });
    } catch (error) {
      terminal.abort(error);
      throw error;
    }
  }

  return { processId: child.pid, ready, bind, readStopped, release, signal: lifetime, exited: exited.promise,
    holdReceipt: () => receiptHoldCommand("hold-receipt", "bound"),
    confirmReceiptHold: () => receiptHoldCommand("confirm-receipt-hold", "held"),
    close: reason => terminal.abort(reason) };
}

module.exports = { armStoreInstalledMediaWitness };
