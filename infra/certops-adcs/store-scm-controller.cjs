"use strict";

const assert = require("node:assert/strict");
const { ChildProcess } = require("node:child_process");
const { addAbortListener } = require("node:events");
const { beforeAbort, checkpointHost, normalizeBinding, readStoreCollectorFrames, writeFrame } =
  require("./store-collector-checkpoint-relay.cjs");
const { calibrateInstalledStoreService } = require("./store-service-calibration.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");

const FILETIME = /^[0-7][a-f0-9]{15}$/;

// The protected launcher verifies the separate SCM controller executable and
// starts it under the prepared member's existing LocalSystem role.
function armStoreScmController({ binding, expectedServiceCommand, preparedOrigin, launchController, signal }) {
  binding = normalizeBinding(binding);
  assert.ok(signal instanceof AbortSignal);
  assert.ok(typeof expectedServiceCommand === "string" && expectedServiceCommand.length > 0);
  const origin = new URL(preparedOrigin);
  assert.equal(preparedOrigin, origin.origin);
  assert.equal(origin.protocol, "https:");
  const expiresUnixMs = storeOperationDeadline(binding.expiresUnixMs);
  signal.throwIfAborted();
  const child = launchController();
  assert.ok(child instanceof ChildProcess, "Owned Store SCM controller process required");
  const own = new AbortController();
  const lifetime = AbortSignal.any([signal, own.signal]);
  const exited = Promise.withResolvers();
  const frames = child.stdout && readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  // EOF lets the original actor restore its service after any in-flight SCM
  // operation. A hard kill could abandon a partially completed mutation.
  const closeInput = addAbortListener(lifetime, () => child.stdin?.end());
  child.once("close", (code, signal) => {
    closeInput[Symbol.dispose]();
    exited.resolve({ code, signal });
  });
  for (const peer of [child, child.stdin, child.stdout]) {
    peer?.on("error", error => own.abort(error));
  }

  async function nextFrame() {
    const next = await beforeAbort(lifetime, () => frames.next());
    assert.equal(next.done, false, "Store SCM controller exited before acknowledging the request");
    return next.value;
  }

  const ready = (async () => {
    try {
      assert.ok(child.stdin && frames, "Owned Store SCM controller streams required");
      const { observationRunId } = binding;
      const selection = { serviceCommand: expectedServiceCommand, preparedOrigin, observationRunId, expiresUnixMs };
      await beforeAbort(lifetime, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(selection))));
      assert.deepEqual(await nextFrame(), { type: "ready", observationRunId });
    } catch (error) {
      own.abort(error);
      throw error;
    }
  })();
  void ready.catch(() => {});
  let queue = ready;
  let releaseIssued = false;

  function send(type, attempt, originalHost) {
    // Serialize against any earlier read or mutation. Once a mutation goes to
    // the native actor, wait for its answer before admitting compensating work.
    const operation = queue.then(async () => {
      attempt.throwIfAborted();
      lifetime.throwIfAborted();
      assert.equal(releaseIssued, false, "Original Store SCM control was released");
      const request = { type };
      if (originalHost) request.originalHost = checkpointHost(originalHost);
      let writeStarted = false;
      let response;
      try {
        await beforeAbort(lifetime, () => {
          attempt.throwIfAborted();
          writeStarted = true;
          return writeFrame(child.stdin, Buffer.from(JSON.stringify(request)));
        });
        response = await nextFrame();
        assert.equal(response.type, type, "SCM controller reply is for a different operation");
        if (Object.hasOwn(response, "error")) {
          assert.equal(typeof response.error, "string");
          assert.deepEqual(Object.keys(response).sort(), ["error", "type"]);
        }
      } catch (error) {
        // A withdrawal before the write leaves the original actor available for cleanup.
        if (writeStarted || !attempt.aborted || error !== attempt.reason) own.abort(error);
        throw error;
      }
      const { type: ignored, error, ...result } = response;
      if (error) throw new Error(error);
      if (type === "release" || type === "retire" || type === "retire-after-failure") releaseIssued = true;
      return result;
    });
    queue = operation.catch(() => {});
    return operation;
  }

  function requireScope({ binding: suppliedBinding, service, signal: attempt }) {
    assert.deepEqual(suppliedBinding, binding);
    assert.deepEqual(service, { name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
      command: expectedServiceCommand, observationRunId: binding.observationRunId, automaticRecovery: false });
    assert.ok(attempt instanceof AbortSignal);
    return attempt;
  }

  async function confirm(type, context, originalHost) {
    assert.deepEqual(await send(type, requireScope(context), originalHost), {});
  }

  return Object.freeze({
    processId: child.pid,
    ready,
    exited: exited.promise,
    async readService(context) {
      const { snapshot, ...extra } = await send("read", requireScope(context));
      assert.deepEqual(extra, {});
      assert.ok(snapshot && typeof snapshot === "object");
      return snapshot;
    },
    async readNativeFileTime(context) {
      const { fileTime, ...extra } = await send("filetime", requireScope(context));
      assert.deepEqual(extra, {});
      assert.match(fileTime, FILETIME);
      return fileTime;
    },
    enableAndStart: context => confirm("start", context),
    disableAfterLoss(context) {
      assert.ok(context.originalHost, "Original Store host is required");
      return confirm("disable-after-loss", context, context.originalHost);
    },
    restoreAfterFailure: context => confirm("restore", context, context.originalHost),
    async release(retireHost) {
      await ready;
      assert.deepEqual(await send(retireHost ? "retire" : "release", lifetime, retireHost), {});
      assert.deepEqual(await beforeAbort(lifetime, () => exited.promise), { code: 0, signal: null });
    },
    async retireAfterFailure() {
      await ready;
      assert.deepEqual(await send("retire-after-failure", lifetime), {});
      assert.deepEqual(await beforeAbort(lifetime, () => exited.promise), { code: 0, signal: null });
    },
  });
}

// Live composition supplies actual protected trace, reader and retention
// providers. SCM operations come directly from the owned native controller.
async function calibrateProtectedInstalledStoreService({
  launchScmController, scmSignal, verifyIssuanceDisabled, interruptOriginalReader, ...calibration
}) {
  assert.equal(typeof verifyIssuanceDisabled, "function");
  assert.equal(typeof interruptOriginalReader, "function");
  const { relayOptions, expectedServiceCommand, selection } = calibration;
  const scm = armStoreScmController({ binding: relayOptions.binding, expectedServiceCommand,
    preparedOrigin: selection.preparedOrigin, launchController: launchScmController, signal: scmSignal });
  let result;
  let failure;
  try {
    result = await calibrateInstalledStoreService({
      ...calibration, control: { ...scm, verifyIssuanceDisabled, interruptOriginalReader },
    });
  } catch (error) {
    failure = error;
  }
  try {
    // Only a completed calibration has persisted and independently reopened
    // the original drainage before the service registration is removed.
    if (failure) await scm.retireAfterFailure();
    else await scm.release(result.originalHost);
  } catch (releaseError) {
    throw new AggregateError(failure ? [failure, releaseError] : [releaseError],
      "Original Store SCM controller could not verify release");
  }
  if (failure) {
    const retired = new Error("Store calibration failed and original SCM registration was removed", { cause: failure });
    retired.originalStoreRegistrationRemoved = true;
    throw retired;
  }
  return result;
}

module.exports = { armStoreScmController, calibrateProtectedInstalledStoreService };
