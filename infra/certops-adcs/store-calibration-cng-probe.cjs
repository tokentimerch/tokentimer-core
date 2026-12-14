"use strict";

const assert = require("node:assert/strict");
const { ChildProcess } = require("node:child_process");
const { addAbortListener } = require("node:events");
const { beforeAbort, normalizeBinding, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");
const { machineCngOpenProbe } = require("./store-cng-checkpoint-probe.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");

// The original observer arms the read first. The separate owned process only
// attempts the matching machine Open. Its reply is never used as audit data.
async function openStoreCalibrationCngProbe({ binding, startupNonce, signal, launchCngProbe }) {
  binding = normalizeBinding(binding);
  assert.match(startupNonce, /^[a-f0-9]{32}$/);
  const expiresUnixMs = storeOperationDeadline(binding.expiresUnixMs);
  signal.throwIfAborted();
  const child = launchCngProbe();
  assert.ok(child instanceof ChildProcess && child.stdin && child.stdout);
  const failure = new AbortController();
  const live = AbortSignal.any([signal, failure.signal]);
  const closed = Promise.withResolvers();
  const frames = readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  let releasing;
  let busy = false;
  const stop = addAbortListener(live, () => child.stdin.end());
  child.once("close", (code, signal) => {
    stop[Symbol.dispose]();
    if (!releasing) failure.abort(new Error("Original machine CNG probe process exited"));
    closed.resolve({ code, signal });
  });
  for (const peer of [child, child.stdin, child.stdout]) peer.on("error", error => failure.abort(error));

  async function exchange(value, expected, active) {
    await beforeAbort(active, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(value))));
    const reply = await beforeAbort(active, () => frames.next());
    assert.deepEqual(reply, { value: expected, done: false }, "Original machine CNG probe reply differs");
  }

  function release() {
    return releasing ??= (async () => {
      child.stdin.end();
      assert.deepEqual(await beforeAbort(AbortSignal.timeout(5000), () => closed.promise), { code: 0, signal: null });
    })();
  }
  try {
    await exchange({ startupNonce, expiresUnixMs }, { type: "ready", pid: child.pid },
      AbortSignal.any([live, AbortSignal.timeout(5000)]));
  } catch (error) {
    failure.abort(error);
    await release().catch(() => {});
    throw error;
  }
  return Object.freeze({
    signal: live, release,
    async emitStartup({ signal: attempt }) {
      const active = AbortSignal.any([live, attempt]);
      try {
        assert.equal(busy, false);
        busy = true;
        await exchange({ nonce: startupNonce, startup: true },
          { type: "startup-exercised", nonce: startupNonce, keyName: "tokentimer-audit-calibration-" + startupNonce }, active);
      } catch (error) {
        failure.abort(error);
        throw error;
      } finally { busy = false; }
    },
    async emitCngProbe({ nonce, keyName }, { signal: attempt }) {
      try {
        assert.equal(busy, false, "The original machine CNG probe is already in flight");
        busy = true;
        assert.equal(keyName, machineCngOpenProbe(startupNonce, nonce).keyName);
        const active = AbortSignal.any([live, attempt]);
        await exchange({ nonce }, { type: "opened-absent", nonce, keyName }, active);
      } catch (error) {
        failure.abort(error);
        throw error;
      } finally {
        busy = false;
      }
    },
  });
}

module.exports = { openStoreCalibrationCngProbe };
