"use strict";

// Opens the CNG, ETW and security readers for one IIS phase. release() is the
// stop: a reader counts as stopped only after its spawned process reports an
// integer exit code or a signal name. A timeout or an abort ends the wait
// and is not itself a stop.

const assert = require("node:assert/strict");
const { ChildProcess } = require("node:child_process");
const { addAbortListener, once } = require("node:events");
const { beforeAbort, normalizeBinding } = require("../store-collector-checkpoint-relay.cjs");

const SOURCES = ["cng", "etw", "security"];
const ID = /^[a-f0-9]{32}$/;
const HASH = /^[a-f0-9]{64}$/;

function spawnedChild(child) {
  return child instanceof ChildProcess && Number.isInteger(child.pid) && child.pid > 0 &&
    typeof child.spawnfile === "string" && child.spawnfile.length > 0;
}

function exitObservation(code, signal) {
  if (Number.isInteger(code)) return { code, signal: typeof signal === "string" && signal.length > 0 ? signal : null };
  if (typeof signal === "string" && signal.length > 0) return { code: null, signal };
  return null;
}

function assertCustody(custody) {
  assert.ok(custody && typeof custody.writeAndFlush === "function" && typeof custody.readBack === "function" &&
    custody.writeAndFlush !== custody.readBack, "Independent retained evidence readback required");
  assert.equal(typeof custody.publicKey, "string");
  assert.ok(custody.signal instanceof AbortSignal, "Live IIS phase custody required");
  custody.signal.throwIfAborted();
}

function assertReader(reader, parent) {
  assert.match(reader.lifetimeId, ID);
  assert.match(reader.baselineSha256, HASH);
  assert.equal(typeof reader.key, "string");
  assert.ok(reader.key.length > 0);
  assert.ok(reader.signal instanceof AbortSignal && reader.signal !== parent, "Independent native readers required");
  assert.equal(typeof reader.read, "function");
  assert.equal(typeof reader.verifyEvidence, "function");
}

function trackStop(child) {
  const closed = once(child, "close");
  child.on("error", () => {});
  let stopping;
  return function stop(options = {}) {
    const signal = options.signal instanceof AbortSignal ? options.signal : AbortSignal.timeout(5000);
    stopping ??= (async () => {
      let observed = exitObservation(child.exitCode, child.signalCode);
      if (!observed) {
        if (child.exitCode === null && child.signalCode === null) child.kill();
        const waitFor = signal.aborted ? AbortSignal.timeout(5000) : signal;
        try {
          const [code, killSignal] = await beforeAbort(waitFor, () => closed);
          observed = exitObservation(code, killSignal);
        } catch (error) {
          observed = exitObservation(child.exitCode, child.signalCode);
          if (!observed) throw error;
        }
      }
      assert.ok(observed, "IIS phase reader stop was not observed");
      return observed;
    })();
    return stopping;
  };
}

function openIisContinuationPhaseReaders(checkpoint) {
  assert.ok(checkpoint && typeof checkpoint === "object", "Original IIS checkpoint driver required");
  if (typeof checkpoint.startPhaseReader === "function") {
    assert.equal(typeof checkpoint.openPhaseCustody, "function", "Original IIS phase custody opener required");
    return request => openSignedIisPhaseReaders({
      phase: request.phase, binding: request.binding, signal: request.signal,
      startReader: spec => checkpoint.startPhaseReader(spec),
      custody: checkpoint.openPhaseCustody(request),
    });
  }
  assert.equal(typeof checkpoint.openPhaseReaders, "function", "Original IIS phase reader opener required");
  return checkpoint.openPhaseReaders;
}

async function openSignedIisPhaseReaders({ phase, binding, signal, startReader, custody }) {
  assert.ok(phase === "before" || phase === "after", "IIS phase required");
  binding = normalizeBinding(binding);
  assert.ok(signal instanceof AbortSignal, "Live IIS phase signal required");
  signal.throwIfAborted();
  assert.equal(typeof startReader, "function", "Original IIS phase reader opener required");
  assertCustody(custody);
  const opened = [];
  const readers = {};
  let stopping;
  function release(options = {}) {
    if (stopping) return stopping;
    stopping = (async () => {
      const errors = [];
      const observed = [];
      for (const item of opened) {
        const wait = new AbortController();
        const timer = setTimeout(() => wait.abort(new Error("IIS phase reader stop was not observed")), 5000);
        const parent = options.signal instanceof AbortSignal
          ? addAbortListener(options.signal, () => wait.abort(options.signal.reason))
          : null;
        try { observed.push(await item.stop({ signal: wait.signal })); }
        catch (error) { errors.push(error); }
        finally {
          clearTimeout(timer);
          if (parent) parent[Symbol.dispose]();
        }
      }
      if (typeof custody.close === "function") {
        try { await custody.close(); }
        catch (error) { errors.push(error); }
      }
      if (errors.length > 1) throw new AggregateError(errors, "IIS phase reader stop failed");
      if (errors.length) throw errors[0];
      return observed;
    })();
    return stopping;
  }
  try {
    const seen = { lifetimeId: new Set(), baselineSha256: new Set(), signal: new Set(), read: new Set(), key: new Set() };
    for (const source of SOURCES) {
      signal.throwIfAborted();
      const started = await startReader({ source, phase, binding, signal });
      const child = started?.child;
      if (spawnedChild(child)) opened.push({ source, stop: trackStop(child) });
      signal.throwIfAborted();
      if (!spawnedChild(child)) throw new Error("IIS phase reader was not spawned");
      const reader = started.reader;
      assertReader(reader, signal);
      for (const field of ["lifetimeId", "baselineSha256", "signal", "read", "key"]) {
        assert.ok(!seen[field].has(reader[field]), "Independent native readers required");
        seen[field].add(reader[field]);
      }
      const stop = opened[opened.length - 1].stop;
      readers[source] = { ...reader, stop };
    }
    assert.deepEqual(Object.keys(readers).sort(), [...SOURCES].sort());
  } catch (error) {
    try { await release(); }
    catch (cleanup) { throw new AggregateError([error, cleanup], "IIS phase reader startup and stop failed"); }
    throw error;
  }
  signal.addEventListener("abort", () => { release().catch(() => {}); }, { once: true });
  return Object.freeze({ readers: Object.freeze(readers), custody, release });
}

module.exports = { openSignedIisPhaseReaders, openIisContinuationPhaseReaders };
