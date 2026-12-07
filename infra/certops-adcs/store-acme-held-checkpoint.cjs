"use strict";

const assert = require("node:assert/strict");
const { execFile, spawn } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { addAbortListener } = require("node:events");
const { setTimeout: delay } = require("node:timers/promises");
const { acquireStoreLock } = require("../../packages/agent/src/windows-cert-store");
const { inspectStoreOnlyCertificate } = require("../../packages/agent/src/windows-cert-store/store-only");
const { readStoreEnrollment } = require("../../packages/agent/src/issuers/acme-store-journal");
const { readAdmittedLifetimes } = require("../../tests/e2e/helpers/certops-acme-store-capture-join");
const { beforeAbort, readStoreCollectorFrames } = require("./store-collector-checkpoint-relay.cjs");
const { normalizeAcmeRetentionBinding } = require("./store-acme-retention-admission.cjs");
const { acmeTerminationUnproven, observeAcmePredecessorExit } = require("./store-acme-termination-contract.cjs");

const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const decode = new TextDecoder("utf8", { fatal: true });
const MAX_JOURNAL_BYTES = 128 * 1024;

function checkAcmeHeldJournal(bytes, { stateDir, jobId, agentId, requestSha256, dnsName, order, certificatePem, state }) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_JOURNAL_BYTES);
  assert.match(jobId, UUID);
  assert.match(requestSha256, HASH);
  assert.equal(order.dnsName, dnsName);
  const leaf = new X509Certificate(certificatePem);
  assert.equal(sha(leaf.raw), order.fingerprintSha256, "Held checkpoint leaf differs from the original CA order");
  assert.equal(leaf.checkHost(dnsName, { subject: "never", wildcards: false }), dnsName);
  const journal = readStoreEnrollment({ stateDir, jobId, agentId, assertLock() {},
    storage: { read: () => JSON.parse(decode.decode(bytes)) } });
  assert.equal(journal?.requestSha256, requestSha256, "Original durable ACME request changed");
  assert.equal(journal.domainsSha256, sha(JSON.stringify([dnsName])));
  assert.equal(journal.csrSpkiSha256, sha(leaf.publicKey.export({ type: "spki", format: "der" })));
  assert.ok(["submitting", "issued", "installing", "installed"].includes(journal.state), "Unexpected ACME checkpoint phase");
  if (journal.state === "submitting") assert.equal(journal.certificatePem, undefined);
  else assert.equal(sha(new X509Certificate(journal.certificatePem).raw), order.fingerprintSha256);
  if (state === "installed" && ["issued", "installing"].includes(journal.state)) return null;
  assert.equal(journal.state, state, "Unexpected ACME checkpoint phase");
  return { jobId, requestSha256, state, containerName: journal.containerName,
    csrSpkiSha256: journal.csrSpkiSha256, ...(journal.certificatePem && { certificatePem: journal.certificatePem }) };
}

async function holdJournal(pwsh, configDir, jobId, signal, track) {
  signal.throwIfAborted();
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "store-acme-hold-journal.ps1"),
    "-ConfigDir", configDir, "-JournalName", `${sha(jobId)}.json`], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  track?.(child);
  const terminal = new AbortController();
  const active = AbortSignal.any([signal, terminal.signal]);
  const closed = new Promise(resolve => child.once("close", (code, killSignal) => resolve({ code, signal: killSignal })));
  for (const peer of [child, child.stdin, child.stdout, child.stderr]) peer.on("error", error => terminal.abort(error));
  child.stderr.on("data", () => terminal.abort(new Error("Native ACME journal hold failed")));
  let releasing = false;
  child.once("exit", () => { if (!releasing) terminal.abort(new Error("Native ACME journal hold ended early")); });
  const cancellation = addAbortListener(active, () => child.stdin.destroy());
  const frames = readStoreCollectorFrames(child.stdout, Math.ceil(MAX_JOURNAL_BYTES / 3) * 4 + 128)[Symbol.asyncIterator]();
  // A deadline is not an exit. Kill requests the end; only the close event shows it.
  async function release() {
    releasing = true;
    try { child.stdin.end(); } catch { /* already closed */ }
    const stillLive = () => child.exitCode === null && child.signalCode === null;
    const unproven = () => acmeTerminationUnproven("journal reader still live", { pid: child.pid, exitCode: child.exitCode });
    if (active.aborted) {
      if (stillLive()) child.kill();
      cancellation[Symbol.dispose]();
      throw unproven();
    }
    let listener;
    const aborted = new Promise((_, reject) => {
      listener = addAbortListener(active, () => {
        if (stillLive()) child.kill();
        reject(unproven());
      });
    });
    try {
      const outcome = await Promise.race([closed, aborted]);
      if (outcome.code !== 0 || outcome.signal !== null) {
        throw acmeTerminationUnproven("journal reader exit was not observed", {
          pid: child.pid, code: outcome.code, signal: outcome.signal,
        });
      }
    } finally {
      listener?.[Symbol.dispose]();
      cancellation[Symbol.dispose]();
    }
  }
  try {
    const { value, done } = await beforeAbort(active, () => frames.next());
    assert.ok(!done && typeof value === "object" && value !== null);
    if (value.status === "retry") {
      assert.deepEqual(value, { status: "retry" });
      await release();
      return null;
    }
    assert.deepEqual(Object.keys(value).sort(), ["journalBase64", "status"]);
    assert.equal(value.status, "held");
    assert.ok(typeof value.journalBase64 === "string" && value.journalBase64.length <= Math.ceil(MAX_JOURNAL_BYTES / 3) * 4);
    const bytes = Buffer.from(value.journalBase64, "base64");
    assert.equal(bytes.toString("base64"), value.journalBase64);
    active.throwIfAborted();
    return { bytes, signal: active, release, process: child };
  } catch (failure) {
    if (!releasing) {
      try { await release(); }
      catch (cleanup) { throw new AggregateError([failure, cleanup], "Native ACME journal hold and release failed"); }
    }
    throw failure;
  }
}

// Worker death drops the IPC listen. The next protected readback on that lock
// path stays blocked until the operation's own actors are observed finished.
const blockedReadbacks = new Map();

function processStillLive(child) {
  return !!child && child.exitCode == null && child.signalCode == null;
}

function rememberSettlement(promise) {
  const state = { settled: false };
  const guarded = Promise.resolve(promise).then(value => {
    state.settled = true;
    state.value = value;
    return value;
  }, error => {
    state.settled = true;
    state.error = error;
    throw error;
  });
  guarded.catch(() => {});
  state.promise = guarded;
  return state;
}

function blockedActor(campaign) {
  for (const reader of campaign.readers) {
    if (processStillLive(reader)) {
      return acmeTerminationUnproven("acme-held-readback: reader still live", {
        pid: reader.pid, exitCode: reader.exitCode, signal: reader.signalCode,
      });
    }
  }
  for (const handle of campaign.handles) {
    if (processStillLive(handle)) {
      return acmeTerminationUnproven("acme-held-readback: native handle still live", {
        pid: handle.pid, exitCode: handle.exitCode, signal: handle.signalCode,
      });
    }
  }
  if (!campaign.scmEffect.settled) return acmeTerminationUnproven("acme-held-readback: scm actor effect still running");
  if (!campaign.compensation.settled) return acmeTerminationUnproven("acme-held-readback: scm compensation still running");
  return null;
}

async function admitSuccessor(storeLock, lease) {
  const key = storeLock?.lockPath;
  const blocked = key && blockedReadbacks.get(key);
  if (!blocked) return;
  const refusal = blockedActor(blocked);
  if (refusal) throw refusal;
  // The owner may still push a process into these arrays. An empty list is not
  // an observed exit, and the successor must not drop it.
  if (blocked.readers.length === 0 || blocked.handles.length === 0) {
    throw acmeTerminationUnproven("acme-held-readback: actors not yet published");
  }
  // The successor lease only bounds this wait. An abort here does not clear the block.
  await observeAcmePredecessorExit({
    scope: "acme-held-readback", lease, readers: blocked.readers, handles: blocked.handles, scm: blocked.scm,
    compensation: Promise.all([blocked.scmEffect.promise, blocked.compensation.promise]),
  });
  if (blockedReadbacks.get(key) === blocked) blockedReadbacks.delete(key);
}

// Published before storeLock.run awaits. Worker death frees the IPC listen
// during the loss drain, so the block has to be visible before that wait.
function armBlockedReadback(storeLock, campaign) {
  const key = storeLock?.lockPath;
  if (!key) return null;
  const entry = {
    readers: campaign.readers, handles: campaign.handles, scm: campaign.scm,
    scmEffect: campaign.scmEffect, compensation: campaign.compensation,
  };
  blockedReadbacks.set(key, entry);
  return entry;
}

function releaseBlockedReadbackIfIdle(storeLock, entry) {
  const key = storeLock?.lockPath;
  if (!key || !entry || blockedReadbacks.get(key) !== entry || blockedActor(entry)) return;
  blockedReadbacks.delete(key);
}

// Only the finished owner may drop a placeholder that never received a process.
function dropUnpublishedPlaceholder(storeLock, entry) {
  const key = storeLock?.lockPath;
  if (!key || !entry || blockedReadbacks.get(key) !== entry) return;
  if (entry.readers.length > 0 && entry.handles.length > 0) return;
  if (blockedActor(entry)) return;
  blockedReadbacks.delete(key);
}

function lockFailureReleasesIpc(storeLock, failure) {
  if (failure?.code === "STORE_LOCK_LOST") return true;
  if (failure instanceof AggregateError && failure.errors.some(error => error?.code === "STORE_LOCK_LOST")) return true;
  return storeLock?.lost === true;
}

async function runAcmeHeldReadback(storeLock, work, actors, active) {
  // Predecessor readers, handles and compensation must already have ended.
  // readService is part of that observation. It does not by itself allow resume.
  await admitSuccessor(storeLock, actors?.lease);
  await observeAcmePredecessorExit({ ...actors, scope: "acme-held-readback" });
  const campaign = active?.readers && active.handles && active.compensation && active.scmEffect && active.scm && {
    readers: active.readers, handles: active.handles, scm: active.scm,
    scmEffect: rememberSettlement(active.scmEffect), compensation: rememberSettlement(active.compensation),
  };
  const blocked = campaign && armBlockedReadback(storeLock, campaign);
  let operation;
  try {
    const value = await storeLock.run(signal => {
      operation = Promise.resolve().then(() => work(signal));
      return operation;
    });
    releaseBlockedReadbackIfIdle(storeLock, blocked);
    return value;
  } catch (failure) {
    if (operation) {
      try { await operation; }
      catch (cleanup) {
        if (cleanup !== failure) {
          throw new AggregateError([failure, cleanup], "ACME Store lock loss and readback cleanup failed");
        }
      }
    }
    // The operation can no longer publish a process. Lock loss still keeps a
    // published actor for a later observation. An empty placeholder is not one.
    if (blocked && lockFailureReleasesIpc(storeLock, failure)) dropUnpublishedPlaceholder(storeLock, blocked);
    else releaseBlockedReadbackIfIdle(storeLock, blocked);
    throw failure;
  }
}

function createAcmeNativeHeldCheckpoint({ acmeBinding, pwsh, assertProgramsHeld }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1", "Original disposable Windows member required");
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  // A live worker still owns the IPC listen. Worker death drops it; the readback
  // block above is what refuses the next protected call.
  const retainedLocks = new Set();
  return async function readHeld({ installed, configDir, state, jobId, readers, handles, scm, compensation,
    readContext, terminationKind, reader, terminationWitness, ...input }, signal) {
    await observeAcmePredecessorExit({
      scope: "acme-held-checkpoint", lease: signal, readers, handles, scm, compensation, readContext,
      terminationKind, reader, terminationWitness,
    });
    readAdmittedLifetimes(installed, binding);
    assert.ok(path.isAbsolute(configDir) && path.normalize(configDir) === configDir);
    assert.equal(fs.realpathSync.native(configDir).toLowerCase(), configDir.toLowerCase(), "Original ACME state path is redirected");
    assert.deepEqual(installed.service.environment.filter(value => /^TOKENTIMER_AGENT_CONFIG_DIR=/i.test(value)),
      [`TOKENTIMER_AGENT_CONFIG_DIR=${configDir}`], "ACME journal must use the installed worker's state directory");
    assert.match(jobId, UUID);
    assert.match(input.requestSha256, HASH);
    assert.ok(typeof input.agentId === "string" && input.agentId.length > 0 && input.agentId.length <= 128);
    assert.ok(["submitting", "issued", "installed"].includes(state));
    const active = AbortSignal.any([signal, AbortSignal.timeout(Math.min(30000, Math.max(1, binding.expiresUnixMs - Date.now())))]);
    const alive = () => {
      active.throwIfAborted();
      assert.ok(binding.createdUnixMs <= Date.now() && Date.now() < binding.expiresUnixMs);
      assertProgramsHeld();
    };
    // The worker can own its enrollment mutex at refusal. The native file
    // handle denies journal writes/replacement without waiting for that mutex.
    const actors = { lease: signal, readers, handles, scm, compensation, readContext };
    const tracked = [];
    for (;;) {
      alive();
      let storeLock;
      let result;
      try {
        try { storeLock = acquireStoreLock(configDir, "My"); }
        catch (error) { if (error.code !== "STORE_LOCKED") throw error; }
        // tracked children outlive a dead lock worker. The readback keeps the
        // next call blocked until those processes are observed finished.
        if (storeLock) result = await runAcmeHeldReadback(storeLock, async lockSignal => {
          const readSignal = AbortSignal.any([active, lockSignal]);
          const held = await holdJournal(pwsh, configDir, jobId, readSignal, child => tracked.push(child));
          if (!held) return null;
          let failure;
          try {
            alive();
            held.signal.throwIfAborted();
            storeLock.assertHeld();
            const journal = checkAcmeHeldJournal(held.bytes, { ...input, stateDir: configDir, state, jobId });
            if (!journal) return null;
            const store = await inspectStoreOnlyCertificate({ certificatePem: input.certificatePem,
              containerName: journal.containerName, signal: held.signal,
              execFileImpl(file, args, opts, callback) {
                const child = execFile(file, args, opts, callback);
                if (child && typeof child.once === "function") tracked.push(child);
                return child;
              } });
            held.signal.throwIfAborted();
            alive();
            storeLock.assertHeld();
            assert.equal(store.status, state === "installed" ? "complete" : "absent", "Unexpected held LocalMachine My state");
            assert.equal(store.fingerprintSha256, input.order.fingerprintSha256);
            return { journal, store };
          } catch (error) {
            failure = error;
            throw error;
          } finally {
            try { await held.release(); }
            catch (cleanup) {
              if (failure) throw new AggregateError([failure, cleanup], "ACME readback and journal release failed");
              throw cleanup;
            }
          }
        }, actors, {
          readers: tracked, handles: tracked, scm,
          compensation: Promise.resolve(), scmEffect: Promise.resolve(),
        });
      } finally {
        if (storeLock) {
          const live = tracked.some(child => child.exitCode === null && child.signalCode === null);
          if (live) retainedLocks.add(storeLock);
          else {
            retainedLocks.delete(storeLock);
            storeLock.release();
          }
        }
      }
      alive();
      if (result) return result;
      await delay(100, undefined, { signal: active });
    }
  };
}

module.exports = { checkAcmeHeldJournal, createAcmeNativeHeldCheckpoint, runAcmeHeldReadback };
