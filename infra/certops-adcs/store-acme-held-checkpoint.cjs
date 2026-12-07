"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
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
const { requireAcmeTerminationContract } = require("./store-acme-termination-contract.cjs");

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

async function holdJournal(pwsh, configDir, jobId, signal) {
  signal.throwIfAborted();
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "store-acme-hold-journal.ps1"),
    "-ConfigDir", configDir, "-JournalName", `${sha(jobId)}.json`], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const terminal = new AbortController();
  const active = AbortSignal.any([signal, terminal.signal]);
  const closed = new Promise(resolve => child.once("close", (code, signal) => resolve({ code, signal })));
  for (const peer of [child, child.stdin, child.stdout, child.stderr]) peer.on("error", error => terminal.abort(error));
  child.stderr.on("data", () => terminal.abort(new Error("Native ACME journal hold failed")));
  let releasing = false;
  child.once("exit", () => { if (!releasing) terminal.abort(new Error("Native ACME journal hold ended early")); });
  const cancellation = addAbortListener(active, () => child.stdin.destroy());
  const frames = readStoreCollectorFrames(child.stdout, Math.ceil(MAX_JOURNAL_BYTES / 3) * 4 + 128)[Symbol.asyncIterator]();
  async function release() {
    releasing = true;
    child.stdin.end();
    try {
      const outcome = await beforeAbort(AbortSignal.timeout(5000), () => closed);
      assert.deepEqual(outcome, { code: 0, signal: null }, "Native ACME journal hold did not release");
    } finally {
      cancellation[Symbol.dispose]();
      if (child.pid && child.exitCode === null && child.signalCode === null) {
        child.kill();
        await beforeAbort(AbortSignal.timeout(5000), () => closed);
      }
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
    return { bytes, signal: active, release };
  } catch (failure) {
    if (!releasing) {
      try { await release(); }
      catch (cleanup) { throw new AggregateError([failure, cleanup], "Native ACME journal hold and release failed"); }
    }
    throw failure;
  }
}

async function runAcmeHeldReadback(storeLock, work, { terminationWitness } = {}) {
  // Barrier before successor readback admission. The Store lock itself denies a
  // successor while a predecessor reader can still act; the contract additionally
  // requires an observed exit of the predecessor's reader, native handles and SCM
  // compensation so the lock is not released to a reader whose caller is still live.
  requireAcmeTerminationContract(terminationWitness);
  let operation;
  try {
    return await storeLock.run(signal => {
      operation = Promise.resolve().then(() => work(signal));
      return operation;
    });
  } catch (failure) {
    if (operation) {
      try { await beforeAbort(AbortSignal.timeout(12000), () => operation); }
      catch (cleanup) {
        if (cleanup !== failure) {
          throw new AggregateError([failure, cleanup], "ACME Store lock loss and readback cleanup failed");
        }
      }
    }
    throw failure;
  }
}

function createAcmeNativeHeldCheckpoint({ acmeBinding, pwsh, assertProgramsHeld }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1", "Original disposable Windows member required");
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  return async function readHeld({ installed, configDir, state, jobId, terminationWitness, ...input }, signal) {
    requireAcmeTerminationContract(terminationWitness);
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
    for (;;) {
      alive();
      let storeLock;
      let result;
      try {
        try { storeLock = acquireStoreLock(configDir, "My"); }
        catch (error) { if (error.code !== "STORE_LOCKED") throw error; }
        if (storeLock) result = await runAcmeHeldReadback(storeLock, async lockSignal => {
          /* the outer witness is re-asserted below via storeLock.assertHeld */
          const readSignal = AbortSignal.any([active, lockSignal]);
          const held = await holdJournal(pwsh, configDir, jobId, readSignal);
          if (!held) return null;
          let failure;
          try {
            alive();
            held.signal.throwIfAborted();
            storeLock.assertHeld();
            const journal = checkAcmeHeldJournal(held.bytes, { ...input, stateDir: configDir, state, jobId });
            if (!journal) return null;
            const store = await inspectStoreOnlyCertificate({ certificatePem: input.certificatePem,
              containerName: journal.containerName, signal: held.signal });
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
        }, { terminationWitness });
      } finally { storeLock?.release(); }
      alive();
      if (result) return result;
      await delay(100, undefined, { signal: active });
    }
  };
}

module.exports = { checkAcmeHeldJournal, createAcmeNativeHeldCheckpoint, runAcmeHeldReadback };
