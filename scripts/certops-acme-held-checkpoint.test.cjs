"use strict";

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const { EventEmitter, once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { generateCsr } = require("../packages/agent/src/keys");
const { acquireStoreLock } = require("../packages/agent/src/windows-cert-store");
const { inspectStoreOnlyCertificate } = require("../packages/agent/src/windows-cert-store/store-only");
const { storeEnrollmentLockId } = require("../packages/agent/src/issuers/acme-store-journal");
const { checkAcmeHeldJournal, createAcmeNativeHeldCheckpoint, runAcmeHeldReadback } =
  require("../infra/certops-adcs/store-acme-held-checkpoint.cjs");
const { releaseAcmeStoreLock } = require("../infra/certops-adcs/store-acme-termination-contract.cjs");
const { readStoreCollectorFrames } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const fixtures = path.join(__dirname, "../packages/agent/src/verify/fixtures");
const certificatePem = fs.readFileSync(path.join(fixtures, "leaf.crt.pem"), "utf8");
const leaf = new X509Certificate(certificatePem);
const dnsName = "valid.example.com";
const { csrPem } = generateCsr({ keyPath: path.join(fixtures, "leaf.key.pem"), subject: { commonName: dnsName } });
const jobId = "ab123456-1234-1234-1234-001122334455";
const agentId = "original-member";
const requestSha256 = sha("original request");
const identity = { jobId, agentId, requestSha256, dnsName, stateDir: path.resolve("."), certificatePem,
  order: { dnsName, fingerprintSha256: sha(leaf.raw) } };
const record = { version: 1, jobId, agentId, requestSha256, containerName: `tokentimer-enr-${storeEnrollmentLockId(jobId)}`,
  domainsSha256: sha(JSON.stringify([dnsName])), csrPem, csrSha256: sha(csrPem), csrSpkiSha256: sha(leaf.publicKey.export({ type: "spki", format: "der" })) };
const observe = (contents, state, input = identity) => checkAcmeHeldJournal(Buffer.from(JSON.stringify(contents)), { ...input, state });

test("held journal joins the original request, CSR, CA leaf and exact checkpoint", () => {
  const waiting = { ...record, state: "submitting" };
  const issued = { ...record, state: "issued", certificatePem };
  assert.equal(observe(waiting, "submitting").certificatePem, undefined);
  assert.equal(observe(issued, "issued").containerName, record.containerName);
  assert.equal(observe(issued, "installed"), null);
  assert.equal(observe({ ...issued, state: "installing" }, "installed"), null);
  assert.equal(observe({ ...issued, state: "installed" }, "installed").certificatePem, certificatePem);
  assert.throws(() => observe({ ...waiting, certificatePem }, "submitting"));
  assert.throws(() => observe(waiting, "issued"), /checkpoint phase/);
  assert.throws(() => observe({ ...issued, jobId: "different" }, "issued"), /invalid durable/);
  assert.throws(() => observe({ ...issued, agentId: "different" }, "issued"), /invalid durable/);
  assert.throws(() => observe({ ...issued, requestSha256: sha("different") }, "issued"), /durable ACME request/);
  assert.throws(() => observe({ ...issued, csrSpkiSha256: sha("different") }, "issued"), /durable ACME CSR/);
  assert.throws(() => observe(issued, "issued", { ...identity, order: { dnsName, fingerprintSha256: sha("different") } }), /CA order/);
});

test("reproduction: Store inspection abort can return without confirmed child exit", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const child = new EventEmitter();
  let killed = false, exited = false;
  child.kill = () => { killed = true; return false; };
  child.once("exit", () => { exited = true; });
  const abort = new AbortController();
  const pending = inspectStoreOnlyCertificate({ certificatePem, containerName: record.containerName,
    signal: abort.signal, execFileImpl: () => child });
  abort.abort(new Error("observation lost"));
  t.mock.timers.tick(5000);
  assert.deepEqual(await pending, { status: "error", error: "machine store inspection failed" });
  assert.equal(killed, true);
  assert.equal(exited, false);
});

test("reproduction: lock loss masks a later journal cleanup failure", { timeout: 15000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-lock-loss-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const cleanup = new Error("journal release failed");
  async function loseLock(lock, signal) {
    const withdrawn = new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    await lock._workerForTests.terminate();
    await withdrawn;
    await new Promise(resolve => setTimeout(resolve, 10));
    throw new AggregateError([signal.reason, cleanup], "readback cleanup failed");
  }
  let lock = acquireStoreLock(root, "My");
  try {
    await assert.rejects(lock.run(signal => loseLock(lock, signal)), error =>
      error.code === "STORE_LOCK_LOST" && !(error instanceof AggregateError));
  } finally { lock.release(); }
});

test("held readback refuses before acquiring a lock or starting work", async () => {
  let started = false;
  await assert.rejects(runAcmeHeldReadback({ run() { started = true; } }, () => { started = true; }),
    /termination and isolation are not proven/);
  assert.equal(started, false);
});

function openExit() {
  const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: "ignore", windowsHide: true });
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, pid: child.pid }));
  });
  return { child, exited };
}

async function finishedActors() {
  const reader = openExit();
  const handle = openExit();
  const compensation = openExit();
  const controller = openExit();
  await Promise.all([reader.exited, handle.exited, compensation.exited, controller.exited]);
  const stopped = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  return {
    lease: new AbortController().signal,
    readers: [reader.child], handles: [handle.child], compensation: compensation.exited,
    scm: { exited: controller.exited, async readService() { return stopped; } },
  };
}

test("held readback retains the journal cleanup failure", { timeout: 15000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-lock-cleanup-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const cleanup = new Error("journal release failed");
  const lock = acquireStoreLock(root, "My");
  const actors = await finishedActors();
  try {
    await assert.rejects(runAcmeHeldReadback(lock, async signal => {
      const withdrawn = new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      await lock._workerForTests.terminate();
      await withdrawn;
      throw new AggregateError([signal.reason, cleanup], "readback cleanup failed");
    }, actors), error => error instanceof AggregateError && error.errors[0].code === "STORE_LOCK_LOST" &&
      error.errors[1] instanceof AggregateError && error.errors[1].errors.includes(cleanup));
  } finally { lock.release(); }
});

test("the store lock stays held while the reader process can still act", { timeout: 15000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-reader-lock-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const lock = acquireStoreLock(root, "My");
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  const lease = new AbortController();
  const pending = releaseAcmeStoreLock({ storeLock: lock, readers: [child], lease: lease.signal });
  await new Promise(resolve => setImmediate(resolve));
  lease.abort();
  await assert.rejects(pending, error => error.code === "ACME_TERMINATION_UNPROVEN" && error.evidence?.pid === child.pid &&
    error.evidence.exitCode === null);
  assert.equal(child.exitCode, null);
  assert.throws(() => acquireStoreLock(root, "My"), error => error.code === "STORE_LOCKED");
  child.kill();
  await once(child, "close");
  await releaseAcmeStoreLock({ storeLock: lock, readers: [child], lease: new AbortController().signal });
  const next = acquireStoreLock(root, "My");
  next.release();
});

test("native held checkpoint refuses before opening handles", { skip: process.platform !== "win32" || process.arch !== "x64" }, async t => {
  const previous = process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
  process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST = "1";
  t.after(() => {
    if (previous === undefined) delete process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
    else process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST = previous;
  });
  const acmeBinding = { scope: "certops-acme-retention-binding-v1", archiveSha256: sha("archive"),
    preparationSha256: sha("preparation"), requestSha256: sha("request"), workflowCommit: "a".repeat(40),
    receiverRunId: "1", receiverAttempt: "1", resourceGroup: "tt-certops-1-1",
    subscriptionId: "11111111-1111-4111-8111-111111111111",
    memberVmId: "22222222-2222-4222-8222-222222222222",
    controllerVmId: "33333333-3333-4333-8333-333333333333",
    createdUnixMs: Date.now(), expiresUnixMs: Date.now() + 60000 };
  let checked = false;
  const read = createAcmeNativeHeldCheckpoint({ acmeBinding, pwsh: "pwsh", assertProgramsHeld() { checked = true; } });
  await assert.rejects(read({}, new AbortController().signal), /termination and isolation are not proven/);
  assert.equal(checked, false);
});

test("resume stays forbidden while a reader survives worker loss", { timeout: 20000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-lock-reader-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const file = path.join(root, "journal");
  fs.writeFileSync(file, "fixture");
  const reader = spawn(process.execPath, ["-e",
    "require('node:fs').openSync(process.argv[1], 'r'); console.log('held'); setInterval(() => {}, 1000)", file],
  { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
  const handle = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  const controller = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  const stop = child => { if (child.exitCode === null && child.signalCode === null) child.kill(); };
  t.after(() => { stop(reader); stop(handle); stop(controller); });
  const closed = Promise.all([once(reader, "close"), once(handle, "close"), once(controller, "close")]);
  let finishEffect, finishCompensation;
  const scmEffect = new Promise(resolve => { finishEffect = resolve; });
  const compensation = new Promise(resolve => { finishCompensation = resolve; });
  let serviceReads = 0;
  const stopped = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  const scm = {
    exited: new Promise(() => {}),
    async readService() { serviceReads += 1; return { ...stopped }; },
  };
  const predecessors = await finishedActors();
  let resumed = false;
  let lock, successor;
  const refuse = (pattern) => assert.rejects(runAcmeHeldReadback(successor, () => { resumed = true; }, predecessors),
    error => error.code === "ACME_TERMINATION_UNPROVEN" && pattern.test(error.message) && resumed === false);
  try {
    await once(reader.stdout, "data");
    lock = acquireStoreLock(root, "My");
    const started = Promise.withResolvers();
    const pending = runAcmeHeldReadback(lock, async signal => {
      started.resolve();
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    }, predecessors, { readers: [reader], handles: [handle], scm, compensation, scmEffect });
    const lost = pending.then(() => null, error => error);
    await started.promise;
    await lock._workerForTests.terminate();
    assert.equal(reader.exitCode, null);
    // The IPC listen is already gone, and the owner's loss drain has not
    // rejected yet. Resume is still forbidden.
    successor = acquireStoreLock(root, "My");
    await refuse(/reader still live/);
    assert.equal((await lost)?.code, "STORE_LOCK_LOST");
    assert.equal(reader.exitCode, null);
    assert.equal(serviceReads, 0);
    reader.kill();
    await once(reader, "close");
    await refuse(/native handle still live/);
    handle.kill();
    await once(handle, "close");
    await refuse(/scm actor effect still running/);
    finishEffect();
    await Promise.resolve();
    await refuse(/scm compensation still running/);
    finishCompensation();
    await Promise.resolve();
    assert.equal(controller.exitCode, null);
    await runAcmeHeldReadback(successor, async () => { resumed = true; }, predecessors);
    assert.equal(resumed, true);
    assert.equal(serviceReads, 1);
    assert.equal(controller.exitCode, null);
  } finally {
    successor?.release();
    lock?.release();
    for (const child of [reader, handle, controller]) {
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
    await closed;
  }
});

test("an empty actor list is not observed termination", { timeout: 20000 }, async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-lock-unpublished-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const reader = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  const handle = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  const stop = child => { if (child.exitCode === null && child.signalCode === null) child.kill(); };
  t.after(() => { stop(reader); stop(handle); });
  const closed = Promise.all([once(reader, "close"), once(handle, "close")]);
  const readers = [];
  const handles = [];
  let publish;
  const published = new Promise(resolve => { publish = resolve; });
  const predecessors = await finishedActors();
  const stopped = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  const scm = { exited: new Promise(() => {}), async readService() { return { ...stopped }; } };
  let resumed = false;
  let lock, successor;
  const refuse = pattern => assert.rejects(runAcmeHeldReadback(successor, () => { resumed = true; }, predecessors),
    error => error.code === "ACME_TERMINATION_UNPROVEN" && pattern.test(error.message) && resumed === false);
  try {
    lock = acquireStoreLock(root, "My");
    const started = Promise.withResolvers();
    const pending = runAcmeHeldReadback(lock, async signal => {
      started.resolve();
      await published;
      readers.push(reader);
      handles.push(handle);
      if (!signal.aborted) await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
    }, predecessors, {
      readers, handles, scm, compensation: Promise.resolve(), scmEffect: Promise.resolve(),
    });
    const lost = pending.then(() => null, error => error);
    await started.promise;
    await lock._workerForTests.terminate();
    successor = acquireStoreLock(root, "My");
    await refuse(/actors not yet published/);
    assert.equal(readers.length, 0);
    publish();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(readers.length, 1);
    await refuse(/reader still live/);
    assert.equal(reader.exitCode, null);
    stop(reader);
    stop(handle);
    await closed;
    assert.equal((await lost)?.code, "STORE_LOCK_LOST");
    await runAcmeHeldReadback(successor, async () => { resumed = true; }, predecessors);
    assert.equal(resumed, true);
  } finally {
    successor?.release();
    lock?.release();
    stop(reader);
    stop(handle);
    await closed;
  }
});

test("native file hold refuses writes and replacement until release", { skip: process.platform !== "win32", timeout: 15000 }, async t => {
  if (spawnSync("pwsh", ["-NoProfile", "-Command", "exit 0"]).error?.code === "ENOENT") return t.skip("PowerShell 7 unavailable");
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-held-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const journalName = `${sha(jobId)}.json`;
  const journalDir = path.join(root, "acme-store-enrollments");
  const file = path.join(journalDir, journalName);
  fs.mkdirSync(journalDir);
  fs.writeFileSync(path.join(root, "config.json"), JSON.stringify({ execution: {} }));
  const start = () => {
    const child = spawn("pwsh", ["-NoProfile", "-NonInteractive", "-File",
      path.join(__dirname, "../infra/certops-adcs/store-acme-hold-journal.ps1"), "-ConfigDir", root, "-JournalName", journalName],
    { stdio: ["pipe", "pipe", "pipe"] });
    const frames = readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
    const closed = once(child, "close");
    return { child, frames, closed };
  };
  const missing = start();
  missing.child.stdin.end();
  assert.deepEqual((await missing.frames.next()).value, { status: "retry" });
  assert.deepEqual(await missing.closed, [0, null]);

  const bytes = Buffer.from(JSON.stringify({ ...record, state: "submitting" }));
  fs.writeFileSync(file, bytes);
  const held = start();
  try {
    assert.deepEqual((await held.frames.next()).value, { status: "held", journalBase64: bytes.toString("base64") });
    assert.throws(() => fs.openSync(file, "r+"));
    assert.throws(() => fs.renameSync(file, file + ".renamed"));
  } finally {
    held.child.stdin.end();
    assert.deepEqual(await held.closed, [0, null]);
  }
  fs.renameSync(file, file + ".renamed");
  assert.deepEqual(fs.readFileSync(file + ".renamed"), bytes);
});
