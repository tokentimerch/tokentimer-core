"use strict";

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { generateCsr } = require("../packages/agent/src/keys");
const { acquireStoreLock } = require("../packages/agent/src/windows-cert-store");
const { storeEnrollmentLockId } = require("../packages/agent/src/issuers/acme-store-journal");
const { checkAcmeHeldJournal, runAcmeHeldReadback } = require("../infra/certops-adcs/store-acme-held-checkpoint.cjs");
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

test("lock loss retains the journal cleanup failure", { timeout: 15000 }, async t => {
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
  lock = acquireStoreLock(root, "My");
  try {
    await assert.rejects(runAcmeHeldReadback(lock, signal => loseLock(lock, signal)), error =>
      error instanceof AggregateError && error.errors[0].code === "STORE_LOCK_LOST" &&
      error.errors[1] instanceof AggregateError && error.errors[1].errors.includes(cleanup));
  } finally { lock.release(); }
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
