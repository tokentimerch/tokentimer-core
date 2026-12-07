"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const { once } = require("node:events");
const { test } = require("node:test");
const { openAcmeContinuationController } = require("../infra/certops-adcs/store-acme-continuation-controller.cjs");
const { storeCalibrationDatabaseSha256 } = require("../infra/certops-adcs/store-calibration-issuance-check.cjs");

const [workspaceId, enrollmentId, originalJobId, agentRowId, continuationJobId] = Array.from({ length: 5 }, () => randomUUID());
const requestSha256 = "a".repeat(64);
const backend = { read_only: true, backend_database: "tokentimer", backend_address: "127.0.0.1",
  backend_port: 5432, backend_started: "123456" };
const databaseSha256 = storeCalibrationDatabaseSha256(backend);
const context = { signal: new AbortController().signal, originalJobId, requestSha256 };
const stopped = { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };

function openExit() {
  const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: "ignore", windowsHide: true });
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, pid: child.pid }));
  });
  return { child, exited };
}

// Readers, handles and compensation are the processes' own close promises.
// readService is what the barrier calls; a resolved object is not a witness.
async function finishedCampaign() {
  const reader = openExit();
  const handle = openExit();
  const compensation = openExit();
  const controller = openExit();
  await Promise.all([reader.exited, handle.exited, compensation.exited, controller.exited]);
  return {
    readers: [reader.child], handles: [handle.child], compensation: compensation.exited,
    scm: { exited: controller.exited, async readService() { return { ...stopped }; } },
  };
}

function fixture({ original = {}, committed = [backend], response = { status: 201, body: { jobId: continuationJobId, created: true } } } = {}) {
  let queries = 0, writes = 0;
  return {
    reads: () => queries, writes: () => writes,
    select: openAcmeContinuationController({ workspaceId, enrollmentId, originalJobId, agentRowId, requestSha256,
      databaseSha256, actorUserId: 7,
      readOnlyPool: { async query({ text, values }) {
        assert.match(text, /transaction_read_only/);
        assert.deepEqual(values.slice(0, 5), [workspaceId, enrollmentId, originalJobId, agentRowId, requestSha256]);
        queries++;
        if (queries === 1) {
          assert.match(text, /lease-reaper/);
          return { rows: [{ ...backend, reaped: true, current_job_id: originalJobId, status: "orphaned_unknown_effect", ...original }] };
        }
        assert.match(text, /CERTOPS_ACME_STORE_RECOVERY_REQUESTED/);
        assert.match(text, /j\.status='pending'/);
        assert.equal(values[5], continuationJobId);
        assert.equal(values[6], 7);
        assert.equal(JSON.parse(values[7]).orphanedJobId, originalJobId);
        return { rows: committed };
      } },
      async request(path, method, body, { signal }) {
        writes++;
        assert.equal(path, `/api/v1/workspaces/${workspaceId}/certops/acme-store-enrollments/${enrollmentId}/recover`);
        assert.equal(method, "POST");
        assert.deepEqual(body, { orphanedJobId: originalJobId, acknowledgeUnknownEffect: true,
          reason: "Continue the original ACME Store enrollment after protected native interruption" });
        assert.equal(signal, context.signal);
        return response;
      },
    }),
  };
}

test("continuation refuses reads and POST without termination proof", async () => {
  const f = fixture();
  await assert.rejects(f.select(context), /termination and isolation are not proven/);
  assert.equal(f.reads(), 0);
  assert.equal(f.writes(), 0);
});

test("ACME continuation selects a fresh owner job after committed lease reaping and confirms its audit", async () => {
  const f = fixture();
  const admitted = { ...context, ...await finishedCampaign() };
  assert.deepEqual(await f.select(admitted), { jobId: continuationJobId });
  assert.equal(f.reads(), 2);
  assert.equal(f.writes(), 1);
  await assert.rejects(f.select(admitted), /single-use/);
  assert.equal(f.writes(), 1);
});

test("ACME continuation never submits for the wrong job or an unproved reaper decision", async () => {
  const f = fixture({ original: { reaped: false } });
  const admitted = { ...context, ...await finishedCampaign() };
  await assert.rejects(f.select({ ...admitted, originalJobId: continuationJobId }));
  assert.equal(f.reads(), 0);
  await assert.rejects(f.select(admitted), /committed lease-reaper decision/);
  assert.equal(f.writes(), 0);
  const writable = fixture({ original: { read_only: false } });
  await assert.rejects(writable.select(admitted), /read-only/);
  assert.equal(writable.writes(), 0);
});

test("An API result alone is not evidence of a fresh ACME continuation", async () => {
  const admitted = { ...context, ...await finishedCampaign() };
  // Any post-submission failure is preserved under ACME_CONTINUATION_OUTCOME_UNKNOWN,
  // since a remote POST may commit after the client gives up. The diagnostic message
  // is preserved in the cause chain.
  const unknownWith = pattern => error => error.code === "ACME_CONTINUATION_OUTCOME_UNKNOWN" && pattern.test(error.cause?.message);
  await assert.rejects(fixture({ response: { status: 200 } }).select(admitted), unknownWith(/fresh original/));
  await assert.rejects(fixture({ committed: [] }).select(admitted), unknownWith(/independent ACME continuation/));
  await assert.rejects(fixture({ committed: [{ ...backend, backend_started: "123457" }] }).select(admitted), unknownWith(/backend changed/));
});

test("a live reader, a timeout, or a caller-built label does not authorize continuation", async t => {
  const f = fixture();
  const live = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  t.after(() => { if (live.exitCode === null) live.kill(); });
  const pendingScm = { exited: new Promise(() => {}), async readService() { throw new Error("readService"); } };
  const lease = new AbortController();
  const pending = f.select({ ...context, signal: lease.signal, readers: [live], handles: [live],
    compensation: new Promise(() => {}), scm: pendingScm });
  await new Promise(resolve => setImmediate(resolve));
  lease.abort();
  await assert.rejects(pending, error => error.code === "ACME_TERMINATION_UNPROVEN" && error.evidence?.pid === live.pid);
  assert.equal(live.exitCode, null);
  assert.equal(f.reads(), 0);
  assert.equal(f.writes(), 0);
  await assert.rejects(f.select({ ...context, terminationKind: "observed-exit", ...await finishedCampaign() }),
    error => error.code === "ACME_TERMINATION_UNPROVEN" && /caller-built witness/.test(error.message));
  assert.equal(f.reads(), 0);
  assert.equal(f.writes(), 0);
});

test("a reaped SQL row does not authorize resume while the reader process is live", async t => {
  const f = fixture();
  const live = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  t.after(() => { if (live.exitCode === null) live.kill(); });
  let serviceReads = 0;
  const lease = new AbortController();
  const pending = f.select({ ...context, signal: lease.signal, readers: [live], handles: [live],
    compensation: new Promise(() => {}),
    scm: { exited: new Promise(() => {}), async readService() { serviceReads++; return { ...stopped }; } } });
  await new Promise(resolve => setImmediate(resolve));
  lease.abort();
  await assert.rejects(pending, error => error.code === "ACME_TERMINATION_UNPROVEN" && error.evidence?.exitCode === null);
  assert.equal(live.exitCode, null);
  assert.equal(serviceReads, 0);
  assert.equal(f.reads(), 0);
  assert.equal(f.writes(), 0);
  live.kill();
  await once(live, "close");
});
