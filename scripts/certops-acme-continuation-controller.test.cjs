"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { test } = require("node:test");
const { openAcmeContinuationController } = require("../infra/certops-adcs/store-acme-continuation-controller.cjs");
const { storeCalibrationDatabaseSha256 } = require("../infra/certops-adcs/store-calibration-issuance-check.cjs");

const [workspaceId, enrollmentId, originalJobId, agentRowId, continuationJobId] = Array.from({ length: 5 }, () => randomUUID());
const requestSha256 = "a".repeat(64);
const backend = { read_only: true, backend_database: "tokentimer", backend_address: "127.0.0.1",
  backend_port: 5432, backend_started: "123456" };
const databaseSha256 = storeCalibrationDatabaseSha256(backend);
const context = { signal: new AbortController().signal, originalJobId, requestSha256 };

// Build a termination witness representing observed end of the reaped agent and its
// SCM lease reaper. The reader signal is aborted with an observed exit; the lease
// signal is still live so the successor identity is valid.
function buildWitness(lease = new AbortController().signal) {
  const readerAbort = new AbortController();
  const observedAt = Date.now() - 1000;
  readerAbort.abort(new Error("original agent lease reaped"));
  return { scope: "acme-continuation", lease,
    reader: { signal: readerAbort.signal, terminationKind: "observed-exit", exitedAtUnixMs: observedAt },
    handles: [],
    scm: { stoppedAtUnixMs: observedAt, compensationAtUnixMs: observedAt + 10 } };
}
const witness = buildWitness();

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
  const admitted = { ...context, terminationWitness: witness };
  assert.deepEqual(await f.select(admitted), { jobId: continuationJobId });
  assert.equal(f.reads(), 2);
  assert.equal(f.writes(), 1);
  await assert.rejects(f.select(admitted), /single-use/);
  assert.equal(f.writes(), 1);
});

test("ACME continuation never submits for the wrong job or an unproved reaper decision", async () => {
  const f = fixture({ original: { reaped: false } });
  const admitted = { ...context, terminationWitness: witness };
  await assert.rejects(f.select({ ...admitted, originalJobId: continuationJobId }));
  assert.equal(f.reads(), 0);
  await assert.rejects(f.select(admitted), /committed lease-reaper decision/);
  assert.equal(f.writes(), 0);
  const writable = fixture({ original: { read_only: false } });
  await assert.rejects(writable.select(admitted), /read-only/);
  assert.equal(writable.writes(), 0);
});

test("An API result alone is not evidence of a fresh ACME continuation", async () => {
  const admitted = { ...context, terminationWitness: witness };
  // Any post-submission failure is preserved under ACME_CONTINUATION_OUTCOME_UNKNOWN,
  // since a remote POST may commit after the client gives up. The diagnostic message
  // is preserved in the cause chain.
  const unknownWith = pattern => error => error.code === "ACME_CONTINUATION_OUTCOME_UNKNOWN" && pattern.test(error.cause?.message);
  await assert.rejects(fixture({ response: { status: 200 } }).select(admitted), unknownWith(/fresh original/));
  await assert.rejects(fixture({ committed: [] }).select(admitted), unknownWith(/independent ACME continuation/));
  await assert.rejects(fixture({ committed: [{ ...backend, backend_started: "123457" }] }).select(admitted), unknownWith(/backend changed/));
});

test("an invalid termination witness keeps the continuation blocked with diagnostic detail", async () => {
  const f = fixture();
  await assert.rejects(f.select({ ...context, terminationWitness: { scope: "acme-continuation" } }),
    error => error.code === "ACME_TERMINATION_UNPROVEN" && /lease/.test(error.message));
  assert.equal(f.reads(), 0);
  assert.equal(f.writes(), 0);
  const live = new AbortController();
  const wrong = { ...witness, reader: { signal: live.signal, terminationKind: "observed-exit", exitedAtUnixMs: Date.now() } };
  await assert.rejects(f.select({ ...context, terminationWitness: wrong }), /reader is still live/);
  const timeoutOnly = { ...witness, reader: { ...witness.reader, terminationKind: "timeout" } };
  await assert.rejects(f.select({ ...context, terminationWitness: timeoutOnly }), /must be observed, not timed out/);
});
