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

test("ACME continuation selects a fresh owner job after committed lease reaping and confirms its audit", { skip: "native termination contract unavailable" }, async () => {
  const f = fixture();
  assert.deepEqual(await f.select(context), { jobId: continuationJobId });
  assert.equal(f.reads(), 2);
  assert.equal(f.writes(), 1);
  await assert.rejects(f.select(context), /single-use/);
  assert.equal(f.writes(), 1);
});

test("ACME continuation never submits for the wrong job or an unproved reaper decision", { skip: "native termination contract unavailable" }, async () => {
  const f = fixture({ original: { reaped: false } });
  await assert.rejects(f.select({ ...context, originalJobId: continuationJobId }));
  assert.equal(f.reads(), 0);
  await assert.rejects(f.select(context), /committed lease-reaper decision/);
  assert.equal(f.writes(), 0);
  const writable = fixture({ original: { read_only: false } });
  await assert.rejects(writable.select(context), /read-only/);
  assert.equal(writable.writes(), 0);
});

test("An API result alone is not evidence of a fresh ACME continuation", { skip: "native termination contract unavailable" }, async () => {
  await assert.rejects(fixture({ response: { status: 200 } }).select(context), /fresh original/);
  await assert.rejects(fixture({ committed: [] }).select(context), /independent ACME continuation/);
  await assert.rejects(fixture({ committed: [{ ...backend, backend_started: "123457" }] }).select(context), /backend changed/);
});
