"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { _test: { resultsHandler } } = require("../../apps/api/routes/certops-agent");
const { createAdcsStoreResultCheckpoint } = require("../helpers/adcs-store-result-checkpoint");

const fixture = {
  workspaceId: "10000000-0000-4000-8000-000000000001",
  agentId: "10000000-0000-4000-8000-000000000002",
  enrollmentId: "10000000-0000-4000-8000-000000000003",
  jobId: "10000000-0000-4000-8000-000000000004",
  claimId: "10000000-0000-4000-8000-000000000005",
};
const completedAt = "2026-11-29T18:00:00.000Z";
const result = { ok: true, jobId: fixture.jobId, status: "succeeded", completedAt };
const outboxPassId = "a".repeat(32);
const attemptSha256 = "b".repeat(64);
const committed = { completed_at: new Date(completedAt), attempt_sha256: attemptSha256 };
const input = {
  agent: { workspaceId: fixture.workspaceId, id: fixture.agentId },
  body: { jobId: fixture.jobId, claimId: fixture.claimId },
  outboxPassId,
};

test("the stock handler returns one transient error after verified readback and passes through the duplicate response", async () => {
  let persisted = false;
  let queries = 0;
  const checkpoint = createAdcsStoreResultCheckpoint({
    fixture,
    async ingestResult(args) {
      assert.equal(args.agent.id, fixture.agentId);
      assert.equal(args.body.claimId, fixture.claimId);
      assert.equal(args.outboxPassId, outboxPassId);
      if (persisted) return { ...result, duplicate: true };
      persisted = true;
      return result;
    },
    readOnlyPool: { async query({ text, values }) {
      assert.equal(persisted, true);
      assert.match(text, /^SELECT /);
      assert.ok(text.includes("j.enrollment_id = $3"));
      assert.ok(text.includes("'kind', 'result', 'duplicate', false"));
      assert.ok(text.includes("'kind', 'evidence', 'duplicate', false"));
      assert.deepEqual(values, [
        fixture.workspaceId, fixture.agentId, fixture.enrollmentId, fixture.jobId, fixture.claimId,
        outboxPassId, "CERTOPS_ADCS_STORE_OUTBOX_RECEIPT",
      ]);
      queries++;
      return { rows: [committed] };
    } },
  });
  const req = {
    certopsAgent: { ...input.agent, agentId: "fixture-agent", protocolVersion: "1.0.0" },
    headers: { "x-certops-outbox-pass-id": outboxPassId },
    body: {
      schemaVersion: 1, protocolVersion: "1.0.0", messageType: "result",
      agentId: "fixture-agent", sentAt: completedAt,
      body: { ...input.body, attemptId: fixture.claimId, nonce: "test-result-nonce", status: "succeeded" },
    },
  };
  async function respond() {
    const res = { statusCode: null, status(code) { this.statusCode = code; return this; }, json(body) { this.body = body; } };
    await resultsHandler(req, res, { ingestResult: checkpoint.ingestResult });
    return res;
  }
  assert.equal((await respond()).statusCode, 500);
  assert.deepEqual(checkpoint.observation(), { completedAt, outboxPassId, attemptSha256 });
  const retry = await respond();
  assert.equal(retry.statusCode, 200);
  assert.deepEqual(retry.body, { ...result, duplicate: true });
  assert.equal(queries, 1);
});

test("a persistence failure propagates without readback or consuming the checkpoint", async () => {
  const persistenceError = new Error("test persistence failed");
  let fail = true;
  let queries = 0;
  const checkpoint = createAdcsStoreResultCheckpoint({
    fixture,
    async ingestResult() {
      if (fail) throw persistenceError;
      return result;
    },
    readOnlyPool: { async query() { queries++; return { rows: [committed] }; } },
  });
  await assert.rejects(checkpoint.ingestResult(input), error => error === persistenceError);
  assert.equal(queries, 0);
  assert.equal(checkpoint.observation(), null);
  fail = false;
  await assert.rejects(checkpoint.ingestResult(input), /qualification result acknowledgement unavailable/);
  assert.equal(queries, 1);
});

test("other agents, workspaces, jobs, claims and already-committed duplicates keep the normal response", async () => {
  let response = result;
  let queries = 0;
  const checkpoint = createAdcsStoreResultCheckpoint({
    fixture,
    async ingestResult() { return response; },
    readOnlyPool: { async query() { queries++; return { rows: [committed] }; } },
  });
  for (const unowned of [
    { agent: { ...input.agent, id: fixture.enrollmentId } },
    { agent: { ...input.agent, workspaceId: fixture.enrollmentId } },
    { body: { ...input.body, jobId: fixture.enrollmentId } },
    { body: { ...input.body, claimId: fixture.enrollmentId } },
    { outboxPassId: undefined },
  ]) {
    assert.equal(await checkpoint.ingestResult({ ...input, ...unowned }), result);
  }
  response = { ...result, duplicate: true };
  assert.equal(await checkpoint.ingestResult(input), response);
  assert.equal(checkpoint.observation(), null);
  assert.equal(queries, 0);
});

test("missing, ambiguous or unavailable readback keeps the normal response", async () => {
  for (const rows of [[], [committed, committed], [{ ...committed, completed_at: new Date(0) }], undefined]) {
    const checkpoint = createAdcsStoreResultCheckpoint({
      fixture,
      async ingestResult() { return result; },
      readOnlyPool: { async query() {
        if (!rows) throw new Error("test reader unavailable");
        return { rows };
      } },
    });
    assert.equal(await checkpoint.ingestResult(input), result);
    assert.equal(checkpoint.observation(), null);
  }
});
