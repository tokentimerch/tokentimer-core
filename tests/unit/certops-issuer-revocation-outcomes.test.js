"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { recordSubmission } = require("../../apps/api/services/certops/issuerRevocationOutcomes");
const input = { workspaceId: "workspace", jobId: "job", agentId: "agent", claimId: "claim", attemptCount: 1, state: "accepted" };

test("records a submission against the claim and original receipt", async () => {
  const calls = [];
  const client = { query: async (sql, values) => { calls.push({ sql, values }); return { rows: [{ submission_state: "accepted" }] }; } };
  assert.deepEqual(await recordSubmission({ ...input, client }), { state: "accepted", duplicate: false });
  assert.match(calls[0].sql, /r\.fingerprint_sha256 = j\.payload/);
  assert.match(calls[0].sql, /j\.claim_id = \$3/);
  assert.equal(calls[0].values[5], "accepted");
});
test("accepts an identical replay but refuses a conflicting result", async () => {
  const replay = { query: async sql => ({ rows: sql.includes("INSERT") ? [] : [{ submission_state: "accepted" }] }) };
  assert.deepEqual(await recordSubmission({ ...input, client: replay }), { state: "accepted", duplicate: true });
  const conflict = { query: async () => ({ rows: [] }) };
  await assert.rejects(recordSubmission({ ...input, client: conflict }), /conflicts or claim/);
});
test("rejects confirmation or invalid claim before querying", async () => {
  const client = { query: async () => { throw new Error("unexpected query"); } };
  await assert.rejects(recordSubmission({ ...input, client, state: "confirmed" }), /Invalid/);
  await assert.rejects(recordSubmission({ ...input, client, attemptCount: 0 }), /Invalid/);
});
