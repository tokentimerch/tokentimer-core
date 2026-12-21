"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { run } = require("../../examples/ci/renew-certificate.cjs");

const workspaceId = "00000000-0000-4000-8000-000000000001";
const identityId = "00000000-0000-4000-8000-000000000002";
const planId = "00000000-0000-4000-8000-000000000003";
const requestId = "00000000-0000-4000-8000-000000000004";
const requestRecordId = "00000000-0000-4000-8000-000000000005";
const planHash = "a".repeat(64);
const origin = "https://tokentimer.example";
const env = {
  TOKENTIMER_URL: origin,
  TOKENTIMER_WORKSPACE_ID: workspaceId,
  TOKENTIMER_IDENTITY_ID: identityId,
  TOKENTIMER_OPERATOR_CREDENTIAL: "synthetic-fixture-credential",
  TOKENTIMER_PLAN_ID: planId,
  TOKENTIMER_PLAN_HASH: planHash,
  TOKENTIMER_REQUEST_ID: requestId,
  TOKENTIMER_REQUEST_RECORD_ID: requestRecordId,
};
const operator = { workspace: { id: workspaceId } };
const requestRow = { requestId, requestRecordId, jobId: null, state: "pending_approval" };

function fixture(...responses) {
  const requests = [];
  return {
    requests,
    fetch: async (url, options) => {
      requests.push([new URL(url).pathname, options.method, options.body]);
      assert.equal(new URL(url).origin, origin);
      assert.equal(options.headers.Authorization, `Bearer ${env.TOKENTIMER_OPERATOR_CREDENTIAL}`);
      assert.equal(options.redirect, "error");
      const next = responses.shift();
      if (next instanceof Error) throw next;
      return Response.json(next[1], { status: next[0] });
    },
  };
}

test("an exact preview is returned without exposing response fields outside the example", async () => {
  const transport = fixture([200, operator], [201, {
    planId, planHash, expiresAt: "2026-12-20T19:00:00.000Z",
    effect: {
      operation: "renew", lifecycleEffect: "renews_certificate", issuerEffect: "contacts_issuer",
      approvalAuthority: "other_manager_or_admin", warnings: ["fixture private name"],
      standingRenewal: { createsAutomaticRenewal: false, futureRenewalsNeedApproval: true },
    },
  }]);
  const result = await run("preview", env, transport.fetch);
  assert.equal(result.approvalAuthority, "other_manager_or_admin");
  assert.equal(result.issuerEffect, "contacts_issuer");
  assert.equal(result.hasWarnings, true);
  assert.equal(result.planHash, planHash);
  assert.doesNotMatch(JSON.stringify(result), /fixture private name/);
  assert.deepEqual(transport.requests, [
    ["/api/v1/operator/whoami", "GET", undefined],
    ["/api/v1/operator/renewals/preview", "POST", JSON.stringify({ identityId })],
  ]);
});

test("response loss leaves retries explicit and replay uses the identical plan and request ID", async () => {
  const lost = fixture([200, operator], new Error("fixture sensitive error"));
  await assert.rejects(() => run("submit", env, lost.fetch), /Replay the same reviewed plan and request ID/);
  const replay = fixture([200, operator], [200, { ...requestRow, replayed: true }]);
  const result = await run("submit", env, replay.fetch);
  assert.deepEqual(replay.requests[1], lost.requests[1]);
  assert.deepEqual(JSON.parse(replay.requests[1][2]), { planId, planHash, requestId });
  assert.equal(result.replayed, true);
  assert.equal(result.final, false);
  assert.equal(result.waitingForHumanApproval, true);
});

test("status distinguishes a terminal job from a request waiting for approval", async () => {
  const transport = fixture([200, operator], [200, { ...requestRow, state: "succeeded" }]);
  const result = await run("status", env, transport.fetch);
  assert.equal(result.final, true);
  assert.equal(result.waitingForHumanApproval, false);
  assert.equal(result.state, "succeeded");
  assert.deepEqual(transport.requests[1], [`/api/v1/operator/requests/${requestRecordId}`, "GET", undefined]);
});

test("wrong workspace, invalid origin and HTTP refusal keep credentials and response bodies out of errors", async () => {
  const wrongWorkspace = fixture([200, { workspace: { id: identityId } }]);
  await assert.rejects(() => run("submit", env, wrongWorkspace.fetch), /different workspace/);
  assert.equal(wrongWorkspace.requests.length, 1);
  await assert.rejects(() => run("submit", { ...env, TOKENTIMER_URL: "http://tokentimer.example" }, wrongWorkspace.fetch), /HTTPS origin/);
  assert.equal(wrongWorkspace.requests.length, 1);
  const forbidden = fixture([200, operator], [403, { message: "fixture sensitive provider response" }]);
  await assert.rejects(() => run("submit", env, forbidden.fetch), { message: /HTTP 403.*delegated scopes/ });
});
