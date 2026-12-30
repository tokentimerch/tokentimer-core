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
  TOKENTIMER_AUTOMATION_TOKEN: `ttauto_${"a".repeat(16)}_${"b".repeat(64)}`,
  TOKENTIMER_PLAN_ID: planId,
  TOKENTIMER_PLAN_HASH: planHash,
  TOKENTIMER_REQUEST_ID: requestId,
  TOKENTIMER_REQUEST_RECORD_ID: requestRecordId,
};
const renewalsPath = `/api/v1/workspaces/${workspaceId}/automation-renewals`;
const requestRow = { requestId, requestRecordId, jobId: null, state: "pending_approval" };

function fixture(...responses) {
  const requests = [];
  return {
    requests,
    fetch: async (url, options) => {
      requests.push([new URL(url).pathname, options.method, options.body]);
      assert.equal(new URL(url).origin, origin);
      assert.equal(options.headers.Authorization, `Bearer ${env.TOKENTIMER_AUTOMATION_TOKEN}`);
      assert.equal(options.redirect, "error");
      const next = responses.shift();
      if (next instanceof Error) throw next;
      return Response.json(next[1], { status: next[0] });
    },
  };
}

test("an exact preview is returned without exposing response fields outside the example", async () => {
  const transport = fixture([201, {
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
    [`${renewalsPath}/preview`, "POST", JSON.stringify({ identityId })],
  ]);
});

test("response loss leaves retries explicit and replay uses the identical plan and request ID", async () => {
  const lost = fixture(new Error("fixture sensitive error"));
  await assert.rejects(() => run("submit", env, lost.fetch), /Replay the same reviewed plan and request ID/);
  const replay = fixture([200, { ...requestRow, replayed: true }]);
  const result = await run("submit", env, replay.fetch);
  assert.deepEqual(replay.requests[0], lost.requests[0]);
  assert.deepEqual(JSON.parse(replay.requests[0][2]), { planId, planHash, requestId });
  assert.equal(result.replayed, true);
  assert.equal(result.final, false);
  assert.equal(result.waitingForHumanApproval, true);
});

test("status distinguishes a terminal job from a request waiting for approval", async () => {
  const transport = fixture([200, { ...requestRow, state: "succeeded" }]);
  const result = await run("status", env, transport.fetch);
  assert.equal(result.final, true);
  assert.equal(result.waitingForHumanApproval, false);
  assert.equal(result.state, "succeeded");
  assert.deepEqual(transport.requests[0], [`${renewalsPath}/requests/${requestRecordId}`, "GET", undefined]);
});

test("status shows the approval deadline and distinguishes an outcome that needs reconciliation", async () => {
  const approvalExpiresAt = "2026-12-21T19:00:00.000Z";
  const transport = fixture(
    [200, { ...requestRow, approvalExpiresAt }],
    [200, { ...requestRow, approvalExpiresAt, state: "unknown_effect", stateReason: "fixture private text" }],
  );
  const pending = await run("status", env, transport.fetch);
  assert.equal(pending.approvalExpiresAt, approvalExpiresAt);
  assert.equal(pending.reconciliationRequired, false);
  const unknown = await run("status", env, transport.fetch);
  assert.equal(unknown.approvalExpiresAt, null);
  assert.equal(unknown.final, true);
  assert.equal(unknown.reconciliationRequired, true);
  assert.doesNotMatch(JSON.stringify(unknown), /fixture private text/);
});

test("an ambiguous submit gives replay instructions even after an HTTP or response error", async () => {
  const unavailable = fixture([502, { error: "fixture sensitive upstream error" }]);
  await assert.rejects(() => run("submit", env, unavailable.fetch), /^Error: Submit returned HTTP 502.*Replay the same reviewed plan and request ID with the same token/);
  const invalidJson = async () => new Response("fixture sensitive response", { status: 201 });
  await assert.rejects(() => run("submit", env, invalidJson), /^Error: Submit returned invalid JSON.*Replay the same reviewed plan and request ID/);
});

test("preview and store admission refusals point to the next action without printing response text", async () => {
  for (const [mode, status, code, guidance] of [
    ["preview", 404, "NOT_FOUND", /Certificate identity UUID/],
    ["preview", 409, "OPERATOR_CERTIFICATE_NOT_MANAGED", /managed certificate/],
    ["preview", 409, "OPERATOR_CERTIFICATE_RETIRED", /active certificate/],
    ["submit", 400, "CERTOPS_ACME_STORE_INVALID", /agent capabilities/],
    ["submit", 409, "CERTOPS_ACME_STORE_ORDER_UNCERTAIN", /existing Windows store enrollment/],
    ["submit", 409, "CERTOPS_PUBLICATION_UNRESOLVED", /previous publication/],
    ["submit", 409, "CERTOPS_WINDOWS_CONSENT_REFUSED", /IIS binding/],
  ]) {
    const transport = fixture([status, { code, error: "private text" }]);
    await assert.rejects(run(mode, env, transport.fetch), error => {
      assert.match(error.message, guidance);
      assert.doesNotMatch(error.message, /private text|review the plan|replay/i);
      return true;
    });
  }
});

test("renewal conflicts give recovery for known codes without echoing server text", async () => {
  const transport = fixture(
    [409, { code: "OPERATOR_PLAN_EXPIRED", error: "fixture private text" }],
    [409, { code: "fixture sensitive code" }],
  );
  await assert.rejects(() => run("submit", env, transport.fetch), {
    message: "Submit returned HTTP 409. Create and review a new preview.",
  });
  await assert.rejects(() => run("submit", env, transport.fetch), {
    message: "Submit returned HTTP 409. Review the plan, request ID and workspace renewal policy in TokenTimer.",
  });
});

test("a used preview points to the original submission and the returned status ID", async () => {
  const transport = fixture([409, { code: "OPERATOR_PLAN_USED", error: "fixture private text" }]);
  await assert.rejects(() => run("submit", env, transport.fetch), error => {
    assert.match(error.message, /original.*same token.*request ID/i);
    assert.match(error.message, /request record ID.*status/i);
    assert.doesNotMatch(error.message, /fixture private|ttauto_/);
    return true;
  });
  assert.equal(transport.requests.length, 1);
});

test("an active renewal refusal shows only a validated reference", async () => {
  const jobId = "155f6d5b-f1f9-47d0-a552-51c36a519e1c";
  const base = { code: "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS", error: "fixture private text" };
  const transport = fixture([409, { ...base, jobId }], [409, { ...base, jobId: base.error }]);
  await assert.rejects(() => run("submit", env, transport.fetch), {
    message: `Submit returned HTTP 409. This certificate already has a renewal in progress. Job reference: ${jobId}.`,
  });
  await assert.rejects(() => run("submit", env, transport.fetch), {
    message: "Submit returned HTTP 409. This certificate already has a renewal in progress.",
  });
});

test("wrong workspace, invalid origin and HTTP refusal keep credentials and response bodies out of errors", async () => {
  const wrongWorkspace = fixture([403, { code: "AUTOMATION_WORKSPACE_MISMATCH" }]);
  await assert.rejects(() => run("submit", env, wrongWorkspace.fetch), /HTTP 403.*token workspace/);
  assert.equal(wrongWorkspace.requests.length, 1);
  await assert.rejects(() => run("submit", { ...env, TOKENTIMER_URL: "http://tokentimer.example" }, wrongWorkspace.fetch), /HTTPS origin/);
  assert.equal(wrongWorkspace.requests.length, 1);
  const forbidden = fixture([403, { message: "fixture sensitive provider response" }]);
  await assert.rejects(() => run("submit", env, forbidden.fetch), { message: /HTTP 403.*renewal scope/ });
  assert.equal(forbidden.requests.length, 1);
  await assert.rejects(() => run("submit", { ...env, TOKENTIMER_AUTOMATION_TOKEN: "old-credential" }, forbidden.fetch), /Set TOKENTIMER_AUTOMATION_TOKEN/);
  assert.equal(forbidden.requests.length, 1);
});
