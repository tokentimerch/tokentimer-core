"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { pool } = require("../../apps/api/db/database");
const renewals = require("../../apps/api/services/operator/renewRequests");

test("assistant and automation renewal routes roll back and explain admission refusals", async t => {
  const calls = [];
  t.mock.method(pool, "connect", async () => ({
    query: async sql => calls.push(sql),
    release: () => calls.push("release"),
  }));
  // The automation router captures the submission function at registration.
  let refusal;
  t.mock.method(renewals, "submitRenewRequest", async () => {
    throw Object.assign(new Error("private service details"), { code: refusal });
  });
  const token = require("../../apps/api/routes/automation-renewals");
  const assistant = require("../../apps/api/routes/operator");
  for (const [router, path] of [
    [token, "/api/v1/workspaces/:workspaceId/automation-renewals/requests"],
    [assistant, "/api/v1/operator/renewals/requests"],
  ]) {
    const route = router.stack.find(layer => layer.route?.methods.post && layer.route.path === path).route;
    const submit = route.stack.at(-1).handle;
    for (const [code, status, message] of [
      ["CERTOPS_PUBLICATION_UNRESOLVED", 409, /previous publication/],
      ["CERTOPS_WINDOWS_CONSENT_REFUSED", 409, /IIS binding/],
      ["CERTOPS_ACME_STORE_ORDER_UNCERTAIN", 409, /existing Windows store enrollment/],
      ["CERTOPS_ACME_STORE_INVALID", 400, /original agent/],
    ]) {
      calls.length = 0;
      refusal = code;
      const body = { planId: randomUUID(), planHash: "a".repeat(64), requestId: randomUUID() };
      const res = {
        set() { return this; },
        status(value) { this.statusCode = value; return this; },
        json(value) { this.payload = value; return this; },
      };
      await submit({ body, query: {} }, res, assert.fail);
      assert.equal(res.statusCode, status, code);
      assert.equal(res.payload.code, code);
      assert.match(res.payload.error, message);
      assert.doesNotMatch(res.payload.error, /private service details/);
      assert.deepEqual(calls, ["BEGIN", "ROLLBACK", "release"]);
    }
  }
});
