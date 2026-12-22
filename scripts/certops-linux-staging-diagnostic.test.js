"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { encode, decode } = require("../tests/e2e/helpers/linux-staging-diagnostic");

test("staging diagnostics expose only bounded job state", () => {
  assert.deepEqual(decode(encode({ status: "failed", error_code: "material_staging_invalid", claimed_by_agent_id: "private", completed_at: new Date(), attempt_count: 2 })),
    { status: "failed", errorCode: "material_staging_invalid", claimed: true, completed: true, attempts: 2, deploymentFailureCode: "none", agentFailureCode: "none" });
  const text = encode({ status: "secret", error_code: "private-token", claimed_by_agent_id: null, attempt_count: 100 });
  assert.equal(text, "STAGING_DIAGNOSTIC:unknown:other:no:no:unknown:none:none");
  assert.equal(decode(encode({ error_message: "material_staging_invalid" })).agentFailureCode, "material_staging_invalid");
  assert.equal(decode(encode({ error_message: "material_staging_invalid secret" })).agentFailureCode, "other");
  const hostile = encode({ status: "failed", failure_code: "material_auth_denied private-token", error_message: "secret\nmaterial_staging_invalid" });
  assert.equal(decode(hostile).deploymentFailureCode, "other");
  assert.equal(decode(hostile).agentFailureCode, "other");
  assert.doesNotMatch(hostile, /secret|private-token/);
  assert.equal(decode("STAGING_DIAGNOSTIC:failed:private-token:yes:yes:1"), null);
  assert.equal(decode(text + " secret"), null);
});

test("bounded failure reporter preserves a safe nested activation diagnostic", async () => {
  process.env.TT_CLEANUP_PROVIDER = "vault-kv2";
  process.env.TT_CLEANUP_NATIVE_STAGING = "1";
  const reporter = require("./certops-linux-vault-cleanup-failure.cjs");
  const cause = new Error(encode({ status: "blocked", error_code: "material_staging_unavailable", error_message: "material_staging_invalid", failure_code: "material_auth_denied", attempt_count: 1 }));
  const events = [{ type: "test:fail", data: { name: "installed Linux staging survives restart outside activation", details: { error: { failureType: "testCodeFailure", cause } } } }];
  let output = "";
  for await (const chunk of reporter(events)) output += chunk;
  const result = JSON.parse(output);
  assert.deepEqual(result.failures[0].activation, { status: "blocked", errorCode: "material_staging_unavailable", claimed: false, completed: false, attempts: 1, deploymentFailureCode: "material_auth_denied", agentFailureCode: "material_staging_invalid" });
  assert.doesNotMatch(output, /private-token/);
});
