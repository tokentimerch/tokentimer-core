"use strict";

const { it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const { bulkRenewCertificatesHandler, jobDetail } = require("../../apps/api/routes/certops.js")._test;

const { components } = yaml.load(fs.readFileSync(
  path.join(__dirname, "../../packages/contracts/openapi/openapi.yaml"), "utf8",
));
const ajv = new Ajv({ strict: false });
addFormats(ajv);
const id = (n) => `aaaaaaaa-0000-4000-8000-${String(n).padStart(12, "0")}`;

function assertMatches(schema, answer) {
  const validate = ajv.compile({ components, $ref: `#/components/schemas/${schema}` });
  // Compare what the client receives, without the fields JSON leaves out.
  assert.ok(validate(JSON.parse(JSON.stringify(answer))), ajv.errorsText(validate.errors));
}

async function bulkRenew(body) {
  const handler = bulkRenewCertificatesHandler({
    certificateLoader: async () => ({ status: "active" }),
    renewalPreflight: async () => ({}),
    activeJobFinder: async () => ({ id: id(7) }),
    manualJobCreator: async () => ({ job: { id: id(8) }, created: false }),
  });
  let answer;
  await handler(
    { workspace: { id: id(1) }, user: { id: 42 }, body },
    { status: () => ({ json: (value) => { answer = value; } }) },
  );
  return answer;
}

it("a bulk renewal answers within the published contract", async () => {
  const preview = await bulkRenew({ certificateIds: [id(2)], dryRun: true });
  assert.equal(preview.results[0].activeJobId, id(7));
  assertMatches("CertOpsBulkRenewResponse", preview);

  const replay = await bulkRenew({ certificateIds: [id(2)], idempotencyKey: "batch-1" });
  assert.equal(replay.results[0].replayed, true);
  assertMatches("CertOpsBulkRenewResponse", replay);
});

it("the details of a diagnostic job, which has no subject, match the published contract", () => {
  assertMatches("CertOpsJobDetail", jobDetail({
    id: id(3), workspaceId: id(1), operation: "protocol_smoke", mode: "real", status: "succeeded",
    source: "api", executorKind: "agent", subjectType: null, subjectId: null,
    requestedByUserId: 42, requestedByApiTokenId: null, attemptCount: 1, maxAttempts: 3,
    createdAt: "2026-12-29T10:00:00.000Z", updatedAt: "2026-12-29T10:01:00.000Z",
  }, "admin"));
});
