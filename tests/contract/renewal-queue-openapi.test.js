import { it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const Ajv = require("ajv");
const addFormats = require("ajv-formats");
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const spec = yaml.load(
  fs.readFileSync(
    new URL("../../packages/contracts/openapi/openapi.yaml", import.meta.url),
    "utf8",
  ),
);
const schemas = spec.components.schemas;
const ajv = new Ajv({ keywords: ["components", "example"] });
addFormats(ajv);
const jobs = "/api/v1/workspaces/{id}/certops/jobs";
const operator = "/api/v1/operator/renewals";
const automation = "/api/v1/workspaces/{workspaceId}/automation-renewals";
const id = "6731f38a-f8a4-46aa-b5d6-d6cac2aba529";
const duplicate = "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS";

function response(path, status) {
  return spec.paths[path].post.responses[status].content["application/json"];
}

it("allows a renewal conflict with or without a visible job reference", () => {
  const validate = ajv.compile({
    components: { schemas: { ErrorResponse: schemas.ErrorResponse } },
    ...schemas.RenewalConflict,
  });
  const clients = [operator, automation].flatMap((base) => [
    base + "/preview",
    base + "/requests",
  ]);
  for (const path of [jobs, ...clients]) {
    assert.equal(response(path, 409).schema.$ref, "#/components/schemas/RenewalConflict");
  }
  const example = response(jobs, 409).examples.renewalInProgress.value;
  assert.equal(example.code, duplicate);
  assert.equal(validate(example), true);
  assert.equal(validate({ code: duplicate, error: example.error }), true);
  assert.equal(validate({ ...example, jobId: "invalid" }), false);
});

it("describes a queue warning independently of a blocked preview", () => {
  const effect = response(automation + "/preview", 201).schema.properties.effect;
  const validate = ajv.compile(effect);
  assert.equal(validate({ warnings: ["No eligible agent is currently available."] }), true);
  assert.equal(validate({ warnings: [false] }), false);
  assert.match(spec.paths[operator + "/preview"].post.description, /effect\.warnings/);
});

it("keeps the blocking job reference on a failed bulk item", () => {
  const validate = ajv.compile(schemas.CertOpsBulkRenewResultItem);
  const item = {
    certificateId: "ee9b54b2-8321-4117-b46c-a724565c2313",
    ok: false,
    errorCode: duplicate,
    jobId: id,
  };
  assert.equal(validate(item), true);
  assert.equal(validate({ ...item, jobId: "invalid" }), false);
  assert.match(schemas.CertOpsBulkRenewResultItem.properties.jobId.description, new RegExp(duplicate));
});
