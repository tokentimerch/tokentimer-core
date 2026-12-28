import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const Ajv = require("ajv");
const addFormats = require("ajv-formats");
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const { components, paths } = yaml.load(fs.readFileSync(
  new URL("../../packages/contracts/openapi/openapi.yaml", import.meta.url),
  "utf8",
));

describe("CertOps inventory and audit OpenAPI", () => {
  it("declares the inventory sort keys and the source reference search restriction", () => {
    const inventory = paths["/api/v1/workspaces/{id}/certops/certificates"].get;
    const sort = inventory.parameters.find(({ name }) => name === "sort");
    const direction = inventory.parameters.find(({ name }) => name === "direction");
    assert.deepEqual(sort.schema.enum, ["certificate", "status", "expiry", "keyLocality", "source"]);
    assert.match(sort.description, /Defaults to earliest expiry first/);
    assert.match(sort.description, /For viewers/);
    assert.deepEqual(direction.schema.enum, ["asc", "desc"]);
    assert.match(direction.description, /Requires sort/);

    const identities = paths["/api/v1/workspaces/{id}/certops/certificate-identities"].get;
    const search = identities.parameters.find(({ name }) => name === "q");
    assert.match(search.description, /Source references are searchable only with workspace manager or admin access/);
  });

  it("describes machine token exclusions and action-only searching in audit reads", () => {
    assert.match(paths["/api/v1/audit"].get.description, /machine token names, prefixes and scopes/);
    for (const path of ["/api/audit-events", "/api/account/export-audit"]) {
      assert.match(paths[path].get.description, /searches match only the action/i);
    }
  });

  it("accepts a diagnostic job with no subject in the strict summary schema", () => {
    const ajv = new Ajv({ strict: false });
    addFormats(ajv);
    const validate = ajv.compile({ components, $ref: "#/components/schemas/CertOpsJob" });
    const diagnostic = {
      id: "9ad226e3-b6c9-4d92-8d27-2d8f72aa29f0",
      workspaceId: "24aa1457-9e09-4b47-beaf-58d28cfdfaf5",
      operation: "protocol_smoke",
      status: "pending",
      source: "api",
      subjectType: null,
      subjectId: null,
      createdAt: "2026-07-15T14:00:00Z",
      updatedAt: "2026-07-15T14:00:00Z",
    };
    assert.equal(validate(diagnostic), true, ajv.errorsText(validate.errors));
    assert.equal(validate({ ...diagnostic, mode: "dry_run" }), false);
    assert.equal(validate({ ...diagnostic, executorKind: "agent" }), false);
    assert.equal(validate({ ...diagnostic, subjectType: "unknown" }), false);
    assert.equal(components.schemas.CertOpsJobCreateRequest.properties.operation.enum.includes("protocol_smoke"), false);
  });
});
