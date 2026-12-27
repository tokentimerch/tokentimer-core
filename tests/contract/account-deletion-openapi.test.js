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

it("distinguishes account deletion conflicts and requires the affected workspaces", () => {
  const operation = spec.paths["/api/account"].delete;
  const force = operation.parameters.find((param) => param.name === "force");
  assert.equal(force.schema.default, false);
  assert.match(force.description, /LAST_SYSTEM_ADMIN/);
  const ajv = new Ajv();
  addFormats(ajv);
  const validate = (status) =>
    ajv.compile(operation.responses[status].content["application/json"].schema);
  const conflict = validate(409);
  const warning = { code: "ONLY_ADMIN", error: "Confirm deletion" };
  assert.equal(conflict(warning), false);
  assert.equal(conflict({ ...warning, workspaces: [] }), false);
  const workspace = { id: "db25cbb3-7c88-4920-8bd4-889a594f53c1", name: "Team" };
  assert.equal(conflict({ ...warning, workspaces: [workspace] }), true);
  assert.equal(conflict({ ...warning, workspaces: [{ id: workspace.id }] }), false);
  assert.equal(conflict({ code: "LAST_SYSTEM_ADMIN", error: "Blocked" }), true);
  assert.equal(validate(404)({ code: "NOT_FOUND", error: "User not found" }), true);
});
