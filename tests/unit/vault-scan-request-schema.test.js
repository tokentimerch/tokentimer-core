"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");

const OPENAPI_PATH = path.join(
  __dirname,
  "..",
  "..",
  "packages",
  "contracts",
  "openapi",
  "openapi.yaml",
);

function loadYaml(text) {
  const yamlPath = require.resolve("js-yaml", {
    paths: [path.join(__dirname, "..", "..", "apps", "dashboard")],
  });
  return require(yamlPath).load(text);
}

function compileVaultScanRequest() {
  const spec = loadYaml(fs.readFileSync(OPENAPI_PATH, "utf8"));
  const schema = spec.components.schemas.VaultScanRequest;
  assert.ok(schema, "VaultScanRequest missing from OpenAPI");
  const ajv = new Ajv({ allErrors: true, strict: false });
  addFormats(ajv);
  return ajv.compile({ ...schema, components: spec.components });
}

function ajvErrors(validate) {
  return JSON.stringify(validate.errors || []);
}

describe("VaultScanRequest oneOf contract (published OpenAPI)", () => {
  const validate = compileVaultScanRequest();

  it("requires the legacy KV value reader to be explicitly disabled for metadata scans", () => {
    const credentials = { address: "https://vault.example.test", token: "fixture" };
    const kvMetadata = { mode: "manual" };
    assert.equal(validate({ ...credentials, include: { kv: false, kvMetadata } }), true);
    assert.equal(validate({ ...credentials, include: { kvMetadata } }), false);
    assert.equal(validate({ ...credentials, include: { kv: true, kvMetadata } }), false);
  });

  it("allows legacy scan includes and accepts both rotation date sources", () => {
    const credentials = { address: "https://vault.example.test", token: "fixture" };
    assert.equal(validate({ ...credentials, include: { kv: true, pki: false } }), true);
    assert.equal(validate({ ...credentials, include: { kv: false, pki: true } }), true);
    const rotation = (mode, rules) => ({ ...credentials, include: { kv: false, kvMetadata: { mode, rules } } });
    assert.equal(validate(rotation("rotation", [
      { prefix: "secret/prod", months: 6, dateSource: "updated_time" },
      { prefix: "secret/dev", months: 3, dateSource: "custom_metadata.last_rotated_at" },
    ])), true, ajvErrors(validate));
    assert.equal(validate(rotation("rotation", undefined)), false);
  });

  it("accepts token mode and AppRole mode", () => {
    assert.equal(
      validate({ address: "https://vault.example", token: "s.x" }),
      true,
      ajvErrors(validate),
    );
    assert.equal(
      validate({
        address: "https://vault.example",
        roleId: "r",
        secretId: "s",
        namespace: "ops",
      }),
      true,
      ajvErrors(validate),
    );
  });

  it("rejects both modes, role-only, secret-only, neither, and token+authMount", () => {
    assert.equal(
      validate({
        address: "https://vault.example",
        token: "t",
        roleId: "r",
        secretId: "s",
      }),
      false,
    );
    assert.equal(
      validate({ address: "https://vault.example", roleId: "r" }),
      false,
    );
    assert.equal(
      validate({ address: "https://vault.example", secretId: "s" }),
      false,
    );
    assert.equal(validate({ address: "https://vault.example" }), false);
    assert.equal(
      validate({
        address: "https://vault.example",
        token: "s.x",
        authMount: "approle",
      }),
      false,
    );
  });

  it("rejects empty credential strings", () => {
    assert.equal(
      validate({ address: "https://vault.example", token: "" }),
      false,
    );
    assert.equal(
      validate({
        address: "https://vault.example",
        roleId: "",
        secretId: "s",
      }),
      false,
    );
    assert.equal(
      validate({
        address: "https://vault.example",
        roleId: "r",
        secretId: "",
      }),
      false,
    );
  });

  it("rejects whitespace-only credential strings", () => {
    assert.equal(
      validate({ address: "https://vault.example", token: " " }),
      false,
    );
    assert.equal(
      validate({
        address: "https://vault.example",
        roleId: " ",
        secretId: "s",
      }),
      false,
    );
  });
});
