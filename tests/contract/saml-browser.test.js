import { it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const { paths } = yaml.load(
  fs.readFileSync(
    new URL("../../packages/contracts/openapi/openapi.yaml", import.meta.url),
    "utf8",
  ),
);

it("documents the SAML browser bindings and metadata configuration errors", () => {
  const base = "/auth/saml/{provider}";
  const start = paths[base].get.responses;
  assert.equal(start[200].content["text/html"].schema.type, "string");
  assert.ok(start[302].headers.Location);
  assert.ok(paths[base + "/callback"].post.responses[302].headers.Location);
  const metadata = paths[base + "/metadata"].get.responses;
  assert.equal(metadata[200].content["application/xml"].schema.type, "string");
  const failure = metadata[409].content["application/json"].schema;
  assert.deepEqual(failure.required, ["error"]);
  assert.equal(failure.properties.error.type, "string");
});
