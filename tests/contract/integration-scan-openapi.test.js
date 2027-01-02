import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const { components, paths } = yaml.load(fs.readFileSync(
  new URL("../../packages/contracts/openapi/openapi.yaml", import.meta.url),
  "utf8",
));

function requestSchema(path) {
  const ref = paths[path].post.requestBody.content["application/json"].schema;
  return components.schemas[ref.$ref.split("/").pop()];
}

describe("integration scan OpenAPI request bodies", () => {
  it("lists the credentials each provider route reads from the body root", () => {
    const expected = {
      "/api/v1/integrations/gitlab/scan": ["baseUrl", "token"],
      "/api/v1/integrations/github/scan": ["baseUrl", "token"],
      "/api/v1/integrations/aws/detect-regions": ["accessKeyId", "secretAccessKey"],
      "/api/v1/integrations/aws/scan": ["accessKeyId", "secretAccessKey"],
      "/api/v1/integrations/gcp/scan": ["projectId", "accessToken"],
    };
    for (const [path, required] of Object.entries(expected)) {
      const schema = requestSchema(path);
      assert.deepEqual(schema.required, required, path);
      assert.equal(schema.properties.provider, undefined, path);
      assert.equal(schema.properties.credentials, undefined, path);
    }
  });

  it("describes the GitHub and GitLab token fields and include switches", () => {
    assert.ok(requestSchema("/api/v1/integrations/github/scan").properties.include.properties.sshKeys);
    assert.ok(requestSchema("/api/v1/integrations/gitlab/scan").properties.filters.properties.includePATs);
  });
});
