"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const integrationsPath = path.resolve(
  __dirname,
  "../../apps/api/routes/integrations.js",
);
const source = fs.readFileSync(integrationsPath, "utf8");
const scanRoutes = new Map(source.split(/^router\.\w+\(/m).flatMap((route) => {
  const match = route.match(/^\s*"\/api\/v1\/integrations\/([^"/]+)\/scan",/);
  return match ? [[match[1], route]] : [];
}));
const providers = ["aws", "azure", "azure-ad", "gcp", "github", "gitlab", "vault"];

function scanAuditOptions(route) {
  return [...route.matchAll(/await writeIntegrationAudit\(req,\s*\{([\s\S]*?)^\s*\}\);/gm)]
    .map(([, options]) => options)
    .filter((options) => /^\s*action:\s*"INTEGRATION_SCAN",/m.test(options));
}

describe("Integration scan workspace audit attribution", () => {
  it("covers each registered integration scan route", () => {
    assert.deepEqual([...scanRoutes.keys()].sort(), providers);
  });

  for (const provider of providers) {
    it(`reuses the persisted scan workspace in ${provider} audit events`, () => {
      const route = scanRoutes.get(provider);
      assert.ok(route, `Missing scan route for ${provider}`);
      assert.match(route, /const workspaceId\s*=\s*req\.workspace\?\.id\b/);
      const persisted = route.match(/await persistScan\(\{([\s\S]*?)^\s*\}\);/m);
      assert.ok(persisted, `Missing persisted scan for ${provider}`);
      const sharedWorkspace = /^[ \t]*workspaceId(?:[ \t]*:[ \t]*workspaceId)?[ \t]*,/m;
      assert.match(persisted[1], sharedWorkspace);
      const audit = scanAuditOptions(route);
      assert.equal(audit.length, 1);
      assert.match(audit[0].split(/^\s*metadata\s*:/m)[0], sharedWorkspace);
    });
  }
});

describe("Vault scan audit metadata", () => {
  it("does not put token, roleId, or secretId in INTEGRATION_SCAN audit metadata", () => {
    const [options] = scanAuditOptions(scanRoutes.get("vault"));
    assert.ok(options, "expected INTEGRATION_SCAN audit write");
    const [, metadata] = options.split(/^\s*metadata\s*:/m);
    assert.match(metadata, /provider:\s*"vault"/);
    assert.match(metadata, /itemsFound/);
    assert.doesNotMatch(metadata, /\btoken\b/);
    assert.doesNotMatch(metadata, /roleId/);
    assert.doesNotMatch(metadata, /secretId/);
  });
});
