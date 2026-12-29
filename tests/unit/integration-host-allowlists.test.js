"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { test } = require("node:test");

const OUTBOUND_POLICY_DENIED = "OUTBOUND_POLICY_DENIED";
const ALLOWLIST_DENIED = "INTEGRATION_HOST_ALLOWLIST_DENIED";
const MATCHING_HOST = "configured.example.test";
const OTHER_HOST = "other.example.test";
const routeFile = path.resolve(__dirname, "../../apps/api/routes/integrations.js");

function setupRoute({ denied = false } = {}) {
  const routes = new Map();
  const calls = { provider: [], outbound: [], destination: [] };
  const noop = () => {};
  const middleware = () => noop;
  const scanner = (provider) => async () => {
    calls.provider.push(provider);
    return { items: [], summary: [] };
  };
  const mocks = {
    express: {
      Router: () => ({
        post(route, ...handlers) { routes.set(route, handlers.at(-1)); },
        use() {},
      }),
    },
    "@tokentimer/config/network": { OUTBOUND_POLICY_DENIED },
    "../utils/integrationAddressGuard": {
      async checkIntegrationAddress(url, { proxyMode }) {
        calls.outbound.push(proxyMode);
        calls.destination.push(url.toString());
        return denied
          ? { allowed: false, code: OUTBOUND_POLICY_DENIED, message: "Outbound policy denied" }
          : { allowed: true };
      },
    },
    "../utils/logger": { logger: { warn: noop, error: noop } },
    "../middleware/rateLimit": { getApiLimiter: middleware },
    "../middleware/automation-token-auth": {
      allowAutomationToken: middleware,
      requireAutomationImportScan: middleware,
    },
    "../services/audit": { writeAudit: noop },
    "../services/automationTokens": { integrationAuthAuditMetadata: () => ({}) },
    "../services/integrationScans": { persistScan: () => ({ scanId: "fixture-scan" }) },
    "../utils/errorReference": {
      generateErrorReference: () => "local-fixture",
      formatIntegrationError: (_provider, error) => error.message,
    },
    "../services/importFilterRules": {
      validateFilterRules: noop,
      applyFilterRules: (_rules, items) => ({ items, matchedCount: items.length, excludedCount: 0 }),
    },
    "../services/vaultAuth": {
      parseVaultAuthFromBody: () => ({ credentials: { token: "fixture-token" } }),
      scrubVaultCredentialBody: noop,
      isVaultAuthError: () => false,
    },
    "../services/vaultIntegration": {
      scanVault: scanner("vault/scan"),
      async listMounts() {
        calls.provider.push("vault/mounts");
        return [];
      },
    },
    "../services/gitlabIntegration": { scanGitLab: scanner("gitlab/scan") },
    "../services/githubIntegration": {
      resolveGitHubApiBase: (url) => new URL(url),
      scanGitHub: scanner("github/scan"),
    },
    "../services/azureIntegration": { scanAzure: scanner("azure/scan") },
    "../services/azureClientCredentials": {
      async resolveAzureScanAuth() { return { token: "fixture-token" }; },
      scrubAzureSecretsFromBody: noop,
    },
    "../services/azureScanUserMessages": { azureKeyVaultUserMessage: noop },
  };

  const module = new Module(routeFile);
  // Load the real route definitions. Unused dependencies are inert and no
  // dependency can open a connection during these configuration tests.
  module.require = (id) => mocks[id] ?? {};
  module._compile(fs.readFileSync(routeFile, "utf8"), routeFile);

  async function request(endpoint, field, host) {
    const handler = routes.get("/api/v1/integrations/" + endpoint);
    assert.ok(handler, endpoint);
    const response = {
      statusCode: 200,
      set() {},
      status(code) { this.statusCode = code; return this; },
      json(body) { this.body = body; return this; },
    };
    await handler({ body: { [field]: "https://" + host, token: "fixture-token" } }, response);
    return response;
  }
  return { calls, request };
}

function configure(t, setting, value) {
  const previous = process.env[setting];
  process.env[setting] = value;
  t.after(() => {
    if (previous === undefined) delete process.env[setting];
    else process.env[setting] = previous;
  });
}

const endpoints = [
  ["vault/scan", "address", "VAULT_ADDRESS_ALLOWLIST", "fetch"],
  ["vault/mounts", "address", "VAULT_ADDRESS_ALLOWLIST", "fetch"],
  ["gitlab/scan", "baseUrl", "GITLAB_ADDRESS_ALLOWLIST", "axios"],
  ["github/scan", "baseUrl", "GITHUB_ADDRESS_ALLOWLIST", "axios"],
  ["azure/scan", "vaultUrl", "AZURE_VAULT_ADDRESS_ALLOWLIST", "axios"],
];

for (const [endpoint, field, setting, proxyMode] of endpoints) {
  test(endpoint + " rejects an unlisted host and identifies the configured setting", async (t) => {
    configure(t, setting, MATCHING_HOST);
    const { calls, request } = setupRoute();
    const response = await request(endpoint, field, OTHER_HOST);
    assert.equal(response.statusCode, 400);
    assert.equal(response.body.code, ALLOWLIST_DENIED);
    assert.equal(response.body.setting, setting);
    assert.equal(response.body.error, "Integration host is not listed in " + setting + ".");
    assert.deepEqual(calls, { provider: [], outbound: [], destination: [] });
  });

  test(endpoint + " calls the provider for a configured hostname after checking the destination", async (t) => {
    configure(t, setting, " alternate.example.test, CONFIGURED.EXAMPLE.TEST ");
    const { calls, request } = setupRoute();
    const response = await request(endpoint, field, MATCHING_HOST);
    assert.equal(response.statusCode, 200, JSON.stringify(response.body));
    assert.deepEqual(calls.provider, [endpoint]);
    assert.deepEqual(calls.outbound, [proxyMode]);
    assert.equal(new URL(calls.destination[0]).hostname, MATCHING_HOST);
  });

  test(endpoint + " uses the separate outbound policy when the setting is blank", async (t) => {
    configure(t, setting, "");
    const { calls, request } = setupRoute({ denied: true });
    const response = await request(endpoint, field, OTHER_HOST);
    assert.equal(response.statusCode, 403);
    assert.equal(response.body.code, OUTBOUND_POLICY_DENIED);
    assert.equal(response.body.setting, undefined);
    assert.deepEqual(calls.outbound, [proxyMode]);
    assert.deepEqual(calls.provider, []);
  });
}
