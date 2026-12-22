"use strict";

const { describe, it, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");

const root = path.resolve(__dirname, "../..");
const contract = require("../../apps/api/services/readiness/contract");
const readiness = require("../../apps/api/services/readiness");
const { channelCheck } = require("../../apps/api/services/readiness/providers")._test;
const webhookIds = require("../../apps/api/src/shared/webhookDestinations");
const { AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST } = require("../../apps/api/services/certops/inventory");
const { isAgentDeployableKeyMode } = require("../../apps/api/services/certops/jobs");
const schema = require("../../packages/contracts/api/capability-readiness.schema.json");

const ajv = new Ajv({ allErrors: true, allowUnionTypes: true });
addFormats(ajv);
const validate = ajv.compile(schema);
const assertContract = (body) => assert.ok(validate(body), JSON.stringify(validate.errors));

const NOW = Date.parse("2030-01-31T00:00:00.000Z");
const ago = (days) => new Date(NOW - days * 86400000);
const CODES = {
  ready: "channel_verified",
  unverified: "channel_untested",
  expired: "channel_untested",
  notConfigured: "no_alert_channel",
};
const state = (check) => contract.deriveCheck({ codes: CODES, ...check }, NOW).state;
const manager = { workspaceRole: "workspace_manager", isSystemAdmin: false };

describe("readiness derivation", () => {
  it("never calls an untested configuration ready", () => {
    assert.equal(state({}), "not_verified");
    assert.equal(state({ executedAt: ago(0) }), "not_verified");
  });

  it("is ready only while an end-to-end result is recent", () => {
    assert.equal(state({ verifiedAt: ago(1), expiresAt: ago(-1) }), "ready");
    assert.equal(state({ verifiedAt: ago(40), expiresAt: ago(10) }), "not_verified");
    assert.equal(state({ verifiedAt: ago(1), expiresAt: new Date(NOW) }), "not_verified");
  });

  it("puts a known problem above old proof, and an unconfirmed result above both", () => {
    const proof = { verifiedAt: ago(1), expiresAt: ago(-1) };
    const problem = { code: "channel_failed", at: ago(0) };
    const uncertain = { code: "channel_uncertain", at: ago(0) };
    assert.equal(state({ ...proof, problem }), "needs_attention");
    const derived = contract.deriveCheck({ codes: CODES, ...proof, problem, uncertain }, NOW);
    assert.equal(derived.reasonCode, "channel_uncertain");
  });

  it("proposes a check, never a repeat, when a result is unconfirmed", () => {
    for (const [code, reason] of contract._test.reasons) {
      if (code.endsWith("_uncertain")) {
        assert.equal(reason.action.kind, contract.ACTION_KINDS.VERIFY, code);
        assert.doesNotMatch(reason.action.label, /retry|again|resend/i, code);
      }
    }
  });

  it("gives every state other than ready a next action", () => {
    for (const [code, reason] of contract._test.reasons) {
      assert.equal(reason.action === null, code.endsWith("_verified"), code);
    }
  });

  it("states who can act when the viewer cannot", () => {
    const present = (viewer) =>
      contract.presentCapability({
        definition: { id: "x", title: "X" },
        checks: [{ codes: CODES, problem: { code: "channel_provider_missing" } }],
        viewer,
        now: NOW,
      }).action;
    assert.deepEqual(
      [present(manager).allowed, present(manager).requiredRole],
      [false, "system_admin"],
    );
    assert.equal(present({ workspaceRole: "viewer", isSystemAdmin: true }).allowed, true);
  });
});

describe("alert channel evidence", () => {
  const base = { id: "webhooks", name: "Ops hook", providerReady: true };
  const result = (input) => {
    const { state: value, reasonCode } = contract.deriveCheck(channelCheck({ ...base, ...input }), NOW);
    return [value, reasonCode];
  };
  const test = (outcome, days) => ({ outcome, tested_at: ago(days) });

  it("follows the newest result, whether a delivery or a test", () => {
    assert.deepEqual(result({}), ["not_verified", "channel_untested"]);
    assert.deepEqual(result({ test: test("accepted", 1) }), ["ready", "channel_verified"]);
    assert.deepEqual(result({ delivery: { success: ago(3), failed: ago(2) } }), ["needs_attention", "channel_failed"]);
    // Provoked, then fixed.
    assert.deepEqual(
      result({ delivery: { success: ago(3), failed: ago(2) }, test: test("accepted", 1) }),
      ["ready", "channel_verified"],
    );
    assert.deepEqual(result({ delivery: { success: ago(3) }, test: test("uncertain", 1) }), ["needs_attention", "channel_uncertain"]);
    assert.deepEqual(result({ delivery: { success: ago(1) }, test: test("uncertain", 2) }), ["ready", "channel_verified"]);
    assert.deepEqual(result({ test: test("accepted", 31) }), ["not_verified", "channel_untested"]);
  });

  it("sends an untested email channel to the page that can test it", () => {
    const email = { id: "email", name: "Email" };
    assert.deepEqual(result(email), ["not_verified", "email_untested"]);
    assert.deepEqual(result({ ...email, test: test("failed", 1) }), ["needs_attention", "email_test_failed"]);
    assert.deepEqual(result({ ...email, delivery: { failed: ago(1) } }), ["needs_attention", "channel_failed"]);
    assert.deepEqual(result({ ...email, test: test("accepted", 1) }), ["ready", "channel_verified"]);
    for (const code of ["email_untested", "email_test_failed"]) {
      const { action } = contract._test.reasons.get(code);
      assert.deepEqual([action.page, action.role], ["system_settings", "system_admin"]);
    }
  });

  it("lets an edition reword a known reason, and only a known one", () => {
    const { reasons } = contract._test;
    const original = reasons.get("email_untested");
    const reworded = { summary: "Email is proven by the first delivered alert." };
    try {
      assert.throws(() => contract.registerReadinessReason("email_untested", reworded), /already registered/);
      assert.throws(() => contract.registerReadinessReason("no_such_reason", reworded, { replace: true }), /not registered/);
      contract.registerReadinessReason("email_untested", reworded, { replace: true });
      assert.deepEqual(reasons.get("email_untested"), { ...reworded, action: null });
    } finally {
      reasons.set("email_untested", original);
    }
  });

  it("does not trust earlier proof once the provider is gone", () => {
    assert.deepEqual(result({ providerReady: false, test: test("accepted", 1) }), ["needs_attention", "channel_provider_missing"]);
  });
});

describe("readiness report", () => {
  const { capabilities } = readiness._test;
  const added = [];
  afterEach(() => added.splice(0).forEach((id) => capabilities.delete(id)));
  // Every built-in source fails here, which is also the partial-failure case.
  const db = { query: async () => { throw new Error("synthetic outage"); } };
  const capability = (id, facts) => ({ id, supported: true, entitled: true, configured: true, ...facts });

  it("never reads auto-sync tables in an edition without auto-sync", async () => {
    const queries = [];
    const recording = { query: async (sql) => { queries.push(String(sql)); return { rows: [] }; } };
    const autosync = (facts) => ["autosync.github", "autosync.gitlab"].map((id) => capability(id, facts));
    const run = (editionCapabilities) =>
      readiness.fetchCapabilityReadiness({ db: recording, workspaceId: "w", viewer: manager, now: NOW, editionCapabilities });
    await run(autosync({ supported: false, entitled: false }));
    assert.equal(queries.some((sql) => sql.includes("auto_sync")), false);
    await run(autosync({ entitled: false }));
    assert.ok(queries.some((sql) => sql.includes("auto_sync_configs")), "past auto-sync imports still count as such");
  });

  it("keeps answering, and follows the schema, when sources cannot be read", async () => {
    const report = await readiness.fetchCapabilityReadiness({ db, workspaceId: "w", viewer: manager, now: NOW });
    assertContract(report);
    assert.equal(report.isComplete, false);
    assert.equal(report.coverage, null);
    assert.deepEqual(
      report.capabilities.map((item) => item.id),
      ["asset_import", "auto_sync", "agents", "issuers", "renewals", "alert_channels"],
    );
    for (const item of report.capabilities) {
      assert.deepEqual([item.state, item.reason.code], ["not_verified", "check_unavailable"]);
    }
    assert.doesNotMatch(JSON.stringify(report), /synthetic outage/);
  });

  it("separates what the edition does not offer from the four states", async () => {
    const report = await readiness.fetchCapabilityReadiness({
      db,
      workspaceId: "w",
      viewer: manager,
      now: NOW,
      editionCapabilities: [
        capability("autosync.github", { supported: false }),
        capability("autosync.gitlab", { supported: false }),
        capability("certops.core", { configured: false }),
        capability("alerts.contact_groups", { entitled: false }),
        capability("assets.file_import", { supported: "unknown" }),
      ],
    });
    assertContract(report);
    const reasonOf = (id) => {
      const item = report.capabilities.find((entry) => entry.id === id);
      return item.availability.available ? item.state : item.availability.reason.code;
    };
    assert.equal(reasonOf("auto_sync"), "not_in_edition");
    assert.equal(reasonOf("agents"), "disabled_on_deployment");
    assert.equal(reasonOf("alert_channels"), "not_entitled");
    assert.equal(reasonOf("asset_import"), "not_verified");
    assert.equal(report.coverage, null);
  });

  it("accepts a new capability without changing the contract", async () => {
    contract.registerReadinessReason("example_endpoint_down", {
      summary: "An endpoint did not answer.",
      action: { kind: "review", label: "Review the endpoint", page: "certificates" },
    });
    readiness.registerReadinessCapability({ id: "example_endpoints", title: "Example endpoints", requires: [] }, async () => ({
      checks: [{ name: "crl", codes: CODES, executedAt: ago(0), problem: { code: "example_endpoint_down", at: ago(0) } }],
    }));
    added.push("example_endpoints");
    const report = await readiness.fetchCapabilityReadiness({ db, workspaceId: "w", viewer: manager, now: NOW });
    contract._test.reasons.delete("example_endpoint_down");
    assertContract(report);
    const item = report.capabilities.at(-1);
    assert.deepEqual([item.id, item.state, item.reason.code], ["example_endpoints", "needs_attention", "example_endpoint_down"]);
    assert.throws(() => readiness.registerReadinessCapability({ id: "agents", title: "Agents", requires: [] }, async () => ({})), /already registered/);
    assert.throws(() => contract.registerReadinessReason("agent_offline", { summary: "x" }), /already registered/);
  });
});

describe("rules kept in two places", () => {
  it("documents in OpenAPI exactly the properties of the schema", () => {
    const apiRequire = createRequire(require.resolve("../../apps/api/package.json"));
    const yaml = createRequire(apiRequire.resolve("swagger-jsdoc"))("yaml");
    const { components } = yaml.parse(
      fs.readFileSync(path.join(root, "packages/contracts/openapi/openapi.yaml"), "utf8"),
    );
    const same = (documented, source, name) => {
      assert.deepEqual(documented.required, source.required, name);
      assert.deepEqual(Object.keys(documented.properties || {}), Object.keys(source.properties || {}), name);
      assert.deepEqual(documented.enum, source.enum, name);
    };
    same(components.schemas.CapabilityReadiness, schema, "root");
    for (const [name, definition] of Object.entries(schema.definitions)) {
      same(components.schemas[`CapabilityReadiness_${name}`], definition, name);
    }
  });

  it("identifies a webhook exactly as the delivery worker does", async () => {
    const worker = await import("../../apps/worker/src/shared/webhookDestinations.js");
    const events = "https://events.pagerduty.com/v2/enqueue";
    for (const webhook of [
      { url: " https://hooks.example.test/a ", kind: "generic" },
      { url: "https://hooks.slack.com/services/T/B/x", kind: "slack" },
      { url: events, kind: "pagerduty", routingKey: "synthetic" },
      { url: events, kind: "generic", routingKey: "synthetic" },
      { url: events },
      {},
    ]) {
      assert.equal(webhookIds.webhookDestinationId("w1", webhook), worker.webhookDestinationId("w1", webhook), JSON.stringify(webhook));
    }
  });

  it("lists the same agent-deployable key modes in SQL and in the scheduler", () => {
    const listed = [...AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST.matchAll(/'([^']+)'/g)].map((match) => match[1]);
    assert.equal(listed.length, 3);
    for (const mode of ["agent-local", "proxy-agent-local", "os-store-managed", "cert-manager-managed", "appliance-managed", "hsm-managed", "vault-managed", "external-unknown"]) {
      assert.equal(listed.includes(mode), isAgentDeployableKeyMode(mode), mode);
    }
  });
});
