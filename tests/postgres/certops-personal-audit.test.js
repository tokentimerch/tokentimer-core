"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { createRequire } = require("node:module");
const { after, before, describe, it } = require("node:test");
const supertest = require("supertest");

Object.assign(process.env, { TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" });
const { createViewerWorkspace, pool } = require("./fixtures/certops-viewer-workspace");
const express = createRequire(require.resolve("../../apps/api/package.json"))("express");

describe("Personal and workspace audit visibility", () => {
  const workspaceId = randomUUID();
  const agentActions = [
    "CERTOPS_API_TOKEN_CREATED", "CERTOPS_API_TOKEN_REVOKED",
    "CERTOPS_AGENT_BOOTSTRAP_TOKEN_CREATED", "CERTOPS_AGENT_BOOTSTRAP_TOKEN_REVOKED",
  ];
  let world;
  function read(path, query = {}, systemAdmin = false) {
    const app = express();
    app.use((req, _res, next) => {
      req.user = { id: world.manager, is_admin: systemAdmin };
      req.isAuthenticated = () => true;
      next();
    });
    app.use(require("../../apps/api/routes/usage"), require("../../apps/api/routes/workspaces"));
    return supertest(app).get(path).query(query);
  }
  const personal = (query, systemAdmin) => read("/api/audit-events", query, systemAdmin).expect(200);
  const download = (query, systemAdmin) => read("/api/account/export-audit", query, systemAdmin).expect(200);
  const setRole = (role) => pool.query(
    "UPDATE workspace_memberships SET role=$1 WHERE workspace_id=$2 AND user_id=$3",
    [role, workspaceId, world.manager],
  );
  before(async () => {
    // This user continues to manage their original workspace throughout.
    world = await createViewerWorkspace();
    await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'Other', $2)", [workspaceId, world.owner]);
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'workspace_manager')",
      [workspaceId, world.manager]);
    let order = 0;
    const record = (action, metadata, workspace = workspaceId, subject = world.manager) => pool.query(
      `INSERT INTO audit_events(workspace_id, actor_user_id, subject_user_id, action, metadata, occurred_at)
       VALUES ($1, $2, $3, $4, $5, NOW() + $6 * INTERVAL '1 second')`,
      [workspace, world.owner, subject, action, JSON.stringify(metadata), ++order],
    );
    await record("LOGIN_SUCCESS", { personal: "account-only" }, null);
    await record("OPERATOR_READ_ACTIVITY", { tool: "tt_list_tokens" });
    await record("CERTOPS_CERTIFICATE_ISSUED", { agentId: "allowed-agent" }, world.workspaceId);
    await record("CERTOPS_CERTIFICATE_ISSUED", { agentId: "other-subject" }, world.workspaceId, world.owner);
    await record("certops.issuer.key_confirmed", { workspaceId, caConfig: "private-ca", template: "WebServer" }, null);
    for (const action of agentActions) {
      const fields = action.startsWith("CERTOPS_API_")
        ? { api_token_id: randomUUID(), scopes: ["private-scope"] }
        : { bootstrap_token_id: randomUUID() };
      await record(action, { ...fields, name: "private-machine", token_prefix: "private-prefix", status: "active" });
    }
  });
  after(() => pool.end());

  it("keeps full detail for current managers and administrators", async () => {
    for (const role of ["workspace_manager", "admin"]) {
      await setRole(role);
      const { body } = await personal({ query: "private-machine" });
      assert.equal(body.length, 4);
      assert.ok(body.every((row) => row.metadata.token_prefix === "private-prefix"));
      const { body: result } = await download({ query: "private-ca" });
      assert.equal(result.exportInfo.count, 1);
      assert.equal(result.events[0].metadata.caConfig, "private-ca");
    }
  });

  it("shows the same public facts after demotion in both feeds and both export formats", async () => {
    await setRole("viewer");
    const rows = (await personal()).body;
    const workspace = (await read("/api/v1/audit", { workspace_id: workspaceId }).expect(200)).body.items;
    const exported = (await download()).body;
    assert.equal(exported.exportInfo.count, rows.length);
    for (const action of agentActions) {
      const idKey = action.startsWith("CERTOPS_API_") ? "api_token_id" : "bootstrap_token_id";
      const original = (await personal({ action }, true)).body[0].metadata;
      assert.equal(original.name, "private-machine");
      for (const feed of [rows, workspace, exported.events]) {
        const entry = feed.find((item) => item.action === action);
        assert.deepEqual(entry.metadata, { [idKey]: original[idKey], status: "active", topologyRedacted: true });
      }
    }
    assert.deepEqual(rows.find((row) => row.action === "CERTOPS_ISSUER_KEY_CONFIRMED").metadata,
      { workspaceId, template: "WebServer", topologyRedacted: true });
    const csv = (await download({ format: "csv" })).text;
    assert.doesNotMatch(csv, /private-|other-subject/);
    assert.match(csv, /topologyRedacted/);
    assert.match(csv, /allowed-agent/);
    assert.match(csv, /account-only/);
    assert.match(csv, /tt_list_tokens/);
    await read("/api/account/export-audit", { scope: "workspace", workspace_id: workspaceId }).expect(403);
  });

  it("applies current access before matching, counting and paging", async () => {
    await setRole("viewer");
    assert.deepEqual((await personal({ query: "private-" })).body, []);
    assert.equal((await download({ query: "private-" })).body.exportInfo.count, 0);
    assert.equal((await personal({ query: "allowed-agent" })).body.length, 1);
    assert.equal((await personal({ query: "CERTOPS_API_TOKEN", limit: 1, offset: 1 })).body[0].action,
      "CERTOPS_API_TOKEN_CREATED");
    assert.equal((await personal({ action: "certops.issuer.key_confirmed" })).body.length, 1);
    await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", [workspaceId, world.manager]);
    const rows = (await personal({ query: "CERTOPS", limit: 1 })).body;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].metadata.agentId, "allowed-agent");
    assert.equal((await download({ query: "CERTOPS" })).body.exportInfo.count, 1);
    assert.equal((await personal({ query: "account-only" })).body.length, 1);
  });

  it("keeps only public facts in personal audit after the workspace is deleted", async () => {
    const deletedWorkspaceId = randomUUID();
    const action = "CERTOPS_ISSUER_PREFLIGHT_DISPATCHED";
    const metadata = { caConfig: "test-private-ca-for-deleted-workspace", template: "WebServer" };
    await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'Archived audit fixture', $2)",
      [deletedWorkspaceId, world.owner]);
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'viewer')",
      [deletedWorkspaceId, world.manager]);
    const { rows: [event] } = await pool.query(
      `INSERT INTO audit_events(workspace_id, actor_user_id, subject_user_id, action, metadata)
       VALUES ($1, $2, $3, $4, $5) RETURNING id`,
      [deletedWorkspaceId, world.owner, world.manager, action, JSON.stringify(metadata)],
    );
    await pool.query("DELETE FROM workspaces WHERE id=$1", [deletedWorkspaceId]);

    const expected = { template: "WebServer", topologyRedacted: true };
    const { body: [listed] } = await personal({ action });
    assert.equal(listed.id, event.id);
    assert.deepEqual(listed.metadata, expected);
    assert.deepEqual((await download({ action, format: "json" })).body.events[0].metadata, expected);
    const csv = (await download({ action, format: "csv" })).text;
    assert.ok(csv.includes(action));
    assert.ok(csv.includes("topologyRedacted"));
    assert.ok(!csv.includes(metadata.caConfig));
    assert.deepEqual((await personal({ action, query: metadata.caConfig })).body, []);
    assert.equal((await download({ action, query: metadata.caConfig, format: "json" })).body.exportInfo.count, 0);
    assert.equal((await download({ action, query: metadata.caConfig, format: "csv" })).text.trim().split("\n").length, 1);

    assert.deepEqual((await personal({ action, query: metadata.caConfig }, true)).body[0].metadata, metadata);
    assert.deepEqual((await download({ action, query: metadata.caConfig, format: "json" }, true)).body.events[0].metadata, metadata);
    const { rows: [stored] } = await pool.query("SELECT workspace_id, metadata FROM audit_events WHERE id=$1", [event.id]);
    assert.equal(stored.workspace_id, null);
    assert.deepEqual(stored.metadata, metadata);
  });

  it("applies current workspace membership to dotted enrollment audit actions", async () => {
    const actions = ["certops.enrollment.installation_retry_requested", "certops.enrollment.recovery_requested"];
    const metadata = { agentId: "test-private-enrollment-agent", attempt: 2 };
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'admin')",
      [workspaceId, world.manager]);
    for (const action of actions) {
      await pool.query(
        `INSERT INTO audit_events(workspace_id, actor_user_id, subject_user_id, action, metadata)
         VALUES ($1, $2, $2, $3, $4)`,
        [workspaceId, world.manager, action, JSON.stringify(metadata)],
      );
      const { body: [event] } = await personal({ action, query: metadata.agentId });
      assert.equal(event.action, action);
      assert.deepEqual(event.metadata, metadata);
    }

    await setRole("viewer");
    for (const action of actions) {
      const { body: [event] } = await personal({ action });
      assert.equal(event.action, action);
      assert.deepEqual(event.metadata, { attempt: 2, topologyRedacted: true });
      assert.deepEqual((await personal({ action, query: metadata.agentId })).body, []);
      assert.equal((await download({ action, query: metadata.agentId, format: "json" })).body.exportInfo.count, 0);
      assert.equal((await download({ action, query: metadata.agentId, format: "csv" })).text.trim().split("\n").length, 1);
    }

    await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", [workspaceId, world.manager]);
    for (const action of actions) {
      assert.deepEqual((await personal({ action })).body, []);
      assert.equal((await download({ action, format: "json" })).body.exportInfo.count, 0);
      assert.equal((await download({ action, format: "csv" })).text.trim().split("\n").length, 1);
      assert.deepEqual((await personal({ action, query: metadata.agentId }, true)).body[0].metadata, metadata);
    }
    assert.equal((await personal({ query: "account-only" })).body.length, 1);
  });
});
