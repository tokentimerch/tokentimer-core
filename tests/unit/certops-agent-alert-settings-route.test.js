"use strict";

const { describe, it, before, after, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const { pool } = require(
  path.resolve(__dirname, "../../apps/api/db/database.js"),
);
const certOpsRouter = require(
  path.resolve(__dirname, "../../apps/api/routes/certops.js"),
);

const WORKSPACE_A = "11111111-1111-4111-8111-111111111111";
const AGENT_ROW_ID = "22222222-2222-4222-8222-222222222222";

function createMemoryDb() {
  const agentRows = [
    {
      id: AGENT_ROW_ID,
      workspace_id: WORKSPACE_A,
      agent_id: "agent-host-1",
      name: "edge agent",
      hostname: "edge-1.internal",
      platform: "linux",
      agent_version: "1.2.3",
      protocol_version: "1.0.0",
      credential_prefix: "ttagent_0123456789abcdef",
      credential_hash: "a".repeat(64),
      status: "active",
      last_seen_at: new Date("2026-07-01T12:00:00.000Z"),
      clock_offset_ms: 25,
      created_at: new Date("2026-06-01T00:00:00.000Z"),
      retired_at: null,
      retired_by_user_id: null,
      retire_reason: null,
      downtime_alerts_enabled: true,
      contact_group_id: null,
      updated_at: new Date("2026-06-01T00:00:00.000Z"),
    },
  ];
  const auditEvents = [];
  const workspaceSettings = {
    contact_groups: [{ id: "g1", email_contact_ids: ["c1"] }, { id: "g2" }],
  };
  const agentContactGroups = [];

  const db = {
    agentRows,
    auditEvents,
    agentContactGroups,
    async query(sql, params = []) {
      const normalized = String(sql).replace(/\s+/g, " ").trim();

      if (["BEGIN", "COMMIT", "ROLLBACK"].includes(normalized)) {
        return { rows: [] };
      }

      if (normalized.includes("INSERT INTO audit_events")) {
        auditEvents.push({
          actorUserId: params[0],
          action: params[2],
          targetType: params[3],
          metadata: params[6],
          workspaceId: params[7],
        });
        return { rows: [] };
      }

      if (normalized.includes("SELECT contact_groups FROM workspace_settings")) {
        return {
          rows: [{ contact_groups: workspaceSettings.contact_groups }],
          rowCount: 1,
        };
      }

      if (
        normalized.includes("FROM workspace_settings") &&
        normalized.includes("jsonb_array_elements")
      ) {
        const [, contactGroupId] = params;
        const found = workspaceSettings.contact_groups.some(
          (g) => g.id === contactGroupId,
        );
        const rows = found ? [{ x: 1 }] : [];
        return { rows, rowCount: rows.length };
      }

      if (normalized.startsWith("DELETE FROM certops_agent_contact_groups")) {
        const [agentId, workspaceId] = params;
        for (let i = agentContactGroups.length - 1; i >= 0; i -= 1) {
          if (
            agentContactGroups[i].agent_id === agentId &&
            agentContactGroups[i].workspace_id === workspaceId
          ) {
            agentContactGroups.splice(i, 1);
          }
        }
        return { rows: [] };
      }

      if (normalized.startsWith("INSERT INTO certops_agent_contact_groups")) {
        const [agentId, workspaceId, ids] = params;
        for (const id of ids || []) {
          agentContactGroups.push({
            agent_id: agentId,
            workspace_id: workspaceId,
            contact_group_id: id,
          });
        }
        return { rows: [] };
      }

      if (normalized.includes("FROM certops_agent_contact_groups")) {
        const workspaceId = params[0];
        const agentIds = Array.isArray(params[1]) ? params[1] : [params[1]];
        const idSet = new Set(agentIds.map((id) => String(id)));
        // loadAssignedGroupIds uses (agent_id, workspace_id)
        if (
          normalized.includes("WHERE agent_id = $1 AND workspace_id = $2")
        ) {
          const rows = agentContactGroups
            .filter(
              (row) =>
                row.agent_id === params[0] &&
                row.workspace_id === params[1],
            )
            .map((row) => ({ contact_group_id: row.contact_group_id }));
          return { rows };
        }
        const rows = agentContactGroups
          .filter(
            (row) =>
              row.workspace_id === workspaceId &&
              idSet.has(String(row.agent_id)),
          )
          .map((row) => ({
            agent_id: row.agent_id,
            contact_group_id: row.contact_group_id,
          }));
        return { rows };
      }

      if (
        normalized.includes("FROM certops_agents") &&
        normalized.includes("WHERE workspace_id = $1") &&
        normalized.includes("AND id = $2") &&
        !normalized.startsWith("UPDATE")
      ) {
        return {
          rows: agentRows.filter(
            (row) => row.workspace_id === params[0] && row.id === params[1],
          ),
        };
      }

      if (normalized.startsWith("UPDATE certops_agents")) {
        if (
          normalized.includes("SET contact_group_id = $1") &&
          normalized.includes("WHERE id = $2")
        ) {
          const [canonical, assetId, workspaceId] = params;
          const row = agentRows.find(
            (item) => item.id === assetId && item.workspace_id === workspaceId,
          );
          if (!row) return { rows: [] };
          row.contact_group_id = canonical;
          return { rows: [row] };
        }

        const row = agentRows.find(
          (item) => item.workspace_id === params[0] && item.id === params[1],
        );
        if (!row) return { rows: [] };
        let idx = 2;
        if (normalized.includes("downtime_alerts_enabled = $")) {
          row.downtime_alerts_enabled = params[idx];
          idx += 1;
        }
        if (normalized.includes("contact_group_id = $")) {
          row.contact_group_id = params[idx];
          idx += 1;
        }
        row.updated_at = new Date("2026-07-02T00:00:00.000Z");
        return { rows: [row] };
      }

      throw new Error(`Unexpected query: ${normalized}`);
    },
    release() {},
  };
  return db;
}

function responseRecorder() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

function findRouteHandler(method, routePath) {
  const layer = certOpsRouter.stack.find(
    (item) =>
      item.route &&
      item.route.path === routePath &&
      item.route.methods[method],
  );
  assert.ok(layer, `${method.toUpperCase()} ${routePath} route not registered`);
  const stack = layer.route.stack;
  return stack[stack.length - 1].handle;
}

async function invokeRoute(
  method,
  routePath,
  { body = {}, params = {}, query = {} } = {},
) {
  const handler = findRouteHandler(method, routePath);
  const req = {
    workspace: { id: WORKSPACE_A },
    user: { id: 42 },
    authz: { workspaceRole: "workspace_manager" },
    body,
    params,
    query,
  };
  const res = responseRecorder();
  await handler(req, res);
  return res;
}

let db;

beforeEach(() => {
  db = createMemoryDb();
  pool.query = (...args) => db.query(...args);
  pool.connect = async () => db;
});

const alertSettingsPath =
  "/api/v1/workspaces/:id/certops/agents/:agentId/alert-settings";

describe("CertOps agent alert-settings route", () => {
  let previousPluralWrites;

  before(() => {
    previousPluralWrites = process.env.CONTACT_GROUP_PLURAL_WRITES;
    process.env.CONTACT_GROUP_PLURAL_WRITES = "true";
  });

  after(() => {
    if (previousPluralWrites === undefined) {
      delete process.env.CONTACT_GROUP_PLURAL_WRITES;
    } else {
      process.env.CONTACT_GROUP_PLURAL_WRITES = previousPluralWrites;
    }
  });

  it("updates downtimeAlertsEnabled and audits the change", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { downtimeAlertsEnabled: false },
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.agent.downtimeAlertsEnabled, false);
    assert.equal(db.agentRows[0].downtime_alerts_enabled, false);
    assert.equal(db.auditEvents.length, 1);
    assert.equal(
      db.auditEvents[0].action,
      "CERTOPS_AGENT_ALERT_SETTINGS_UPDATED",
    );
  });

  it("updates contactGroupId when it exists in the workspace", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupId: "g1" },
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.agent.contactGroupId, "g1");
    assert.deepEqual(res.body.agent.contactGroupIds, ["g1"]);
    assert.equal(db.agentRows[0].contact_group_id, "g1");
  });

  it("clears contactGroupId with null", async () => {
    db.agentRows[0].contact_group_id = "g1";
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupId: null },
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.agent.contactGroupId, null);
  });

  it("rejects a contactGroupId that does not exist in the workspace", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupId: "does-not-exist" },
    });

    assert.equal(res.statusCode, 400);
    assert.equal(res.body.code, "CERTOPS_AGENT_CONTACT_GROUP_INVALID");
    assert.equal(db.agentRows[0].contact_group_id, null);
  });

  it("returns 404 for an unknown agent", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: "99999999-9999-4999-8999-999999999999" },
      body: { downtimeAlertsEnabled: true },
    });

    assert.equal(res.statusCode, 404);
    assert.equal(res.body.code, "CERTOPS_AGENT_NOT_FOUND");
  });

  it("rejects an invalid agentId before touching the DB", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: "not-a-uuid" },
      body: { downtimeAlertsEnabled: true },
    });

    assert.equal(res.statusCode, 400);
    assert.equal(res.body.code, "CERTOPS_AGENT_INVALID");
  });

  it("rejects an empty body with neither field supplied", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: {},
    });

    assert.equal(res.statusCode, 400);
    assert.equal(res.body.code, "CERTOPS_AGENT_ALERT_SETTINGS_EMPTY");
  });

  it("rejects string, numeric, null, array, and object boolean lookalikes", async () => {
    for (const downtimeAlertsEnabled of [
      "false",
      "true",
      "yes",
      0,
      1,
      null,
      [],
      {},
    ]) {
      const res = await invokeRoute("patch", alertSettingsPath, {
        params: { agentId: AGENT_ROW_ID },
        body: { downtimeAlertsEnabled },
      });
      assert.equal(res.statusCode, 400);
      assert.equal(res.body.code, "CERTOPS_AGENT_ALERTS_ENABLED_INVALID");
      assert.equal(db.agentRows[0].downtime_alerts_enabled, true);
      assert.equal(db.auditEvents.length, 0);
    }
  });

  it("allows updating both fields together", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { downtimeAlertsEnabled: true, contactGroupId: "g1" },
    });

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.agent.downtimeAlertsEnabled, true);
    assert.equal(res.body.agent.contactGroupId, "g1");
    assert.deepEqual(res.body.agent.contactGroupIds, ["g1"]);
  });

  it("accepts contactGroupIds and returns them lex-sorted", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupIds: ["g2", "g1", "g1"] },
    });

    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body.agent.contactGroupIds, ["g1", "g2"]);
    assert.deepEqual(db.auditEvents.at(-1).metadata.contactGroupIds, ["g1", "g2"]);
    assert.equal(res.body.agent.contactGroupId, "g1");
    assert.equal(db.agentRows[0].contact_group_id, "g1");
  });

  it("lets contactGroupIds win when both fields are present", async () => {
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupId: "g1", contactGroupIds: ["g2"] },
    });

    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body.agent.contactGroupIds, ["g2"]);
    assert.equal(res.body.agent.contactGroupId, "g2");
  });

  it("clears membership with contactGroupIds: []", async () => {
    db.agentRows[0].contact_group_id = "g1";
    db.agentContactGroups.push({
      agent_id: AGENT_ROW_ID,
      workspace_id: WORKSPACE_A,
      contact_group_id: "g1",
    });
    const res = await invokeRoute("patch", alertSettingsPath, {
      params: { agentId: AGENT_ROW_ID },
      body: { contactGroupIds: [] },
    });

    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body.agent.contactGroupIds, []);
    assert.equal(res.body.agent.contactGroupId, null);
  });
});
