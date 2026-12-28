"use strict";

process.env.NODE_ENV = "test";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createRequire } = require("node:module");
const request = require("supertest");
const { pool } = require("../../apps/api/db/database");
const alerts = require("../../apps/api/routes/alerts");
const express = createRequire(require.resolve("../../apps/api/package.json"))("express");

const workspaceId = "11111111-1111-4111-8111-111111111111";
const contact = "22222222-2222-4222-8222-222222222222";
const endpoint = `/api/v1/workspaces/${workspaceId}/alert-settings`;
const group = { id: "operations", name: "Operations", email_contact_ids: [contact] };

function fixture(t, { failRead = false } = {}) {
  const writes = [];
  t.mock.method(pool, "query", async (sql, params) => {
    if (sql.includes("FROM workspaces")) {
      return { rows: [{ id: workspaceId, plan: "oss", created_by: 1 }], rowCount: 1 };
    }
    if (sql.includes("FROM workspace_memberships")) {
      return { rows: [{ role: "admin" }], rowCount: 1 };
    }
    if (sql.includes("SELECT contact_groups, webhook_urls FROM workspace_settings")) {
      if (failRead) throw new Error("settings unavailable");
      return { rows: [{ contact_groups: [group], webhook_urls: [] }], rowCount: 1 };
    }
    if (sql.includes("FROM workspace_contacts")) {
      return { rows: [{ id: contact, first_name: "Example", last_name: "Member" }], rowCount: 1 };
    }
    if (["BEGIN", "COMMIT", "ROLLBACK"].includes(sql)) return {};
    if (/^\s*(INSERT|UPDATE|DELETE)\b/.test(sql)) {
      writes.push({ sql, params });
      return { rows: [], rowCount: 1 };
    }
    throw new Error(`Unexpected query: ${sql}`);
  });
  t.mock.method(pool, "connect", async () => ({ query: pool.query, release() {} }));
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    req.isAuthenticated = () => true;
    req.user = { id: 1, auth_method: "local", email_verified: true };
    next();
  });
  app.use(alerts);
  return { app, writes };
}

test("the audit describes saved contact groups and skips ignored empty groups", async (t) => {
  const { app, writes } = fixture(t);
  await request(app).put(endpoint).send({
    contact_groups: [group, { id: "ignored", name: "New empty group" }],
  }).expect(200);
  const update = writes.find(({ sql }) => sql.startsWith("UPDATE workspace_settings"));
  assert.deepEqual(JSON.parse(update.params[0]).map(({ id }) => id), ["operations"]);
  const audit = writes.find(({ sql }) => sql.startsWith("INSERT INTO audit_events"));
  assert.equal(audit.params[2], "WORKSPACE_ALERT_SETTINGS_UPDATED");
  assert.deepEqual(audit.params[6], { changed: ["contact_groups"] });
});

test("a blank name on an existing group makes the entire update fail before any write", async (t) => {
  const { app, writes } = fixture(t);
  const response = await request(app).put(endpoint).send({
    contact_groups: [{ ...group, name: " " }], email_alerts_enabled: false,
  }).expect(400);
  assert.equal(response.body.code, "VALIDATION_ERROR");
  assert.deepEqual(writes, []);
});

test("a settings read failure leaves group settings, links and audit intact", async (t) => {
  const { app, writes } = fixture(t, { failRead: true });
  const response = await request(app).put(endpoint).send({
    contact_groups: [], default_contact_group_id: null,
  }).expect(500);
  assert.equal(response.body.code, "INTERNAL_ERROR");
  assert.deepEqual(writes, []);
});

test("clearing the last recipient keeps the existing default and its group assignment", async (t) => {
  const { app, writes } = fixture(t);
  await request(app).put(endpoint).send({
    contact_groups: [{ id: group.id, name: group.name }],
    default_contact_group_id: group.id,
  }).expect(200);
  const update = writes.find(({ sql }) => sql.startsWith("UPDATE workspace_settings"));
  assert.equal(update.params[1], group.id);
  assert.deepEqual(JSON.parse(update.params[0]).map(({ id }) => id), [group.id]);
  const audit = writes.find(({ sql }) => sql.startsWith("INSERT INTO audit_events"));
  assert.match(audit.params[6].contact_groups_changes, /disabled email for Example Member/);
  const cleanup = writes.find(({ sql }) => sql.startsWith("DELETE FROM token_contact_groups"));
  assert.deepEqual(cleanup.params, [workspaceId, [group.id]]);
});
