"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const Module = require("node:module");
const { test } = require("node:test");

const routePath = require.resolve("../../apps/api/routes/usage");
const userId = 7;
const workspaceId = "a1a11111-1111-4111-8111-111111111111";

function fixture() {
  const calls = { quota: 0, requeue: [], audit: [] };
  const noop = () => {};
  let handler;
  const router = {
    get() {},
    post(path, ...handlers) {
      if (path === "/api/alert-queue/requeue") handler = handlers.at(-1);
    },
  };
  const dependencies = {
    express: { Router: () => router },
    "../db/database": {
      pool: {
        async query() {
          calls.quota += 1;
          return { rows: [{ c: 0 }] };
        },
      },
    },
    "../utils/logger": { logger: { debug: noop, warn: noop } },
    "../services/certops/auditVisibility": {
      loadPersonalAuditRows: () => assert.fail("Requeue must not read personal audit history"),
    },
    "../services/audit": {
      async writeAudit(event) {
        calls.audit.push(event);
      },
    },
    "../middleware/auth": { requireAuth: noop },
    "../middleware/rateLimit": { getApiLimiter: () => noop },
    "../services/rbac": {
      loadWorkspace: noop,
      requireWorkspaceMembership: noop,
      requireWorkspaceManager: noop,
    },
    "../config/constants": { ALERT_LIMITS: {} },
    "../services/planLimits": {},
    "../services/alertQueue": {
      async requeueAlertsCore(scope) {
        calls.requeue.push(scope);
        return 2;
      },
    },
    "../db/models/User": {},
    "../db/models/Token": {},
    "../src/shared/contactGroups": {},
  };
  const routeModule = new Module(routePath);
  routeModule.require = (id) => {
    assert.ok(Object.hasOwn(dependencies, id), "Unexpected route dependency");
    return dependencies[id];
  };
  routeModule._compile(fs.readFileSync(routePath, "utf8"), routePath);
  assert.equal(typeof handler, "function");

  const response = {
    statusCode: 200,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
  return { handler, response, calls };
}

test("bulk requeue uses the authorized workspace for queue and audit writes", async () => {
  const { handler, response, calls } = fixture();
  await handler(
    {
      user: { id: userId },
      body: { workspace_id: workspaceId.toUpperCase() },
      workspace: { id: workspaceId },
    },
    response,
  );
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.body, { updated: 2 });
  assert.deepEqual(calls.requeue, [{ userId, workspaceId }]);
  assert.equal(calls.audit[0].targetId, workspaceId);
  assert.equal(calls.audit[0].workspaceId, workspaceId);
});

test("bulk requeue rejects inconsistent authorized context before any work", async () => {
  const { handler, response, calls } = fixture();
  await handler(
    {
      user: { id: userId },
      body: { workspace_id: workspaceId },
      workspace: { id: "b2b22222-2222-4222-8222-222222222222" },
    },
    response,
  );
  assert.equal(response.statusCode, 400);
  assert.equal(response.body.code, "INVALID_WORKSPACE_ID");
  assert.deepEqual(calls, { quota: 0, requeue: [], audit: [] });
});

test("bulk requeue without a workspace keeps the personal scope", async () => {
  const { handler, response, calls } = fixture();
  await handler({ user: { id: userId }, body: {} }, response);
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.body, { updated: 2 });
  assert.deepEqual(calls.requeue, [{ userId, workspaceId: null }]);
  assert.equal(calls.audit[0].targetType, "user");
  assert.equal(calls.audit[0].targetId, userId);
  assert.equal(calls.audit[0].workspaceId, null);
});
