"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const Module = require("node:module");

const file = path.resolve(__dirname, "../../apps/api/routes/usage.js");

function loadHandlers() {
  const handlers = {};
  const routeModule = { exports: {} };
  const actual = Module.createRequire(file);
  const mocks = {
    express: {
      Router: () => ({
        get(route, ...callbacks) {
          handlers[route] = callbacks.at(-1);
        },
        post() {},
      }),
    },
    "../db/database": {
      pool: {
        async query() {
          throw new Error("no database in this unit test");
        },
      },
    },
    "../utils/logger": { logger: { error() {}, warn() {}, info() {} } },
    "../middleware/auth": {},
    "../middleware/rateLimit": { getApiLimiter() {} },
    "../services/rbac": {},
    "../config/constants": {},
    "../services/planLimits": {},
    "../services/alertQueue": {},
    "../db/models/User": { findById: async () => null },
    "../db/models/Token": {},
    "../src/shared/contactGroups": {},
  };
  vm.runInThisContext(Module.wrap(fs.readFileSync(file, "utf8")), {
    filename: file,
  })(
    routeModule.exports,
    (name) => (Object.hasOwn(mocks, name) ? mocks[name] : actual(name)),
    routeModule,
    file,
    path.dirname(file),
  );
  return handlers;
}

function fakeResponse() {
  const res = {
    statusCode: 200,
    body: undefined,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(value) {
      this.body = value;
      return this;
    },
    setHeader() {},
    send(value) {
      this.body = value;
      return this;
    },
  };
  return res;
}

async function call(handler, query) {
  const res = fakeResponse();
  await handler(
    { user: { id: 1, is_admin: true }, query, headers: {} },
    res,
  );
  return res;
}

const refusal = {
  error: "workspace_id is required when scope is workspace",
  code: "WORKSPACE_ID_REQUIRED",
};

test("account export refuses scope=workspace without workspace_id", async () => {
  const handler = loadHandlers()["/api/account/export"];
  assert.ok(handler);
  const res = await call(handler, { scope: "workspace" });
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.body, refusal);
});

test("audit export refuses scope=workspace without workspace_id", async () => {
  const handler = loadHandlers()["/api/account/export-audit"];
  assert.ok(handler);
  const res = await call(handler, { scope: "workspace", format: "json" });
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.body, refusal);
});

test("other scopes are not refused by the workspace check", async () => {
  const handlers = loadHandlers();
  for (const scope of ["", "user", "organization"]) {
    const exportRes = await call(handlers["/api/account/export"], { scope });
    assert.notDeepEqual(exportRes.body, refusal, `export scope ${scope}`);
    const auditRes = await call(handlers["/api/account/export-audit"], {
      scope,
      format: "json",
    });
    assert.notDeepEqual(auditRes.body, refusal, `audit scope ${scope}`);
  }
});
