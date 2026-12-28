"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const Module = require("node:module");
const path = require("node:path");
const { describe, it } = require("node:test");

const authPath = path.resolve(__dirname, "../../apps/api/routes/auth.js");
const noop = () => {};
const bcrypt = {
  compare: async (password) => password === "test-password",
  hash: async () => "fixture-hash",
};

function boundAuthRouter(calls, failure) {
  const mocks = {
    passport: { serializeUser: noop, deserializeUser: noop, use: noop },
    bcryptjs: bcrypt,
    bcrypt,
    otplib: { verify: async () => ({ valid: true }) },
    "../db/database": {
      pool: {
        async query(sql, params) {
          if (/^\s*UPDATE users\b/.test(sql)) {
            if (failure === "database") throw new Error("simulation");
            calls.push({ kind: "saved", sql, params });
          }
          return { rows: [], rowCount: 1 };
        },
      },
    },
    "../db/models/User": { findById: async () => ({ id: 71, password_hash: "fixture-hash" }) },
    "../middleware/auth": { requireAuth: noop },
    "../middleware/csrf": { csrfExempt: noop },
    "../middleware/validation": { validateLogin: [], handleValidationErrors: noop },
    "../middleware/rateLimit": new Proxy({}, {
      get: (_target, name) => /^get(Test)?ApiLimiter$/.test(name) ? () => noop : noop,
    }),
    "../services/audit": { writeAudit: async () => {} },
    "../services/workspace": {},
    "../services/emailService": {},
    "../utils/logger": { logger: { info: noop, error: noop, warn: noop } },
    "../config/passport": {},
    "../services/loginChallenges": { createLoginChallenges: () => ({}) },
  };
  const mod = new Module(authPath);
  mod.filename = authPath;
  mod.paths = Module._nodeModulePaths(path.dirname(authPath));
  mod.require = (name) => Object.hasOwn(mocks, name) ? mocks[name] : Module._load(name, mod, false);
  mod._compile(readFileSync(authPath, "utf8"), authPath);
  return mod.exports;
}

async function submit(action, failure) {
  const calls = [];
  const router = boundAuthRouter(calls, failure);
  const definition = router.stack.find(({ route }) => route?.path === action.route && route.methods.post);
  assert(definition, action.route);
  const handler = definition.route.stack.at(-1).handle;
  const request = {
    user: { id: 71 },
    sessionID: "test-session",
    body: { ...action.body },
    session: {
      setup2FA: { secret: "test-factor-placeholder" },
      regenerate(callback) {
        calls.push({ kind: "regenerate" });
        callback(failure === "regenerate" ? new Error("simulation") : null);
      },
    },
    login(user, callback) {
      assert.equal(user, request.user);
      calls.push({ kind: "login" });
      callback(failure === "login" ? new Error("simulation") : null);
    },
  };
  const response = {
    statusCode: 200,
    body: undefined,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
  await handler(request, response);
  return { calls, response };
}

const actions = [
  {
    name: "changing a password",
    route: "/api/account/change-password",
    body: { currentPassword: "test-password", newPassword: "Test-New-Password-2!" },
    write: /SET password_hash = \$2/,
  },
  {
    name: "enabling 2FA",
    route: "/api/account/2fa/enable",
    body: { token: "000000" },
    write: /SET two_factor_enabled = TRUE/,
  },
  {
    name: "disabling 2FA",
    route: "/api/account/2fa/disable",
    body: { currentPassword: "test-password" },
    write: /SET two_factor_enabled = FALSE/,
  },
];

for (const action of actions) {
  describe(action.name, () => {
    for (const failure of ["regenerate", "login"]) {
      it(`confirms the saved change when ${failure} fails`, async () => {
        const { calls, response } = await submit(action, failure);
        assert.deepEqual(calls.map(({ kind }) => kind), failure === "login"
          ? ["saved", "regenerate", "login"]
          : ["saved", "regenerate"]);
        assert.match(calls[0].sql, action.write);
        assert.equal(calls[0].params[0], 71);
        assert.equal(response.statusCode, 500);
        assert.deepEqual(response.body, {
          error: "Your change was saved. Please log in again.",
          code: "ACCOUNT_CHANGE_SAVED_RELOGIN_REQUIRED",
        });
      });
    }

    it("keeps a database failure distinct from a saved change", async () => {
      const { calls, response } = await submit(action, "database");
      assert.deepEqual(calls, []);
      assert.equal(response.statusCode, 500);
      assert.equal(response.body.code, undefined);
    });

    it("returns success when both session operations succeed", async () => {
      const { calls, response } = await submit(action);
      assert.deepEqual(calls.map(({ kind }) => kind), ["saved", "regenerate", "login"]);
      assert.equal(response.statusCode, 200);
      assert.equal(typeof response.body.message, "string");
    });
  });
}
