"use strict";

// Characterization of the 0.x role policy. These tests describe what each role
// can do today so that a change to workspace access is always deliberate.
// A failure here means effective access changed: update the table together with
// docs/authentication/roles.md.

const { describe, it, afterEach, mock } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const { pool } = require("../../apps/api/db/database");
const rbac = require("../../apps/api/services/rbac");

const WORKSPACE_ID = "6b0f8f5e-0f0a-4c54-9c39-0d2f4f1f7a11";
const CREATOR_ID = 41;
const OTHER_ID = 42;

const ROLES = ["admin", "workspace_manager", "viewer", null];

const MINIMUM_ROLE_BY_ACTION = {
  "workspace.view": "viewer",
  "workspace.create": "viewer",
  "workspace.update": "admin",
  "workspace.delete": "admin",
  "whatsapp.test": "workspace_manager",
  "membership.invite": "workspace_manager",
  "membership.change_role": "workspace_manager",
  "membership.remove": "workspace_manager",
  "membership.cancel_invite": "workspace_manager",
  "section.create": "workspace_manager",
  "section.update": "workspace_manager",
  "section.delete": "workspace_manager",
  "audit.list": "viewer",
  "auto_sync.manage": "workspace_manager",
  "domain.manage": "workspace_manager",
  "integration.use": "workspace_manager",
  "certops.renewal_profile.manage": "workspace_manager",
  "certops.issuer.manage": "workspace_manager",
  "certops.agent_logs.read": "workspace_manager",
  "certops.kill_switch.manage": "admin",
  "certops.distribution.emergency": "admin",
  "certops.distribution.cleanup": "admin",
  "certops.agents.diagnose": "admin",
  "certops.trust_anchor.manage": "admin",
};

const ALLOWED_ROLES = {
  viewer: ["admin", "workspace_manager", "viewer"],
  workspace_manager: ["admin", "workspace_manager"],
  admin: ["admin"],
};

function declaredActions() {
  const source = fs.readFileSync(
    path.join(__dirname, "../../apps/api/services/rbac.js"),
    "utf8",
  );
  const block = /const actionPolicy = \{([\s\S]*?)\n\};/.exec(source);
  assert.ok(block, "actionPolicy table not found in rbac.js");
  return [...block[1].matchAll(/^\s*"([a-z_.]+)":/gm)].map((match) => match[1]);
}

function response() {
  return {
    statusCode: null,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
}

async function run(middleware, req) {
  const res = response();
  let nextCalls = 0;
  let nextError;
  await middleware(req, res, (error) => {
    nextCalls += 1;
    nextError = error;
  });
  assert.equal(nextError, undefined, nextError?.message);
  return { passed: nextCalls === 1, status: res.statusCode, body: res.body };
}

// Answers only the lookups made by the access middleware. Any other statement
// fails the test, so a new authorization source cannot slip in unnoticed.
function stubDatabase({ membershipRole = null, createdBy = CREATOR_ID, exists = true } = {}) {
  mock.method(pool, "query", async (sql) => {
    const text = String(sql).replace(/\s+/g, " ").trim();
    if (/^SELECT role FROM workspace_memberships WHERE user_id = \$1 AND workspace_id = \$2$/.test(text)) {
      const rows = membershipRole ? [{ role: membershipRole }] : [];
      return { rows, rowCount: rows.length };
    }
    if (/^SELECT .* FROM workspaces w WHERE w\.id = \$1$/.test(text)) {
      const rows = exists
        ? [{ id: WORKSPACE_ID, name: "Fixture", plan: "oss", created_by: createdBy, is_personal_default: false }]
        : [];
      return { rows, rowCount: rows.length };
    }
    if (/^SELECT created_by FROM workspaces WHERE id = \$1$/.test(text)) {
      const rows = exists ? [{ created_by: createdBy }] : [];
      return { rows, rowCount: rows.length };
    }
    throw new Error(`Unexpected authorization query: ${text}`);
  });
}

async function resolveAccess({ user, isWorkerCall, hideExistence }) {
  const req = {
    params: { id: WORKSPACE_ID },
    query: {},
    body: {},
    user,
    isWorkerCall,
    ...(hideExistence ? { workspaceAccessPolicy: { hideExistence: true } } : {}),
  };
  const loaded = await run(rbac.loadWorkspace, req);
  if (!loaded.passed) return { ...loaded, role: null };
  const admitted = await run(rbac.requireWorkspaceMembership, req);
  return { ...admitted, role: req.authz?.workspaceRole ?? null };
}

afterEach(() => mock.restoreAll());

describe("workspace action policy", () => {
  it("lists every action that the policy declares", () => {
    assert.deepEqual(
      declaredActions().sort(),
      Object.keys(MINIMUM_ROLE_BY_ACTION).sort(),
    );
  });

  for (const [action, minimumRole] of Object.entries(MINIMUM_ROLE_BY_ACTION)) {
    it(`${action} requires ${minimumRole} or higher`, async () => {
      for (const role of ROLES) {
        const expected = ALLOWED_ROLES[minimumRole].includes(role);
        assert.equal(rbac.can(role, action), expected, `can(${role})`);
        const result = await run(rbac.authorize(action), {
          authz: { workspaceRole: role },
          user: { id: OTHER_ID, is_admin: true },
        });
        assert.equal(result.passed, expected, `authorize(${role})`);
        assert.equal(result.status, expected ? null : 403, `status for ${role}`);
      }
    });
  }

  it("denies unknown actions and unknown roles", () => {
    assert.equal(rbac.can("admin", "workspace.unknown"), false);
    assert.equal(rbac.can("owner", "workspace.view"), false);
  });
});

describe("workspace role resolution", () => {
  it("uses the membership role when there is one", async () => {
    for (const role of ["admin", "workspace_manager", "viewer"]) {
      stubDatabase({ membershipRole: role });
      const access = await resolveAccess({ user: { id: OTHER_ID } });
      assert.deepEqual([access.passed, access.role], [true, role]);
      mock.restoreAll();
    }
  });

  it("treats a creator without membership as workspace admin", async () => {
    stubDatabase();
    const access = await resolveAccess({ user: { id: CREATOR_ID } });
    assert.deepEqual([access.passed, access.role], [true, "admin"]);
  });

  it("lets a lower membership role override creator access", async () => {
    stubDatabase({ membershipRole: "workspace_manager" });
    const access = await resolveAccess({ user: { id: CREATOR_ID } });
    assert.deepEqual([access.passed, access.role], [true, "workspace_manager"]);
  });

  it("refuses a user of another workspace, including a system administrator", async () => {
    for (const user of [{ id: OTHER_ID }, { id: OTHER_ID, is_admin: true, isAdmin: true }]) {
      stubDatabase();
      const access = await resolveAccess({ user });
      assert.deepEqual([access.passed, access.status, access.role], [false, 403, null]);
      mock.restoreAll();
    }
  });

  it("answers 404 instead of 403 on routes that hide workspace existence", async () => {
    stubDatabase();
    const access = await resolveAccess({ user: { id: OTHER_ID }, hideExistence: true });
    assert.deepEqual([access.passed, access.status], [false, 404]);
  });

  it("gives an internal worker call the admin role without a membership lookup", async () => {
    stubDatabase({ membershipRole: "viewer" });
    const access = await resolveAccess({
      user: { id: null, role: "admin", email: "worker@internal" },
      isWorkerCall: true,
    });
    assert.deepEqual([access.passed, access.role], [true, "admin"]);
    const lookups = pool.query.mock.calls.filter(({ arguments: [sql] }) =>
      /workspace_memberships/.test(sql));
    assert.equal(lookups.length, 0);
  });
});

describe("integration access", () => {
  const request = (userId) => ({
    user: { id: userId },
    query: { workspace_id: WORKSPACE_ID },
    body: {},
  });

  it("accepts admins, managers and a creator without membership", async () => {
    for (const [userId, membershipRole] of [
      [OTHER_ID, "admin"],
      [OTHER_ID, "workspace_manager"],
      [CREATOR_ID, null],
    ]) {
      stubDatabase({ membershipRole });
      assert.equal((await run(rbac.requireNotViewer, request(userId))).passed, true);
      mock.restoreAll();
    }
  });

  it("refuses viewers and users of another workspace", async () => {
    stubDatabase({ membershipRole: "viewer" });
    const viewer = await run(rbac.requireNotViewer, request(OTHER_ID));
    assert.deepEqual([viewer.passed, viewer.status, viewer.body.code], [false, 403, "VIEWER_NOT_ALLOWED"]);
    mock.restoreAll();

    stubDatabase();
    const outsider = await run(rbac.requireNotViewer, request(OTHER_ID));
    assert.deepEqual([outsider.passed, outsider.status, outsider.body.code], [false, 403, "NO_WORKSPACE_ACCESS"]);
  });
});
