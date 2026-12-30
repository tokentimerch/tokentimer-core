"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createServer } = require("node:net");
const { once } = require("node:events");
const { setTimeout: delay } = require("node:timers/promises");
const { test, after, before } = require("node:test");
const express = require("../../apps/api/node_modules/express");
const request = require("supertest");
const { pool } = require("../../apps/api/db/database");
const { persistScan } = require("../../apps/api/services/integrationScans");
const { guardAutomationTokenRoutes } = require("../../apps/api/middleware/automation-token-boundary");

before(migrate);
after(() => pool.end());

function migrate() {
  const root = path.join(__dirname, "..", "..");
  const result = spawnSync(process.execPath, ["apps/api/migrations/migrate.js"], {
    cwd: root,
    env: process.env,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || `migrate exited ${result.status}`);
  }
}

async function setupWorkspace(t) {
  const workspace = randomUUID();
  const other = randomUUID();
  const users = {};
  for (const label of ["owner", "creator", "manager", "viewer"]) {
    const { rows: [user] } = await pool.query(
      `INSERT INTO users (email, display_name, auth_method, password_hash, email_verified)
       VALUES ($1, $2, 'local', 'fixture', TRUE) RETURNING id`,
      [`${label}-${workspace}@example.test`, label],
    );
    users[label] = user.id;
  }
  t.after(async () => {
    await pool.query("DELETE FROM audit_events WHERE actor_user_id = $1 AND action = 'INTEGRATION_SCAN'", [users.manager]);
    await pool.query("DELETE FROM workspaces WHERE id = ANY($1::uuid[])", [[workspace, other]]);
    // Keep subjects still referenced by the immutable ledger in this disposable database.
    await pool.query(
      "DELETE FROM users u WHERE id = ANY($1::int[]) AND NOT EXISTS (SELECT 1 FROM audit_events WHERE subject_user_id = u.id)",
      [Object.values(users)],
    );
  });
  await pool.query("INSERT INTO workspaces (id, name, created_by) VALUES ($1, 'Automation', $3), ($2, 'Other', $3)", [workspace, other, users.owner]);
  await pool.query(
    `INSERT INTO workspace_memberships(workspace_id, user_id, role)
     VALUES ($1, $2, 'workspace_manager'), ($1, $3, 'workspace_manager'), ($1, $4, 'viewer')`,
    [workspace, users.creator, users.manager, users.viewer],
  );

  const app = express();
  app.use(express.json(), guardAutomationTokenRoutes);
  app.use((req, _res, next) => {
    const id = users[req.get("x-test-user")];
    if (id) req.user = { id, email_verified: true };
    req.isAuthenticated = () => Boolean(req.user);
    next();
  });
  app.use(require("../../apps/api/routes/integrations"));
  app.use(require("../../apps/api/routes/automation-tokens"));
  app.use(require("../../apps/api/routes/usage"));
  app.use(require("../../apps/api/routes/workspaces"));
  app.use(require("../../apps/api/routes/tokens"));

  const path = `/api/v1/workspaces/${workspace}/automation-tokens`;
  const vault = "/api/v1/integrations/vault";
  const issue = (options = {}) => request(app).post(path).set("x-test-user", "creator")
    .send({ name: "Vault automation fixture", scopes: ["scan", "import"], ...options }).expect(201);
  return { app, path, vault, issue, users, workspace, other };
}

test("creation and revocation wait for the manager's current role", async (t) => {
  const { app, path, users, workspace } = await setupWorkspace(t);
  const create = user => request(app).post(path).set("x-test-user", user)
    .send({ name: "Managed credential", scopes: ["scan"] });
  // The owner has no membership row. An explicit viewer role must override that fallback.
  const { body: { token } } = await create("owner").expect(201);
  const revoke = user => request(app).delete(`${path}/${token.id}`).set("x-test-user", user);
  const snapshot = async () => (await pool.query(`SELECT
    (SELECT count(*) FROM workspace_automation_tokens WHERE workspace_id=$1) AS credentials,
    (SELECT count(*) FROM tokens WHERE workspace_id=$1) AS inventory,
    (SELECT count(*) FROM audit_events WHERE workspace_id=$1) AS audit,
    (SELECT inventory_token_id FROM workspace_automation_tokens WHERE id=$2 AND revoked_at IS NULL) AS linked`,
  [workspace, token.id])).rows[0];
  const before = await snapshot();
  assert.equal(before.linked, token.inventory_token_id);
  for (const [user, change, operation] of [
    ["manager", "UPDATE workspace_memberships SET role='viewer' WHERE workspace_id=$1 AND user_id=$2", create],
    ["creator", "DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", revoke],
    ["owner", "INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'viewer')", revoke],
  ]) {
    const blocker = await pool.connect();
    let pending;
    try {
      await blocker.query("BEGIN");
      await blocker.query("SELECT id FROM workspaces WHERE id=$1 FOR UPDATE", [workspace]);
      await blocker.query(change, [workspace, users[user]]);
      pending = Promise.resolve(operation(user));
      const deadline = Date.now() + 10000;
      for (;;) {
        const waiters = await blocker.query(
          "SELECT pid FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
        );
        if (waiters.rowCount) break;
        assert.ok(Date.now() < deadline, "The request must wait for the role change");
        await delay(20);
      }
      await blocker.query("COMMIT");
      const response = await pending;
      assert.equal(response.status, 403);
      assert.equal(response.body.code, "INSUFFICIENT_ROLE");
      assert.equal(Object.hasOwn(response.body, "plaintextToken"), false);
      assert.deepEqual(await snapshot(), before);
    } finally {
      await blocker.query("ROLLBACK");
      blocker.release();
      await pending?.catch(() => {});
    }
  }
  await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", [workspace, users.owner]);
  await revoke("owner").expect(200);
});

test("a mixed transfer is rejected atomically and only the actor sees their personal audit", async (t) => {
  const { app, issue, path, workspace, other, users } = await setupWorkspace(t);
  await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'workspace_manager')", [other, users.manager]);
  const { body: { token } } = await issue();
  const id = token.inventory_token_id;
  const { rows: [ordinary] } = await pool.query(
    `INSERT INTO tokens(workspace_id,user_id,created_by,name,type,category,expiration)
     VALUES ($1,$2,$2,'Ordinary','secret','key_secret','2099-01-01') RETURNING id`,
    [workspace, users.manager],
  );
  const transfer = (user, ids) => request(app).post(`/api/v1/workspaces/${other}/transfer-tokens`)
    .set("x-test-user", user).send({ from_workspace_id: workspace, token_ids: ids });
  const selection = [ordinary.id, String(id), id];
  await transfer("creator", selection).expect(403);
  const { body } = await transfer("manager", selection).expect(409);
  assert.equal(body.code, "TRANSFER_CONFLICT");
  const remaining = await pool.query("SELECT id FROM tokens WHERE workspace_id=$1 AND id=ANY($2::int[])", [workspace, selection]);
  assert.equal(remaining.rowCount, 2);
  await transfer("manager", [ordinary.id]).expect(200);
  await request(app).delete(`/api/tokens/${id}`).set("x-test-user", "viewer").expect(403);
  await request(app).delete(`${path}/${token.id}`).set("x-test-user", "manager").expect(200);

  // Unrelated actor-only events stay outside the personal scope.
  await pool.query(
    `INSERT INTO audit_events(workspace_id, actor_user_id, action, target_type, metadata)
     VALUES ($1, $2, 'INTEGRATION_SCAN', 'integration', $3)`,
    [workspace, users.manager, { automation_token_id: token.id }],
  );
  for (const url of ["/api/audit-events", "/api/account/export-audit"]) {
    const actionsFor = async user => {
      const { body: data } = await request(app).get(url).set("x-test-user", user).query({ scope: "user" }).expect(200);
      return (data.events || data)
        .filter(row => row.metadata?.automation_token_id === token.id || (row.action === "TOKEN_DELETED" && row.target_id === id))
        .map(row => row.action).sort();
    };
    assert.deepEqual(await actionsFor("creator"), ["AUTOMATION_TOKEN_CREATED"]);
    assert.deepEqual(await actionsFor("manager"), ["AUTOMATION_TOKEN_REVOKED", "TOKEN_DELETED"]);
  }
});

test("file import preview and confirmation select the manual match before linked inventory", async (t) => {
  const { app, issue, users, workspace } = await setupWorkspace(t);
  const { body: { plaintextToken } } = await issue();
  const name = "Shared inventory name";
  const location = "github:fixture/shared-item";
  const sourceObjectId = "fixture-shared-item";
  const scan = await persistScan({
    workspaceId: workspace, provider: "github", identityContext: { host: "github.com", ownerKey: "42" },
    items: [{ sourceKind: "github-secret", sourceObjectId }], subScopes: [],
  });
  await request(app).post("/api/v1/integrations/import").set("Authorization", `Bearer ${plaintextToken}`)
    .send({ scan_id: scan.scanId, items: [{ name, location, source: "github-secret", sourceObjectId,
      type: "secret", category: "key_secret", expiration: "2099-01-01" }] }).expect(201);
  const rows = async () => (await pool.query(
    "SELECT id, expiration::text, source_object_id FROM tokens WHERE workspace_id = $1 AND name = $2 ORDER BY id",
    [workspace, name],
  )).rows;
  const [linked] = await rows();
  assert.equal(linked.source_object_id, sourceObjectId);
  const { rows: [manual] } = await pool.query(
    `INSERT INTO tokens(workspace_id, user_id, created_by, name, location, type, category, expiration)
     VALUES ($1, $2, $2, $3, $4, 'secret', 'key_secret', '2098-01-01') RETURNING id`,
    [workspace, users.manager, name, location],
  );
  assert.ok(manual.id > linked.id);
  const { body: preview } = await request(app).post("/api/v1/integrations/check-duplicates")
    .query({ workspace_id: workspace }).set("x-test-user", "manager").send({ items: [{ name, location }] }).expect(200);
  assert.equal(preview.duplicates[0].existing_token.id, manual.id);
  const { body: updated } = await request(app).post("/api/tokens").set("x-test-user", "manager")
    .send({ workspace_id: workspace, name, location, type: "secret", category: "key_secret",
      expiresAt: "2098-09-01", confirm_duplicate: true }).expect(200);
  assert.equal(updated.id, manual.id);
  assert.deepEqual(await rows(), [linked, { id: manual.id, expiration: "2098-09-01", source_object_id: null }]);
});

test("a linked reminder exposes its UTC expiry and refuses manual changes through either write route", async (t) => {
  const { app, workspace, issue } = await setupWorkspace(t);
  const { body: { token } } = await issue();
  const expiry = token.expires_at.slice(0, 10);
  const url = `/api/tokens/${token.inventory_token_id}`;
  const { body: reminder } = await request(app).get(url).set("x-test-user", "manager").expect(200);
  assert.equal(reminder.automation_token_expires_on, expiry);
  const { body: list } = await request(app).get("/api/tokens").query({ workspace_id: workspace })
    .set("x-test-user", "manager").expect(200);
  assert.equal(list.items.find(item => item.id === reminder.id).automation_token_expires_on, expiry);
  const edit = patch => request(app).put(url).set("x-test-user", "manager").send(patch);
  const duplicate = request(app).post("/api/tokens").set("x-test-user", "manager")
    .send({ workspace_id: workspace, name: reminder.name, location: reminder.location, type: "api_key",
      category: "key_secret", expiresAt: "2098-01-01", confirm_duplicate: true });
  for (const action of [edit({ expiresAt: "2098-01-01" }), edit({ expiration: null }), duplicate]) {
    const { body } = await action.expect(409);
    assert.equal(body.code, "AUTOMATION_TOKEN_EXPIRY_MANAGED");
  }
  const { body: edited } = await edit({ notes: "Rotation owner", expiresAt: expiry }).expect(200);
  assert.equal(edited.notes, "Rotation owner");
  assert.equal(edited.expiresAt, expiry);
  assert.equal(edited.automation_token_expires_on, expiry);
  await pool.query(`UPDATE workspace_automation_tokens SET created_at = NOW() - INTERVAL '2 days',
    expires_at = NOW() - INTERVAL '1 day' WHERE id=$1`, [token.id]);
  const { body: stale } = await request(app).get(url).set("x-test-user", "manager").expect(200);
  assert.notEqual(stale.automation_token_expires_on, stale.expiresAt);
  await edit({ expiresAt: "2020-01-01" }).expect(409);
  const { body: repaired } = await edit({ expiresAt: stale.automation_token_expires_on }).expect(200);
  assert.equal(repaired.expiresAt, stale.automation_token_expires_on);
});

test("a quick expiry edit preserves cost and key size until explicitly cleared", async (t) => {
  const { app, workspace } = await setupWorkspace(t);
  const { body: token } = await request(app).post("/api/tokens").set("x-test-user", "manager")
    .send({ workspace_id: workspace, name: "Inventory quick expiry edit", type: "secret", category: "key_secret",
      expiresAt: "2098-01-01", cost: 42.5, key_size: 2048 }).expect(201);
  assert.ok(token.id);
  const edit = (fields) => request(app).put(`/api/tokens/${token.id}`).set("x-test-user", "manager")
    .send(fields).expect(200);
  const inventoryFields = async () => (await pool.query(
    "SELECT expiration::text, cost::text, key_size FROM tokens WHERE id = $1", [token.id],
  )).rows[0];
  await edit({ expiresAt: "2098-09-01" });
  assert.deepEqual(await inventoryFields(), { expiration: "2098-09-01", cost: "42.50", key_size: 2048 });
  await edit({ cost: null, key_size: "" });
  assert.deepEqual(await inventoryFields(), { expiration: "2098-09-01", cost: null, key_size: null });
});

// Queue both requests behind the same inventory row. The second request can
// wait on the first row waiter, so count both levels of the blocking chain.
async function contendForRecord(id, first, second) {
  const blocker = await pool.connect();
  const pending = [];
  try {
    await blocker.query("BEGIN");
    await blocker.query("SELECT id FROM tokens WHERE id=$1 FOR UPDATE", [id]);
    for (const operation of [first, second]) {
      pending.push(Promise.resolve(operation));
      const deadline = Date.now() + 10000;
      for (;;) {
        const { rows } = await blocker.query(
          `WITH waiting AS (
             SELECT pid, pg_blocking_pids(pid) AS blockers FROM pg_locks WHERE NOT granted
           )
           SELECT pid FROM waiting WHERE pg_backend_pid()=ANY(blockers)
             OR blockers && ARRAY(SELECT pid FROM waiting WHERE pg_backend_pid()=ANY(blockers))`,
        );
        if (rows.length >= pending.length) break;
        assert.ok(Date.now() < deadline, "Both requests must wait on the inventory row");
        await delay(20);
      }
    }
  } finally {
    await blocker.query("ROLLBACK");
    blocker.release();
    await Promise.allSettled(pending);
  }
  return Promise.all(pending);
}

test("revocation and competing deletions produce exactly one deletion audit", async (t) => {
  const { app, issue, path, workspace, users } = await setupWorkspace(t);
  for (const [first, second] of [["single", "revoke"], ["bulk", "revoke"], ["revoke", "single"], ["revoke", "bulk"], ["single", "single"]]) {
    const { body: { token } } = await issue();
    const id = token.inventory_token_id;
    const remove = (kind, user) => {
      if (kind === "revoke") return request(app).delete(`${path}/${token.id}`).set("x-test-user", user);
      if (kind === "bulk") return request(app).delete("/api/tokens/bulk").set("x-test-user", user).send({ ids: [id] });
      return request(app).delete(`/api/tokens/${id}`).set("x-test-user", user);
    };
    const [winner, follower] = await contendForRecord(id, remove(first, "manager"), remove(second, "creator"));
    assert.equal(winner.status, 200);
    if (first === "bulk") assert.deepEqual(winner.body.results.success, [id]);
    assert.equal(follower.status, second === "single" ? 404 : 200);
    if (second === "single") assert.equal(follower.body.code, "TOKEN_NOT_FOUND");
    if (second === "bulk") {
      assert.equal(follower.body.successCount, 0);
      assert.deepEqual(follower.body.results.failed, [{ id, reason: "Not found" }]);
    }
    const { rows: [state] } = await pool.query("SELECT revoked_at, inventory_token_id FROM workspace_automation_tokens WHERE id=$1", [token.id]);
    assert.equal(state.inventory_token_id, null);
    assert.equal(Boolean(state.revoked_at), [first, second].includes("revoke"));
    const events = await pool.query(
      "SELECT actor_user_id, metadata FROM audit_events WHERE workspace_id=$1 AND action='TOKEN_DELETED' AND target_id=$2",
      [workspace, id],
    );
    assert.equal(events.rowCount, 1);
    assert.equal(events.rows[0].actor_user_id, users.manager);
    assert.equal(events.rows[0].metadata.name, token.name);
  }
});

test("workspace tokens scan and import without a user and survive creator removal", async (t) => {
  const { app, path, vault, issue, users, workspace, other } = await setupWorkspace(t);
  await request(app).get(path).set("x-test-user", "viewer").expect(403);
  await request(app).post(path).set("x-test-user", "viewer").send({ name: "Vault", scopes: ["scan"] }).expect(403);
  await request(app).post(path).set("x-test-user", "creator").send({ name: "🔑🔑", scopes: ["scan"] }).expect(400);
  const { body: { token, plaintextToken } } = await issue();
  await request(app).delete(`${path}/${token.id}`).set("x-test-user", "viewer").expect(403);
  assert.ok(token.inventory_token_id);
  const transfer = await pool.connect();
  try {
    await transfer.query("BEGIN");
    await assert.rejects(
      require("../../apps/api/services/workspaceTokenTransfer").transferTokenAssociations(transfer, {
        tokenIds: [token.inventory_token_id], fromWorkspaceId: workspace, toWorkspaceId: other, targetOwnerId: users.owner,
      }),
      { code: "TRANSFER_CONFLICT", status: 409 },
    );
    assert.equal((await transfer.query("SELECT workspace_id FROM tokens WHERE id=$1", [token.inventory_token_id])).rows[0].workspace_id, workspace);
  } finally {
    await transfer.query("ROLLBACK");
    transfer.release();
  }
  const { body: { token: untracked, plaintextToken: expired } } = await issue({ track_inventory: false, expires_in_days: 365 });
  assert.equal(untracked.inventory_token_id, null);
  await pool.query(`UPDATE workspace_automation_tokens SET created_at=NOW()-INTERVAL '2 days', expires_at=NOW()-INTERVAL '1 day' WHERE id=$1`, [untracked.id]);
  await request(app).post(`${vault}/scan`).set("Authorization", `Bearer ${expired}`).send({}).expect(401);
  await pool.query("DELETE FROM users WHERE id = $1", [users.creator]);

  const { body: listed } = await request(app).get(path).set("x-test-user", "manager").expect(200);
  assert.equal(listed.tokens.find((row) => row.id === untracked.id).status, "expired");
  assert.ok(!JSON.stringify(listed).includes(plaintextToken));
  const { rows: [stored] } = await pool.query("SELECT token_hash, created_by FROM workspace_automation_tokens WHERE id=$1", [token.id]);
  assert.match(stored.token_hash, /^[a-f0-9]{64}$/);
  assert.equal(stored.created_by, null);

  const vaultResponses = new Map([
    ["GET /v1/sys/mounts", { data: { "secret/": { type: "kv", options: { version: "2" } } } }],
    ["LIST /v1/secret/metadata/", { data: { keys: ["fixture-key"] } }],
    ["GET /v1/secret/data/fixture-key", { data: { data: { expires_at: "2099-01-01", api_key: "fixture-vault-value" }, metadata: {} } }],
  ]);
  // Node's HTTP server parser rejects Vault's LIST method.
  const provider = createServer((socket) => {
    let headers = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      headers += chunk;
      if (!headers.includes("\r\n\r\n")) return;
      const route = headers.split(" ", 2).join(" ");
      const fixture = vaultResponses.get(route);
      const body = JSON.stringify(fixture || {});
      socket.end(`HTTP/1.1 ${fixture ? "200 OK" : "404 Not Found"}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    });
  }).listen(0, "127.0.0.1");
  t.after(() => new Promise((resolve) => provider.close(resolve)));
  await once(provider, "listening");
  const auth = `Bearer ${plaintextToken}`;
  const address = `http://127.0.0.1:${provider.address().port}`;
  const { body: sessionScan } = await request(app).post(`${vault}/scan`)
    .query({ workspace_id: workspace }).set("x-test-user", "manager")
    .send({ address, token: "fixture-vault-secret" }).expect(200);
  assert.ok(sessionScan.scan_id);
  // The scan response precedes the audit write.
  const sessionAudit = () => pool.query(
    "SELECT workspace_id, actor_user_id FROM audit_events WHERE action = 'INTEGRATION_SCAN' AND actor_user_id = $1",
    [users.manager],
  );
  let recorded = await sessionAudit();
  for (let retry = 0; retry < 20 && !recorded.rowCount; retry++) {
    await delay(50);
    recorded = await sessionAudit();
  }
  assert.deepEqual(recorded.rows, [{ workspace_id: workspace, actor_user_id: users.manager }]);

  const { body: scan } = await request(app).post(`${vault}/scan`).set("Authorization", auth)
    .send({ address, token: "fixture-vault-secret" }).expect(200);
  assert.equal(scan.summary[0].complete, true);
  assert.equal(scan.items.length, 1);
  assert.ok(!JSON.stringify(scan).includes("fixture-vault-value"));

  const foreign = await persistScan({
    workspaceId: other, provider: "vault", identityContext: { address }, items: [], subScopes: [],
  });
  await request(app).post(`${vault}/import`).set("Authorization", auth)
    .send({ scan_id: foreign.scanId, items: scan.items }).expect(403);
  await request(app).post(`${vault}/import`).set("Authorization", auth)
    .send({ scan_id: scan.scan_id, items: scan.items, cleanup: { enabled: true } }).expect(403);
  await request(app).post(`${vault}/import`).set("Authorization", auth)
    .send({
      scan_id: scan.scan_id,
      items: [{ ...scan.items[0], sourceObjectId: "not-in-scan", location: "vault:not-in-scan" }],
    }).expect(403);
  const { body: imported } = await request(app).post(`${vault}/import`).set("Authorization", auth)
    .send({ scan_id: scan.scan_id, items: scan.items }).expect(201);
  assert.equal(imported.error_count, 0);
  assert.equal(imported.created_count, 1);

  const github = await persistScan({
    workspaceId: workspace, provider: "github",
    identityContext: { host: "github.com", ownerKey: "42", ownerDisplay: "fixture/example" },
    items: [{ sourceKind: "github-secret", sourceObjectId: "fixture-secret" }], subScopes: [],
  });
  const outsider = {
    name: "outside", source: "github-secret", sourceObjectId: "not-in-scan",
    type: "secret", category: "key_secret", expiration: "2099-01-01", location: "github:fixture/outside",
  };
  const refused = await request(app).post("/api/v1/integrations/import").set("Authorization", auth)
    .send({ scan_id: github.scanId, items: [outsider] }).expect(403);
  assert.equal(refused.body.code, "AUTOMATION_IMPORT_ITEM_MISMATCH");
  assert.equal((await pool.query("SELECT id FROM tokens WHERE workspace_id=$1 AND name=$2", [workspace, outsider.name])).rowCount, 0);
  const invalidAutomation = await request(app).post("/api/v1/integrations/import").set("Authorization", auth)
    .send({ scan_id: github.scanId, items: [{ ...outsider, sourceObjectId: 123 }] }).expect(403);
  assert.equal(invalidAutomation.body.code, "AUTOMATION_IMPORT_ITEM_MISMATCH");
  await request(app).post(`${vault}/import`).query({ workspace_id: workspace }).set("x-test-user", "manager")
    .send({ scan_id: scan.scan_id, items: [{ ...scan.items[0], sourceKind: 123 }] }).expect(400);
  const item = {
    name: `inventory\ttauto_${"a".repeat(16)}_${"b".repeat(64)}`,
    source: "github-secret", sourceObjectId: "fixture-secret", type: "secret",
    category: "key_secret", expiration: "2099-01-01", location: "github:fixture/example",
  };
  const { rows: [manual] } = await pool.query(
    `INSERT INTO tokens (workspace_id, created_by, name, location, type, category, expiration, domains)
     VALUES ($1, $2, $3, $4, 'ssl_cert', 'cert', CURRENT_DATE + 3, '{manual.example.test}') RETURNING *`,
    [workspace, users.manager, item.name, item.location],
  );
  const importItem = () => request(app).post("/api/v1/integrations/import").set("Authorization", auth)
    .send({ scan_id: github.scanId, items: [item] }).expect(201);
  const { body: generic } = await importItem();
  assert.equal(generic.error_count, 0);
  assert.equal(generic.created_count, 1);
  assert.equal(generic.updated_count, 0);
  const { body: repeated } = await importItem();
  assert.equal(repeated.created_count, 0);
  assert.equal(repeated.updated_count, 1);
  const { rows: [unchanged] } = await pool.query("SELECT * FROM tokens WHERE id = $1", [manual.id]);
  assert.deepEqual(unchanged, manual);
  const { rows: linked } = await pool.query(
    "SELECT id FROM tokens WHERE workspace_id=$1 AND source_object_id=$2", [workspace, item.sourceObjectId],
  );
  assert.equal(linked.length, 1);
  assert.notEqual(linked[0].id, manual.id);
  const { rows: actions } = await pool.query(
    `SELECT action, metadata->>'name' AS name FROM audit_events
     WHERE workspace_id=$1 AND target_id=$2 AND action IN ('TOKEN_IMPORTED', 'TOKEN_UPDATED') ORDER BY id`,
    [workspace, linked[0].id],
  );
  assert.deepEqual(actions, [{ action: "TOKEN_IMPORTED", name: item.name }, { action: "TOKEN_UPDATED", name: item.name }]);

  const metadataPath = "metadata-fixture";
  vaultResponses.set("LIST /v1/secret/metadata/", { data: { keys: [metadataPath] } });
  vaultResponses.set(`GET /v1/secret/metadata/${metadataPath}`, {
    data: { current_version: 1, versions: { 1: { destroyed: false, deletion_time: "" } } },
  });
  const location = `vault:secret/${metadataPath}`;
  await pool.query(
    `INSERT INTO tokens(workspace_id, user_id, created_by, name, location, type, category, expiration)
     VALUES ($1, $2, $2, $3, $4, 'secret', 'key_secret', '2098-06-01')`,
    [workspace, users.manager, metadataPath, location],
  );
  const metadataPayload = { address, token: "fixture-vault-secret",
    include: { kv: false, pki: false, kvMetadata: { mode: "manual" } } };
  const { body: sessionMetadata } = await request(app).post(`${vault}/scan`)
    .query({ workspace_id: workspace }).set("x-test-user", "manager").send(metadataPayload).expect(200);
  assert.deepEqual(sessionMetadata.items[0].kvRetainedDeadline, { date: "2098-06-01", reason: "unavailable" });
  const { body: automationMetadata } = await request(app).post(`${vault}/scan`).set("Authorization", auth)
    .send(metadataPayload).expect(200);
  assert.equal(automationMetadata.items[0].kvRetainedDeadline, undefined);
  const { body: importedMetadata } = await request(app).post(`${vault}/import`).set("Authorization", auth)
    .send({ scan_id: automationMetadata.scan_id, items: automationMetadata.items }).expect(201);
  assert.equal(importedMetadata.created_count, 1);
  const { rows: dates } = await pool.query(
    "SELECT expiration::text, source_object_id FROM tokens WHERE workspace_id = $1 AND location = $2 ORDER BY id",
    [workspace, location],
  );
  assert.deepEqual(dates, [
    { expiration: "2098-06-01", source_object_id: null },
    { expiration: "2099-12-31", source_object_id: `secret/${metadataPath}` },
  ]);

  const name = `inventory\ttauto_${"a".repeat(16)}_${"b".repeat(64)}`;
  await pool.query("UPDATE tokens SET name=$2 WHERE id=$1", [token.inventory_token_id, name]);
  for (let attempt = 0; attempt < 2; attempt++) {
    await request(app).delete(`${path}/${token.id}`).set("x-test-user", "manager").expect(200);
  }
  const deleted = await pool.query(
    "SELECT actor_user_id, metadata FROM audit_events WHERE workspace_id=$1 AND action='TOKEN_DELETED' AND target_id=$2",
    [workspace, token.inventory_token_id],
  );
  assert.equal(deleted.rowCount, 1);
  assert.equal(deleted.rows[0].actor_user_id, users.manager);
  assert.deepEqual(deleted.rows[0].metadata, { name, reason: "automation_token_revoked" });
  await request(app).post(`${vault}/scan`).set("Authorization", auth).send({}).expect(401);
  assert.equal((await pool.query("SELECT id FROM tokens WHERE id=$1", [token.inventory_token_id])).rowCount, 0);
  for (let retry = 0; retry < 10; retry++) {
    const { rows } = await pool.query(
      "SELECT action, actor_user_id, metadata FROM audit_events WHERE workspace_id=$1 AND metadata->>'automation_token_id'=$2",
      [workspace, token.id],
    );
    if (!rows.some((row) => row.action === "INTEGRATION_SCAN") && retry < 9) {
      await delay(50);
      continue;
    }
    assert.deepEqual(new Set(rows.map((row) => row.action)), new Set([
      "AUTOMATION_TOKEN_CREATED", "AUTOMATION_TOKEN_REVOKED", "INTEGRATION_SCAN", "TOKEN_IMPORTED", "TOKEN_UPDATED", "TOKENS_IMPORTED",
    ]));
    assert.ok(rows.every((row) => row.metadata.automation_token_prefix === token.token_prefix));
    assert.ok(rows.filter((row) => ["INTEGRATION_SCAN", "TOKENS_IMPORTED"].includes(row.action)).every((row) => row.actor_user_id === null));
    assert.ok(!JSON.stringify(rows).includes(plaintextToken));
    break;
  }

  const audit = `/api/v1/workspaces/${workspace}/audit-events`;
  for (const action of ["INTEGRATION_SCAN", "TOKEN_IMPORTED", "TOKENS_IMPORTED"]) {
    const { body: events } = await request(app).get(audit).set("x-test-user", "manager")
      .query({ action, query: token.token_prefix }).expect(200);
    assert.ok(events.length > 0, `No ${action} audit events`);
    for (const event of events) {
      assert.equal(event.action, action);
      assert.equal(event.actor_user_id, null);
      assert.equal(event.metadata.auth_method, "workspace_automation_token");
      assert.equal(event.metadata.auth_transport, "http_api");
      assert.equal(event.metadata.automation_token_id, token.id);
      assert.equal(event.metadata.automation_token_name, token.name);
      assert.equal(event.metadata.automation_token_prefix, token.token_prefix);
    }
    for (const secret of [plaintextToken, "fixture-vault-secret", "fixture-vault-value"]) {
      assert.ok(!JSON.stringify(events).includes(secret));
    }
  }
  const { body: lifecycle } = await request(app).get(audit).set("x-test-user", "manager")
    .query({ action: "AUTOMATION_TOKEN_REVOKED", query: token.token_prefix }).expect(200);
  assert.equal(lifecycle.length, 1);
  assert.equal(lifecycle[0].actor_display_name, "manager");
  assert.equal(lifecycle[0].metadata.auth_method, undefined);
  const { body: logins } = await request(app).get(audit).set("x-test-user", "manager")
    .query({ action: "LOGIN_SUCCESS" }).expect(200);
  assert.deepEqual(logins, []);
});
