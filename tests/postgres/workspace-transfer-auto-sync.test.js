"use strict";

// Run against a migrated, disposable PostgreSQL database whose name ends in _test.
// Transfers run in real transactions against the auto-sync link tables.
const { before, after, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { pool } = require("../../apps/api/db/database");
const { transferTokenAssociations } = require("../../apps/api/services/workspaceTokenTransfer");

before(() => {
  assert.equal(process.env.NODE_ENV, "test", "Set NODE_ENV=test");
  assert.match(process.env.DB_NAME || "", /_test$/, "Use a disposable database");
  const root = path.join(__dirname, "..", "..");
  const result = spawnSync(process.execPath, ["apps/api/migrations/migrate.js"], {
    cwd: root,
    env: process.env,
    encoding: "utf8",
  });
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
});
after(() => pool.end());

async function fixture() {
  const { rows: [user] } = await pool.query(
    `INSERT INTO users (email, display_name, auth_method, password_hash, email_verified)
     VALUES ($1, 'Owner', 'local', 'fixture', TRUE) RETURNING id`,
    [`${crypto.randomUUID()}@example.test`],
  );
  const ws = { owner: user.id, source: crypto.randomUUID(), dest: crypto.randomUUID(), other: crypto.randomUUID() };
  for (const [id, name] of [[ws.source, "Source"], [ws.dest, "Destination"], [ws.other, "Other"]]) {
    await pool.query("INSERT INTO workspaces (id, name, created_by) VALUES ($1, $2, $3)", [id, name, ws.owner]);
  }
  return ws;
}

async function config(workspaceId, owner, name) {
  const { rows: [row] } = await pool.query(
    `INSERT INTO auto_sync_configs
       (workspace_id, provider, credentials_encrypted, connection_key, created_by, next_sync_at)
     VALUES ($1, 'gitlab', 'test-only', $2, $3, NOW() + INTERVAL '1 day') RETURNING id`,
    [workspaceId, name, owner],
  );
  return row.id;
}

async function token(workspaceId, owner, name, managed) {
  const { rows: [row] } = await pool.query(
    `INSERT INTO tokens (workspace_id, created_by, name, location, type, category, expiration, auto_sync_managed)
     VALUES ($1, $2, $3, 'gitlab.example', 'api_key', 'key_secret', '2030-01-01', $4) RETURNING id`,
    [workspaceId, owner, name, managed],
  );
  return row.id;
}

async function link(configId, tokenId) {
  await pool.query(
    "INSERT INTO auto_sync_token_links (config_id, token_id, last_seen_generation) VALUES ($1, $2, 1)",
    [configId, tokenId],
  );
}

async function transfer(ws, tokenIds, { lockTimeout = null } = {}) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    if (lockTimeout) await client.query(`SET LOCAL lock_timeout = '${lockTimeout}'`);
    const result = await transferTokenAssociations(client, {
      tokenIds,
      fromWorkspaceId: ws.source,
      toWorkspaceId: ws.dest,
      targetOwnerId: ws.owner,
    });
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function linksOf(tokenId) {
  const { rows } = await pool.query(
    "SELECT config_id FROM auto_sync_token_links WHERE token_id = $1 ORDER BY config_id",
    [tokenId],
  );
  return rows.map((row) => row.config_id);
}

async function managedOf(tokenId) {
  const { rows: [row] } = await pool.query("SELECT workspace_id, auto_sync_managed FROM tokens WHERE id = $1", [tokenId]);
  return row;
}

describe("workspace transfer and auto-sync links", () => {
  it("detaches links to other workspaces' configurations and keeps destination links", async () => {
    const ws = await fixture();
    const sourceConfig = await config(ws.source, ws.owner, "Source GitLab");
    const destConfig = await config(ws.dest, ws.owner, "Destination GitLab");
    const otherConfig = await config(ws.other, ws.owner, "Other GitLab");
    const both = await token(ws.source, ws.owner, "Linked to both", true);
    const sourceOnly = await token(ws.source, ws.owner, "Source only", true);
    const otherOnly = await token(ws.source, ws.owner, "Other only", true);
    await link(sourceConfig, both);
    await link(destConfig, both);
    await link(sourceConfig, sourceOnly);
    await link(otherConfig, otherOnly);

    const result = await transfer(ws, [both, sourceOnly, otherOnly]);

    assert.deepEqual([...result.movedIds].sort((a, b) => a - b), [both, sourceOnly, otherOnly].sort((a, b) => a - b));
    assert.deepEqual(await linksOf(both), [destConfig].sort());
    assert.deepEqual(await linksOf(sourceOnly), []);
    assert.deepEqual(await linksOf(otherOnly), []);
    assert.equal((await managedOf(both)).auto_sync_managed, true, "a destination link keeps the flag");
    assert.equal((await managedOf(sourceOnly)).auto_sync_managed, false);
    assert.equal((await managedOf(otherOnly)).auto_sync_managed, false);
    assert.equal((await managedOf(sourceOnly)).workspace_id, ws.dest);

    const { rows: events } = await pool.query(
      `SELECT token_id_snapshot, config_id, config_name, workspace_id, event, reason
         FROM auto_sync_token_link_events
        WHERE reason = 'workspace_transfer' AND token_id_snapshot = ANY($1::int[])
        ORDER BY token_id_snapshot, config_id`,
      [[both, sourceOnly, otherOnly]],
    );
    assert.equal(events.length, 3, "one detached event per removed link");
    assert.deepEqual(
      events.map((event) => `${event.token_id_snapshot}:${event.config_id}`).sort(),
      [`${both}:${sourceConfig}`, `${sourceOnly}:${sourceConfig}`, `${otherOnly}:${otherConfig}`].sort(),
    );
    for (const event of events) {
      assert.equal(event.event, "detached");
      assert.equal(event.workspace_id, ws.source, "events stay with the source workspace");
      assert.ok(event.config_name);
    }
  });

  it("does not wait for a configuration row lock held by a running sync", async () => {
    const ws = await fixture();
    const sourceConfig = await config(ws.source, ws.owner, "Locked GitLab");
    const tokenId = await token(ws.source, ws.owner, "Locked by sync", true);
    await link(sourceConfig, tokenId);

    const holder = await pool.connect();
    try {
      await holder.query("BEGIN");
      await holder.query("SELECT id FROM auto_sync_configs WHERE id = $1 FOR UPDATE", [sourceConfig]);
      // A transfer that waited for the configuration would hit this timeout.
      const result = await transfer(ws, [tokenId], { lockTimeout: "2s" });
      assert.deepEqual(result.movedIds, [tokenId]);
    } finally {
      await holder.query("ROLLBACK");
      holder.release();
    }
    assert.deepEqual(await linksOf(tokenId), []);
  });

  it("leaves an unlinked managed asset with its flag cleared and no configuration in the source", async () => {
    const ws = await fixture();
    const tokenId = await token(ws.source, ws.owner, "Former sync asset", true);
    await transfer(ws, [tokenId]);
    assert.equal((await managedOf(tokenId)).auto_sync_managed, false);
    const { rows } = await pool.query(
      "SELECT 1 FROM auto_sync_token_link_events WHERE token_id_snapshot = $1",
      [tokenId],
    );
    assert.equal(rows.length, 0, "no link means no event");
  });
});
