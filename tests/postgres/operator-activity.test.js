"use strict";

// Connection and read auditing, end to end on real PostgreSQL. Remote activity
// comes from the real MCP SDK client over HTTP, local activity from the real
// adapter process over stdio. Results are read back through the audit routes
// people use, not only from the table.
const { before, after, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const { createRequire } = require("node:module");
const apiRequire = createRequire(require.resolve("../../apps/api/index.js"));
const express = apiRequire("express");
const cookieParser = apiRequire("cookie-parser");
const session = apiRequire("express-session");
const request = require("supertest");
const { pool } = require("../../apps/api/db/database");
const { logger } = require("../../apps/api/utils/logger");
const Token = require("../../apps/api/db/models/Token");
const oauth = require("../../apps/api/services/operator/oauth");
const connections = require("../../apps/api/services/operator/connections");
const activity = require("../../apps/api/services/operator/activity");
const { MCP_PATH, OAUTH_PATH } = require("../../apps/api/services/operator/remoteConfig");
const { createMcpRemoteRouter, remoteBodyParser } = require("../../apps/api/routes/mcpRemote");
const { guardOperatorCredentials } = require("../../apps/api/middleware/operator-connection-auth");
const { sha256Hex } = require("../../apps/api/services/credentials/primitives");
const mcpRequire = createRequire(require.resolve("../../packages/mcp/package.json"));
const { Client, StreamableHTTPClientTransport } = mcpRequire("@modelcontextprotocol/client");
const { StdioClientTransport } = mcpRequire("@modelcontextprotocol/client/stdio");

const ADAPTER = path.resolve(__dirname, "../../packages/mcp/bin/tokentimer-mcp.js");
const INITIALIZED = activity.CONNECTION_INITIALIZED;
const READ = activity.READ_ACTIVITY;
const CLIENT_NAME = "SENTINEL_CLIENT_NAME";
const TOKEN_NAME = "SENTINEL_TOKEN_NAME";
const ARGUMENT = "SENTINEL_ARGUMENT";
const BODY_NAME = "SENTINEL_IMPORT_NAME";

const environment = ["MCP_OPERATOR_INTERFACE_ENABLED", "MCP_OPERATOR_REMOTE_ENABLED", "MCP_OPERATOR_WRITES_ENABLED", "CERTOPS_ENABLED", "MCP_PUBLIC_URL", "APP_URL", "API_URL"];
const savedEnvironment = Object.fromEntries(environment.map((key) => [key, process.env[key]]));
const issuedSecrets = [];
const logged = [];
let server, origin, admin, manager, viewer, outsider, workspace, otherWorkspace, inventoryToken;

async function user(name) {
  const found = await pool.query(
    "INSERT INTO users(email,display_name,auth_method,password_hash,email_verified) VALUES($1,$2,'local','fixture-only',TRUE) RETURNING id",
    [`activity-${crypto.randomUUID()}@example.test`, name],
  );
  return found.rows[0].id;
}

async function createWorkspace(name, createdBy, members) {
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO workspaces(id,name,created_by) VALUES($1,$2,$3)", [id, name, createdBy]);
  for (const [userId, role] of members) {
    await pool.query("INSERT INTO workspace_memberships(user_id,workspace_id,role) VALUES($1,$2,$3)", [userId, id, role]);
  }
  return id;
}

function appFixture() {
  const app = express();
  app.use(remoteBodyParser);
  app.use(express.json());
  app.use(cookieParser());
  app.use(session({ secret: "isolated-activity-fixture-session", resave: false, saveUninitialized: false, cookie: { secure: false, httpOnly: true, sameSite: "lax" } }));
  app.use(async (req, _res, next) => {
    if (req.session.userId) req.user = (await pool.query("SELECT id,email,auth_method,email_verified,is_admin FROM users WHERE id=$1", [req.session.userId])).rows[0];
    req.isAuthenticated = () => Boolean(req.user);
    next();
  });
  app.post("/test/sign-in", (req, res) => req.session.regenerate(() => {
    req.session.userId = req.body.userId;
    req.session.save(() => res.sendStatus(204));
  }));
  app.use("/api", guardOperatorCredentials);
  app.use(createMcpRemoteRouter());
  app.use(require("../../apps/api/routes/operator"));
  app.use(require("../../apps/api/routes/usage"));
  app.use(require("../../apps/api/routes/workspaces"));
  return app;
}

async function browserFor(userId) {
  const browser = request.agent(server);
  await browser.post("/test/sign-in").send({ userId }).expect(204);
  return browser;
}

// Full OAuth consent and code exchange, as a remote client performs it.
async function authorizeRemote({ userId = manager, workspaceId = workspace, inventoryUpdate = false } = {}) {
  const registered = await oauth.registerClient({ client_name: CLIENT_NAME, redirect_uris: ["http://127.0.0.1:4567/callback"], grant_types: ["authorization_code", "refresh_token"] });
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const browser = request.agent(server);
  const started = await browser.get(OAUTH_PATH + "/authorize").query({ client_id: registered.clientId, redirect_uri: registered.redirect_uris[0], response_type: "code", code_challenge_method: "S256", code_challenge: challenge, scope: "mcp:connect", state: "state", resource: origin + MCP_PATH });
  const requestId = new URL(started.headers.location).searchParams.get("request");
  await browser.post("/test/sign-in").send({ userId }).expect(204);
  await browser.get(OAUTH_PATH + "/requests/" + requestId).expect(200);
  const decided = await browser.post(`${OAUTH_PATH}/requests/${requestId}/decision`).send({ decision: "approve", workspaceId, lifetimeDays: 30, noExpiry: false, renewals: false, agentHealth: false, inventoryUpdate, contactCreate: false, webhookCreate: false, groupCreate: false, memberInvite: false, issuance: false }).expect(200);
  const code = new URL(decided.body.redirectUrl).searchParams.get("code");
  const issued = await request(server).post(OAUTH_PATH + "/token").type("form").send({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: registered.clientId, redirect_uri: registered.redirect_uris[0], resource: origin + MCP_PATH }).expect(200);
  const { connection } = await oauth.authenticateAccess({ rawCredential: issued.body.access_token });
  issuedSecrets.push(code, verifier, issued.body.access_token, issued.body.refresh_token);
  return { connectionId: connection.id, access: issued.body.access_token, refresh: issued.body.refresh_token, clientId: registered.clientId };
}

async function refreshTokens(grant) {
  const rotated = await request(server).post(OAUTH_PATH + "/token").type("form").send({ grant_type: "refresh_token", refresh_token: grant.refresh, client_id: grant.clientId, resource: origin + MCP_PATH }).expect(200);
  issuedSecrets.push(rotated.body.access_token, rotated.body.refresh_token);
  return { ...grant, access: rotated.body.access_token, refresh: rotated.body.refresh_token };
}

async function connectRemote(grant, versionNegotiation) {
  const client = new Client({ name: CLIENT_NAME, version: "1.0.0" }, versionNegotiation ? { versionNegotiation } : {});
  await client.connect(new StreamableHTTPClientTransport(new URL(origin + MCP_PATH), { requestInit: { headers: { Authorization: `Bearer ${grant.access}` } } }));
  return client;
}

async function localConnection({ userId = manager, workspaceId = workspace, scopes = ["mcp:identity:read", "mcp:tokens:read"], roleCeiling = "viewer" } = {}) {
  const created = await connections.createConnection({ workspaceId, userId, name: `local-${crypto.randomUUID()}`, scopes, roleCeiling });
  issuedSecrets.push(created.plaintextCredential);
  return { connectionId: created.connection.id, credential: created.plaintextCredential };
}

async function connectLocal(local) {
  const client = new Client({ name: CLIENT_NAME, version: "1.0.0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [ADAPTER], stderr: "ignore", env: { ...process.env, TOKENTIMER_API_URL: origin, TOKENTIMER_MCP_CREDENTIAL: local.credential } }));
  return client;
}

async function call(client, name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  assert.notEqual(result.isError, true, JSON.stringify(result));
  return result.structuredContent;
}

const operatorGet = (route, credential) => request(server).get("/api/v1/operator/" + route).auth(credential, { type: "bearer" });
const rpc = (credential, body) => request(server).post(MCP_PATH).auth(credential, { type: "bearer" }).set("Accept", "application/json, text/event-stream").send(body);
const initialize = (id = 1) => ({ jsonrpc: "2.0", id, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: CLIENT_NAME, version: "1.0.0" } } });

// The audit page's own request: action filter plus free-text connection ID.
async function audited(connectionId, action, { reader = manager, workspaceId = workspace } = {}) {
  const browser = await browserFor(reader);
  const found = await browser.get(`/api/v1/workspaces/${workspaceId}/audit-events`).query({ query: connectionId, limit: 500, ...(action ? { action } : {}) }).expect(200);
  return found.body;
}
const toolsOf = (rows) => rows.map((row) => row.metadata.tool).sort();

async function insertPastRead({ connectionId, tool, minutes }) {
  await pool.query(
    `INSERT INTO audit_events(occurred_at,actor_user_id,subject_user_id,action,target_type,workspace_id,metadata)
     VALUES(LOCALTIMESTAMP - make_interval(mins => $1),$2,$2,$3,'operator_connection',$4,$5::jsonb)`,
    [minutes, manager, READ, workspace, JSON.stringify({ via: "operator_connection", connection_id: connectionId, transport: "connection_credential", tool })],
  );
}

describe("operator connection and read auditing on PostgreSQL", { concurrency: false }, () => {
  before(async () => {
    assert.match(process.env.DB_NAME || "", /_mcp_test$/, "Use only a disposable *_mcp_test database");
    [admin, manager, viewer, outsider] = [await user("Admin"), await user("Manager"), await user("Viewer"), await user("Outsider")];
    workspace = await createWorkspace("Activity", admin, [[admin, "admin"], [manager, "workspace_manager"], [viewer, "viewer"]]);
    otherWorkspace = await createWorkspace("Other activity", admin, [[admin, "admin"], [outsider, "workspace_manager"]]);
    inventoryToken = await Token.create({ userId: admin, workspaceId: workspace, created_by: admin, name: TOKEN_NAME, type: "api_key", category: "key_secret", expiration: "2027-12-01", location: "manual:activity" });
    Object.assign(process.env, { MCP_OPERATOR_INTERFACE_ENABLED: "true", MCP_OPERATOR_REMOTE_ENABLED: "true", MCP_OPERATOR_WRITES_ENABLED: "true", CERTOPS_ENABLED: "true" });
    for (const level of ["debug", "info", "warn", "error"]) {
      const write = logger[level].bind(logger);
      logger[level] = (...entry) => { logged.push(JSON.stringify([level, ...entry])); return write(...entry); };
    }
    server = appFixture().listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    origin = `http://127.0.0.1:${server.address().port}`;
    Object.assign(process.env, { MCP_PUBLIC_URL: origin + MCP_PATH, APP_URL: origin, API_URL: origin });
  });
  after(async () => {
    for (const key of environment) {
      if (savedEnvironment[key] === undefined) delete process.env[key];
      else process.env[key] = savedEnvironment[key];
    }
    if (server) await new Promise((resolve) => server.close(resolve));
    await pool.end();
  });

  for (const [label, negotiation, handshake] of [
    ["2025-era initialize", undefined, "initialize"],
    ["2026-07-28 server/discover", { mode: "auto" }, "server_discover"],
  ]) {
    it(`records two close remote initializations separately: ${label}`, async () => {
      const grant = await authorizeRemote();
      const lastUsed = async () => (await pool.query("SELECT last_used_at FROM operator_connections WHERE id=$1", [grant.connectionId])).rows[0].last_used_at;
      const first = await connectRemote(grant, negotiation);
      const usedAfterFirst = await lastUsed();
      await first.close();
      const second = await connectRemote(grant, negotiation);
      await second.close();
      assert.deepEqual(await lastUsed(), usedAfterFirst, "last_used_at alone cannot tell the two apart");

      const rows = await audited(grant.connectionId, INITIALIZED);
      assert.equal(rows.length, 2);
      assert.notEqual(rows[0].id, rows[1].id);
      assert.ok(Math.abs(new Date(rows[0].occurred_at) - new Date(rows[1].occurred_at)) < 300000);
      for (const row of rows) {
        assert.equal(row.actor_user_id, manager);
        assert.equal(row.subject_user_id, manager);
        assert.equal(row.workspace_id, workspace);
        assert.equal(row.target_type, "operator_connection");
        assert.deepEqual(row.metadata, { via: "operator_connection", connection_id: grant.connectionId, transport: "oauth", handshake });
      }
      assert.equal((await audited(grant.connectionId, READ)).length, 0, "connecting is not a read");
    });
  }

  it("does not record refresh, refused authentication or a failed handshake as a connection", async () => {
    let grant = await authorizeRemote();
    grant = await refreshTokens(grant);
    grant = await refreshTokens(grant);

    await request(server).post(MCP_PATH).send(initialize()).expect(401);
    await rpc(`ttopm_${"0".repeat(16)}_${"a".repeat(64)}`, initialize()).expect(401);
    const refused = [
      { ...initialize(), params: {} },
      { ...initialize(), method: "initialise" },
      { ...initialize(), jsonrpc: "1.0" },
      [initialize(1), initialize(2)],
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 1, method: "ping" },
      { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: { "io.modelcontextprotocol/protocolVersion": "1999-01-01" } } },
      {},
    ];
    for (const body of refused) await rpc(grant.access, body);
    // A client that keeps retrying a handshake the server refuses never connects.
    for (let attempt = 0; attempt < 3; attempt++) await rpc(grant.access, refused[0]);

    const expired = await authorizeRemote();
    await pool.query("UPDATE operator_oauth_tokens SET expires_at=NOW()-INTERVAL '1 second' WHERE credential_hash=$1", [sha256Hex(expired.access)]);
    await rpc(expired.access, initialize()).expect(401);
    const revoked = await authorizeRemote();
    await connections.revokeConnection({ workspaceId: workspace, connectionId: revoked.connectionId, revokedBy: admin });
    await rpc(revoked.access, initialize()).expect(401);

    for (const connection of [grant, expired, revoked]) {
      assert.equal((await audited(connection.connectionId, INITIALIZED)).length, 0);
      assert.equal((await audited(connection.connectionId, READ)).length, 0);
    }
    // The same grant still produces an event once a handshake succeeds.
    await rpc(grant.access, initialize()).expect(200);
    assert.equal((await audited(grant.connectionId, INITIALIZED)).length, 1);
  });

  it("records remote reads once per tool and group, and starts a new group after reconnecting", async () => {
    const grant = await authorizeRemote();
    const client = await connectRemote(grant);
    await client.listTools();
    assert.equal((await audited(grant.connectionId, READ)).length, 0, "listing tools reads no workspace data");
    for (let index = 0; index < 5; index++) await call(client, "tt_list_tokens", { limit: 1 });
    await call(client, "tt_get_token", { tokenId: inventoryToken.id });
    let rows = await audited(grant.connectionId, READ);
    assert.deepEqual(toolsOf(rows), ["tt_get_token", "tt_list_tokens"]);
    assert.deepEqual(rows.find((row) => row.metadata.tool === "tt_list_tokens").metadata, { via: "operator_connection", connection_id: grant.connectionId, transport: "oauth", tool: "tt_list_tokens" });
    await client.close();

    const again = await connectRemote(grant);
    await call(again, "tt_list_tokens");
    await call(again, "tt_list_tokens");
    await again.close();
    rows = await audited(grant.connectionId, READ);
    assert.deepEqual(toolsOf(rows), ["tt_get_token", "tt_list_tokens", "tt_list_tokens"]);
    assert.equal((await audited(grant.connectionId, INITIALIZED)).length, 2);
  });

  it("records local reads through the real adapter, whose handshake the API never sees", async () => {
    const local = await localConnection();
    const client = await connectLocal(local);
    try {
      await client.listTools();
      assert.equal((await audited(local.connectionId)).filter((row) => [INITIALIZED, READ].includes(row.action)).length, 0, "a local handshake leaves nothing to observe");
      await call(client, "tt_list_tokens");
      await call(client, "tt_list_tokens");
    } finally { await client.close(); }
    const restarted = await connectLocal(local);
    try { await call(restarted, "tt_list_tokens"); } finally { await restarted.close(); }

    const rows = await audited(local.connectionId, READ);
    assert.equal(rows.length, 1, "a restarted adapter is indistinguishable and stays in the group");
    assert.equal(rows[0].subject_user_id, manager);
    assert.equal(rows[0].workspace_id, workspace);
    assert.deepEqual(rows[0].metadata, { via: "operator_connection", connection_id: local.connectionId, transport: "connection_credential", tool: "tt_list_tokens" });
    assert.equal((await audited(local.connectionId, INITIALIZED)).length, 0);
  });

  it("groups for one hour and then records again", async () => {
    const [recent, old] = [await localConnection(), await localConnection()];
    await insertPastRead({ connectionId: recent.connectionId, tool: "tt_whoami", minutes: 59 });
    await insertPastRead({ connectionId: old.connectionId, tool: "tt_whoami", minutes: 61 });
    await operatorGet("whoami", recent.credential).expect(200);
    await operatorGet("whoami", old.credential).expect(200);
    assert.equal((await audited(recent.connectionId, READ)).length, 1);
    assert.equal((await audited(old.connectionId, READ)).length, 2);
  });

  it("opens a new group after a handshake even when the server clock moved back", async () => {
    const grant = await authorizeRemote();
    await insertPastRead({ connectionId: grant.connectionId, tool: "tt_whoami", minutes: -30 });
    await operatorGet("whoami", grant.access).expect(200);
    assert.equal((await audited(grant.connectionId, READ)).length, 1);
    await rpc(grant.access, initialize()).expect(200);
    await operatorGet("whoami", grant.access).expect(200);
    assert.equal((await audited(grant.connectionId, READ)).length, 2);
  });

  it("records only reads that were allowed and found", async () => {
    const identityOnly = await localConnection({ scopes: ["mcp:identity:read"] });
    await operatorGet("tokens", identityOnly.credential).expect(403);
    const reader = await localConnection();
    await operatorGet("tokens/9999999999", reader.credential).expect(404);
    await operatorGet("tokens?unknown=1", reader.credential).expect(400);
    await operatorGet("tokens", `ttopc_${"0".repeat(16)}_${"a".repeat(64)}`).expect(401);
    const revoked = await localConnection();
    await connections.revokeConnection({ workspaceId: workspace, connectionId: revoked.connectionId, revokedBy: admin });
    await operatorGet("tokens", revoked.credential).expect(401);
    const expired = await localConnection();
    await pool.query("UPDATE operator_connections SET created_at=NOW()-INTERVAL '2 days',expires_at=NOW()-INTERVAL '1 day' WHERE id=$1", [expired.connectionId]);
    await operatorGet("tokens", expired.credential).expect(401);
    const departed = await user("Departed");
    await pool.query("INSERT INTO workspace_memberships(user_id,workspace_id,role) VALUES($1,$2,'viewer')", [departed, workspace]);
    const lost = await localConnection({ userId: departed });
    await pool.query("DELETE FROM workspace_memberships WHERE user_id=$1 AND workspace_id=$2", [departed, workspace]);
    await operatorGet("tokens", lost.credential).expect(401);
    for (const connection of [identityOnly, reader, revoked, expired, lost]) {
      assert.equal((await audited(connection.connectionId, READ)).length, 0);
    }
    const allowed = await localConnection({ userId: viewer });
    await operatorGet("tokens", allowed.credential).expect(200);
    const [row] = await audited(allowed.connectionId, READ);
    assert.equal(row.subject_user_id, viewer, "the represented user is recorded");
  });

  it("opens one group for parallel first reads and keeps every parallel initialization", async () => {
    const local = await localConnection();
    const answers = await Promise.all(Array.from({ length: 24 }, () => operatorGet("tokens", local.credential)));
    assert.ok(answers.every((answer) => answer.status === 200));
    assert.equal((await audited(local.connectionId, READ)).length, 1);
    const grant = await authorizeRemote();
    await Promise.all(Array.from({ length: 6 }, (_, id) => rpc(grant.access, initialize(id)).expect(200)));
    assert.equal((await audited(grant.connectionId, INITIALIZED)).length, 6);
  });

  it("keeps activity inside its workspace and behind the existing audit roles", async () => {
    const here = await localConnection();
    const there = await localConnection({ userId: outsider, workspaceId: otherWorkspace });
    await operatorGet("tokens", here.credential).expect(200);
    await operatorGet("tokens", there.credential).expect(200);
    for (const reader of [admin, manager]) assert.equal((await audited(here.connectionId, READ, { reader })).length, 1);
    assert.equal((await audited(there.connectionId, READ)).length, 0);
    assert.equal((await audited(here.connectionId, READ, { reader: outsider, workspaceId: otherWorkspace })).length, 0);
    assert.equal((await audited(there.connectionId, READ, { reader: outsider, workspaceId: otherWorkspace })).length, 1);

    const view = `/api/v1/workspaces/${workspace}/audit-events`;
    const exported = `/api/account/export-audit?scope=workspace&workspace_id=${workspace}`;
    const viewerBrowser = await browserFor(viewer);
    for (const url of [view, exported, "/api/audit-events"]) await viewerBrowser.get(url).expect(403);
    // Every member can call this feed, so it hides the activity from viewers.
    const feed = async (reader, eventType) => (await (await browserFor(reader)).get("/api/v1/audit").query({ workspace_id: workspace, limit: 200, ...(eventType ? { event_type: eventType } : {}) }).expect(200)).body.items.map((row) => row.action);
    for (const action of [INITIALIZED, READ]) {
      assert.ok((await feed(manager)).includes(action));
      assert.ok(!(await feed(viewer)).includes(action));
      assert.deepEqual(await feed(viewer, action), []);
    }
    assert.ok((await feed(viewer)).includes("OPERATOR_CONNECTION_CREATED"), "existing events stay as they were");
    const outsiderBrowser = await browserFor(outsider);
    for (const url of [view, exported]) await outsiderBrowser.get(url).expect(403);
    await request(server).get(view).expect(401);
    await operatorGet("../workspaces/" + workspace + "/audit-events", here.credential).expect(403);
  });

  it("leaves write events as they were, without a read event beside them", async () => {
    const writer = await localConnection({ scopes: ["mcp:tokens:read", "mcp:inventory:import"], roleCeiling: "workspace_manager" });
    const post = (route, body) => request(server).post("/api/v1/operator/" + route).auth(writer.credential, { type: "bearer" }).send(body);
    const record = { name: BODY_NAME, type: "api_key", category: "key_secret", expiresAt: "2027-12-01", location: "manual:activity-import" };
    const preview = await post("inventory/preview", { records: [record] }).expect(200);
    const body = { planId: preview.body.planId, planHash: preview.body.planHash, requestId: crypto.randomUUID() };
    const imported = await post("inventory/import", body);
    assert.ok([200, 201].includes(imported.status), JSON.stringify(imported.body));
    assert.equal((await post("inventory/import", body)).body.replayed, true);
    const rows = await audited(writer.connectionId);
    assert.deepEqual(rows.map((row) => row.action).filter((action) => action !== "OPERATOR_CONNECTION_CREATED"), ["TOKEN_CREATED"]);
    assert.equal(rows.find((row) => row.action === "TOKEN_CREATED").metadata.request_id, body.requestId);
  });

  it("keeps serving when the audit write fails, while audited changes still roll back", async () => {
    const reader = await localConnection();
    const grant = await authorizeRemote();
    const writer = await localConnection({ scopes: ["mcp:tokens:read", "mcp:inventory:import"], roleCeiling: "workspace_manager" });
    const post = (route, body) => request(server).post("/api/v1/operator/" + route).auth(writer.credential, { type: "bearer" }).send(body);
    const preview = await post("inventory/preview", { records: [{ name: "unaudited", type: "api_key", category: "key_secret", expiresAt: "2027-12-01", location: "manual:unaudited" }] }).expect(200);
    const suffix = crypto.randomBytes(6).toString("hex");
    // Scoped to this workspace: other suites share the database.
    await pool.query(`CREATE FUNCTION refuse_audit_${suffix}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused % ', NEW.metadata; END $$`);
    try {
      await pool.query(`CREATE TRIGGER refuse_audit_${suffix} BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.workspace_id = '${workspace}') EXECUTE FUNCTION refuse_audit_${suffix}()`);
      logged.length = 0;
      await operatorGet("tokens", reader.credential).expect(200);
      await rpc(grant.access, initialize()).expect(200);
      const failures = logged.filter((entry) => entry.includes("Operator activity audit write failed"));
      assert.equal(failures.length, 2);
      assert.ok(failures.every((entry) => !entry.includes("refused") && !entry.includes("connection_id")));
      assert.equal((await post("inventory/import", { planId: preview.body.planId, planHash: preview.body.planHash, requestId: crypto.randomUUID() })).status, 500);
      assert.equal((await pool.query("SELECT 1 FROM tokens WHERE workspace_id=$1 AND name='unaudited'", [workspace])).rowCount, 0);
    } finally {
      await pool.query(`DROP FUNCTION refuse_audit_${suffix}() CASCADE`);
    }
    await operatorGet("tokens", reader.credential).expect(200);
    assert.equal((await audited(reader.connectionId, READ)).length, 1, "recording resumes with the next read");
  });

  it("finishes the read while the pool is full and returns the late checkout unused", async () => {
    const { connectionId } = await localConnection();
    const held = [];
    try {
      for (let i = 0; i < pool.options.max; i++) held.push(await pool.connect());
      logged.length = 0;
      const started = Date.now();
      await activity.recordRead({
        operator: { workspaceId: workspace, connectionId, userId: manager },
        route: "/api/v1/operator/tokens",
        transport: "connection_credential",
      });
      assert.ok(Date.now() - started < 3000);
      assert.equal(logged.filter((entry) => entry.includes("AUDIT_POOL_TIMEOUT")).length, 1);
    } finally {
      for (const client of held) client.release();
    }
    assert.equal((await audited(connectionId, READ)).length, 0);
    assert.equal(pool.waitingCount, 0);
    assert.equal(pool.idleCount, pool.totalCount);
  });

  it("gives up quickly when the audit write has to wait, and leaves the pool usable", async () => {
    const readers = await Promise.all(Array.from({ length: 12 }, () => localConnection()));
    const grant = await authorizeRemote();
    // The audit insert needs a share lock on this row, which workspace changes
    // hold exclusively.
    const holder = await pool.connect();
    const timed = async (work) => {
      const started = Date.now();
      await work;
      return Date.now() - started;
    };
    try {
      await holder.query("BEGIN");
      await holder.query("SELECT 1 FROM workspaces WHERE id=$1 FOR UPDATE", [workspace]);
      logged.length = 0;
      const pending = Promise.all([
        ...readers.map((reader) => timed(operatorGet("tokens", reader.credential).expect(200))),
        timed(rpc(grant.access, initialize()).expect(200)),
      ]);
      await new Promise((resolve) => setTimeout(resolve, 100));
      const unrelated = await timed(pool.query("SELECT 1"));
      const waits = await pending;
      assert.ok(unrelated < 3000, `an unrelated query waited ${unrelated} ms`);
      assert.ok(Math.max(...waits) < 5000, `a request waited ${Math.max(...waits)} ms`);
      // Some readers may time out waiting for a client before they can reach the locked row.
      const failures = logged.filter((entry) => entry.includes("Operator activity audit write failed"));
      assert.equal(failures.length, 13);
      assert.ok(failures.some((entry) => entry.includes("55P03")));
      assert.ok(failures.every((entry) => entry.includes("55P03") || entry.includes("AUDIT_POOL_TIMEOUT")));
    } finally {
      await holder.query("ROLLBACK");
      holder.release();
    }
    await operatorGet("tokens", readers[0].credential).expect(200);
    assert.equal((await audited(readers[0].connectionId, READ)).length, 1, "recording resumes once the lock is gone");
  });

  it("exposes no credential, argument, result or client text in exports or logs", async () => {
    logged.length = 0;
    const grant = await authorizeRemote();
    const client = await connectRemote(grant);
    const listed = await call(client, "tt_list_tokens");
    assert.ok(JSON.stringify(listed).includes(TOKEN_NAME), "the sentinel really was returned to the client");
    await call(client, "tt_list_tokens", { locationContains: ARGUMENT });
    await client.close();
    const local = await localConnection();
    const adapter = await connectLocal(local);
    try { await call(adapter, "tt_list_tokens", { locationContains: ARGUMENT }); } finally { await adapter.close(); }

    const browser = await browserFor(admin);
    const forbidden = [...issuedSecrets, ...issuedSecrets.map(sha256Hex), CLIENT_NAME, TOKEN_NAME, ARGUMENT, "Bearer ", "manual:activity"];
    let total = 0;
    for (const action of [INITIALIZED, READ]) {
      const exported = await browser.get("/api/account/export-audit").query({ scope: "workspace", workspace_id: workspace, action }).expect(200);
      const items = exported.body.items || exported.body.events || exported.body;
      assert.ok(Array.isArray(items) && items.length > 0);
      total += items.length;
      for (const item of items) {
        assert.equal(item.action, action);
        assert.ok(item.occurred_at && item.workspace_id === workspace && item.subject_user_id && item.metadata.connection_id);
        assert.deepEqual(Object.keys(item.metadata).sort(), action === READ ? ["connection_id", "tool", "transport", "via"] : ["connection_id", "handshake", "transport", "via"]);
      }
      for (const text of forbidden) assert.ok(!exported.text.includes(text), "an exported row contains a forbidden value");
    }
    assert.ok(total > 10);
    const logs = logged.join("\n");
    for (const text of forbidden) assert.ok(!logs.includes(text), "a log line contains a forbidden value");
  });
});
