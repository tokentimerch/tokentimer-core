"use strict";

// Runs the real API routes, a separate worker process and a synthetic GitLab
// server against a migrated, disposable database (name ending in _issue71_test).
// The worker's schedule is at least 30 minutes away, so every run seen here was
// started by a request and not by a scheduled pass.
const { before, beforeEach, after, afterEach, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const path = require("node:path");
const { spawn } = require("node:child_process");
const express = require("../../apps/api/node_modules/express");

process.env.SESSION_SECRET = "auto-sync-requests-session-secret";
process.env.WORKER_API_KEY = "auto-sync-requests-worker-key";
const { pool } = require("../../apps/api/db/database");
const systemSettings = require("../../apps/api/services/systemSettings");

const PROVIDER_TOKEN = "synthetic-provider-credential";
const WORKER_APPLICATION_NAME = "auto-sync-requests-test-worker";
const workerDir = path.resolve(__dirname, "../../apps/worker");
const listen = (server) => new Promise((resolve) => {
  server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`));
});

let api, apiUrl, provider, users, workspaceId;
const workers = new Set();

// Synthetic GitLab. `gate` holds scans open so tests can act during a run.
function createProvider() {
  const state = { status: 200, gate: null, activeScans: 0, maxActiveScans: 0, scans: 0 };
  const server = http.createServer(async (req, res) => {
    const { pathname, searchParams } = new URL(req.url, "http://localhost");
    res.setHeader("Content-Type", "application/json");
    if (pathname === "/api/v4/user") {
      state.scans += 1;
      state.activeScans += 1;
      state.maxActiveScans = Math.max(state.maxActiveScans, state.activeScans);
      await state.gate;
      state.activeScans -= 1;
      res.statusCode = state.status;
      res.end(JSON.stringify(state.status === 200
        ? { id: 17, username: "owner", is_admin: false }
        : { message: `denied ${PROVIDER_TOKEN}` }));
      return;
    }
    const firstPage = Number(searchParams.get("page") || 1) === 1;
    res.end(JSON.stringify(pathname === "/api/v4/personal_access_tokens" && firstPage
      ? [{ id: 42, user_id: 17, name: "Deploy token", active: true, expires_at: "2099-01-01", scopes: ["read_api"] }]
      : []));
  });
  return { server, state };
}

function hold() {
  let release;
  provider.state.gate = new Promise((resolve) => { release = resolve; });
  return () => { provider.state.gate = null; release(); };
}

function startWorker(args = ["src/runner.js", "auto-sync"]) {
  const later = new Date(Date.now() + 45 * 60_000);
  const child = spawn(process.execPath, args, {
    cwd: workerDir,
    env: { ...process.env, API_URL: apiUrl, NO_PROXY: "127.0.0.1", ENABLE_METRICS: "false",
      PGAPPNAME: WORKER_APPLICATION_NAME,
      WORKER_AUTO_SYNC_CRON: `${later.getMinutes()} ${later.getHours()} * * *` },
  });
  const worker = { child, output: "" };
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (chunk) => { worker.output += chunk; });
  }
  worker.exited = new Promise((resolve) => child.once("exit", resolve));
  workers.add(worker);
  worker.ready = (times = 1) => until(`the listener to connect (${times})`, () =>
    worker.output.split("Auto-sync request listener ready").length > times);
  worker.kill = async () => {
    child.kill("SIGKILL");
    await worker.exited;
    workers.delete(worker);
  };
  return worker;
}
// Same effect on the worker as a PostgreSQL restart or failover.
async function closeWorkerConnections() {
  return (await pool.query(
    `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
      WHERE datname = current_database() AND application_name = $1`,
    [WORKER_APPLICATION_NAME])).rowCount;
}
const waitingWorker = async () => (await pool.query(
  `SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
    AND application_name = $1 AND wait_event_type = 'Lock'`,
  [WORKER_APPLICATION_NAME])).rowCount > 0;
const runScheduledPass = () => startWorker(["src/auto-sync-worker.js"]).exited;

async function until(what, check, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`Timed out waiting for ${what}`);
}

async function createWorkspace() {
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'Requests test', $2)", [id, users.admin]);
  for (const [role, userId] of Object.entries(users)) {
    if (role === "outsider") continue;
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1,$2,$3)", [id, userId, role]);
  }
  return id;
}

async function configuration({ workspace = workspaceId, due = false } = {}) {
  const { rows } = await pool.query(`INSERT INTO auto_sync_configs
    (workspace_id, provider, credentials_encrypted, scan_params, connection_key, created_by, next_sync_at)
    VALUES ($1, 'gitlab', $2, $3, $4, $5, NOW() + CASE WHEN $6 THEN INTERVAL '-1 minute' ELSE INTERVAL '1 day' END)
    RETURNING *`,
  [workspace, systemSettings.encrypt(JSON.stringify({ baseUrl: provider.url, token: PROVIDER_TOKEN })),
    { include: { tokens: true, keys: false }, filters: { includePATs: true } },
    `Config ${crypto.randomUUID()}`, users.admin, due]);
  return rows[0];
}

async function call(method, config, suffix = "", { as = "admin", body, workspace = config.workspace_id } = {}) {
  const response = await fetch(`${apiUrl}/api/v1/workspaces/${workspace}/auto-sync/${config.id}${suffix}`, {
    method, headers: { "Content-Type": "application/json", "x-test-user": as },
    body: body && JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}
const requestRun = (config, options) => call("POST", config, "/run", options);

async function history(config) {
  const { rows } = await pool.query(
    "SELECT * FROM auto_sync_runs WHERE config_id_snapshot = $1 ORDER BY generation", [config.id]);
  return rows;
}
const runOf = (config, generation, status) => until(`run ${generation} to be ${status}`, async () =>
  (await history(config)).find((run) => run.generation === String(generation) && run.status === status));
async function tokens(workspace = workspaceId) {
  return (await pool.query("SELECT * FROM tokens WHERE workspace_id = $1", [workspace])).rows;
}
const delayMs = (reply, run) => new Date(run.started_at) - new Date(reply.body.requested_at);

describe("Requested auto-sync runs", { concurrency: false }, () => {
  before(async () => {
    assert.match(process.env.DB_NAME || "", /_issue71_test$/, "Use a disposable issue71 test database");
    users = {};
    for (const role of ["admin", "workspace_manager", "viewer", "outsider"]) {
      users[role] = (await pool.query(`INSERT INTO users(email, display_name, email_verified, password_hash)
        VALUES ($1, 'Requests test', TRUE, 'test-only-hash') RETURNING id`,
      [`requests-${crypto.randomUUID()}@example.test`])).rows[0].id;
    }
    await pool.query("UPDATE auto_sync_feature_state SET multi_config_enabled = TRUE WHERE id = TRUE");
    const app = express();
    app.use(express.json({ limit: "5mb" }));
    app.use((req, _res, next) => {
      const worker = req.get("Authorization") === `Bearer ${process.env.WORKER_API_KEY}`;
      req.user = worker ? null : { id: users[req.get("x-test-user")], email_verified: true };
      req.isAuthenticated = () => !worker;
      next();
    });
    app.use(require("../../apps/api/routes/admin"));
    app.use(require("../../apps/api/routes/integrations"));
    api = http.createServer(app);
    apiUrl = await listen(api);
    provider = createProvider();
    provider.url = await listen(provider.server);
  });
  beforeEach(async () => {
    Object.assign(provider.state, { status: 200, gate: null, activeScans: 0, maxActiveScans: 0, scans: 0 });
    workspaceId = await createWorkspace();
  });
  afterEach(async () => {
    for (const worker of [...workers]) await worker.kill();
    await pool.query("DELETE FROM workspaces WHERE created_by = $1", [users.admin]);
  });
  after(async () => {
    for (const server of [api, provider.server]) {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
    await pool.end();
  });

  it("starts long before the next scheduled pass and leaves scheduled work to it", async () => {
    const config = await configuration();
    const scheduled = await configuration({ due: true });
    await startWorker().ready();

    const reply = await requestRun(config);
    assert.equal(reply.status, 200);
    assert.equal(reply.body.state, "starting");
    assert.equal(reply.body.active_run, null);
    const run = await runOf(config, reply.body.run_generation, "success");
    assert.equal(run.trigger, "manual");
    assert.ok(delayMs(reply, run) < 5_000, `started after ${delayMs(reply, run)} ms`);
    console.log(`# start delay: ${delayMs(reply, run)} ms`);
    assert.equal((await tokens()).length, 1);
    assert.deepEqual(await history(scheduled), [], "a due schedule still belongs to the scheduled pass");

    assert.equal(await runScheduledPass(), 0);
    assert.equal((await runOf(scheduled, 1, "success")).trigger, "schedule");
    assert.equal((await tokens()).length, 1, "both triggers import the same identity");
  });

  it("queues requests made during a run into one run that starts when it ends", async () => {
    const config = await configuration();
    await startWorker().ready();
    const release = hold();
    await requestRun(config);
    const first = await runOf(config, 1, "running");

    const replies = await Promise.all([requestRun(config), requestRun(config), requestRun(config)]);
    for (const reply of replies) {
      assert.equal(reply.body.state, "queued");
      assert.equal(reply.body.active_run.run_id, first.run_id);
      assert.equal(reply.body.run_generation, "2");
    }
    release();
    const second = await runOf(config, 2, "success");
    const [finished] = await history(config);
    assert.ok(second.started_at - finished.finished_at < 5_000);
    assert.equal((await history(config)).length, 2);
    assert.equal(provider.state.maxActiveScans, 1);
    assert.equal((await tokens()).length, 1);
  });

  it("never runs a request and a scheduled pass for one configuration at the same time", async () => {
    const config = await configuration({ due: true });
    await startWorker().ready();
    const [, ...replies] = await Promise.all([
      runScheduledPass(), requestRun(config), requestRun(config), runScheduledPass(),
    ]);
    const last = Math.max(...replies.filter((reply) => reply?.body).map((reply) => Number(reply.body.run_generation)));
    await runOf(config, last, "success");
    const runs = await history(config);
    assert.ok(runs.every((run) => run.status === "success"), JSON.stringify(runs.map((run) => run.status)));
    assert.deepEqual(runs.map((run) => Number(run.generation)), runs.map((_, index) => index + 1));
    assert.equal(provider.state.maxActiveScans, 1);
    assert.equal(provider.state.scans, runs.length);
    assert.equal((await tokens()).length, 1);
  });

  it("reports a provider failure exactly like a scheduled run, without the credential", async () => {
    provider.state.status = 401;
    const requested = await configuration();
    const scheduled = await configuration({ due: true });
    const worker = startWorker();
    await worker.ready();
    await requestRun(requested);
    const failed = await runOf(requested, 1, "failed");
    assert.equal(await runScheduledPass(), 0);
    const expected = await runOf(scheduled, 1, "failed");
    assert.ok(failed.error_text);
    assert.equal(failed.error_text, expected.error_text);

    const { rows } = await pool.query(`SELECT id, last_sync_status, last_sync_error, consecutive_failures
      FROM auto_sync_configs WHERE workspace_id = $1`, [workspaceId]);
    const outcome = (id) => { const { id: _id, ...row } = rows.find((item) => item.id === id); return row; };
    assert.deepEqual(outcome(requested.id), outcome(scheduled.id));
    assert.equal(outcome(requested.id).last_sync_status, "failed");
    const audit = await pool.query("SELECT action, metadata FROM audit_events WHERE workspace_id = $1", [workspaceId]);
    assert.ok(audit.rows.some((event) => event.action === "AUTO_SYNC_TRIGGERED"));
    for (const text of [worker.output, JSON.stringify(rows), JSON.stringify(audit.rows), JSON.stringify(await history(requested))]) {
      assert.ok(!text.includes(PROVIDER_TOKEN));
    }

    provider.state.status = 200;
    const retry = await requestRun(requested);
    await runOf(requested, retry.body.run_generation, "success");
  });

  for (const [change, apply] of [
    ["edit", (config) => call("PUT", config, "", { body: { scan_params: { maxItems: 5 } } })],
    ["disable", (config) => call("PUT", config, "", { body: { enabled: false } })],
    ["delete", (config) => call("DELETE", config)],
  ]) {
    it(`discards the result of a requested run after ${change}`, async () => {
      const config = await configuration();
      const worker = startWorker();
      await worker.ready();
      const release = hold();
      await requestRun(config);
      await runOf(config, 1, "running");
      assert.equal((await apply(config)).status, 200);
      release();
      await until("the stale run to stop", () => worker.output.includes("Auto-sync gitlab failed"));
      assert.equal((await history(config))[0].status, "superseded");
      assert.deepEqual(await tokens(), []);
      const { rows } = await pool.query("SELECT last_sync_at FROM auto_sync_configs WHERE id = $1", [config.id]);
      assert.ok(rows.every((row) => row.last_sync_at === null));
    });
  }

  it("keeps a request made while no worker runs, and recovers a run whose worker died", async () => {
    const config = await configuration();
    assert.equal((await requestRun(config)).body.state, "starting");
    assert.deepEqual(await history(config), [], "nothing is reported as running before a worker claims it");

    const release = hold();
    const worker = startWorker();
    const interrupted = await runOf(config, 1, "running");
    await worker.kill();
    release();
    await startWorker().ready();
    const reply = await requestRun(config);
    assert.equal(reply.body.state, "queued", "the lease still protects the interrupted run");
    await pool.query("UPDATE auto_sync_configs SET lease_until = NOW() - INTERVAL '1 second' WHERE id = $1", [config.id]);
    // No notification announces an expired lease; the listener's sweep finds it.
    const recovered = await runOf(config, 2, "success");
    assert.equal(recovered.trigger, "manual");
    assert.equal((await history(config)).find((run) => run.run_id === interrupted.run_id).status, "superseded");
    assert.equal((await tokens()).length, 1);
  });

  it("keeps the worker and its active run when PostgreSQL closes every connection", async () => {
    const active = await configuration();
    const next = await configuration();
    const worker = startWorker();
    await worker.ready();
    const release = hold();
    await requestRun(active);
    await runOf(active, 1, "running");
    assert.ok(await closeWorkerConnections() >= 2, "the listener and an idle pool connection");
    await worker.ready(2);
    release();
    assert.equal((await runOf(active, 1, "success")).trigger, "manual");
    const reply = await requestRun(next);
    assert.ok(delayMs(reply, await runOf(next, 1, "success")) < 5_000);
    assert.equal(worker.child.exitCode, null);
  });

  // Locking the row makes the worker wait inside the transaction that records the result.
  async function closeConnectionWhileRecording(config, release) {
    const lock = await pool.connect();
    try {
      await lock.query("BEGIN");
      await lock.query("SELECT 1 FROM auto_sync_configs WHERE id = $1 FOR KEY SHARE", [config.id]);
      release();
      await until("the worker to wait for the row", waitingWorker);
      await closeWorkerConnections();
    } finally {
      await lock.query("ROLLBACK");
      lock.release();
    }
  }

  it("fails the scheduled job when PostgreSQL closes the connection that records the result", async () => {
    provider.state.status = 401;
    const config = await configuration({ due: true });
    const release = hold();
    const job = startWorker(["src/auto-sync-worker.js"]);
    const { run_id: runId } = await runOf(config, 1, "running");
    await closeConnectionWhileRecording(config, release);
    assert.equal(await job.exited, 1);
    assert.match(job.output, new RegExp(
      `Auto-sync run stopped unexpectedly .*"provider":"gitlab","runId":"${runId}".*"workspace_id":"${workspaceId}"`));
    assert.doesNotMatch(job.output, /Auto-sync worker finished/);
  });

  // A provider failure and a replaced run are normal ends: a CronJob must not report them.
  for (const [end, status, setUp] of [
    ["the provider refuses the credential", "failed", () => { provider.state.status = 401; }],
    ["the configuration changes during the run", "superseded", (config) =>
      call("PUT", config, "", { body: { scan_params: { maxItems: 5 } } })],
  ]) {
    it(`ends the scheduled job normally when ${end}`, async () => {
      const config = await configuration({ due: true });
      const release = hold();
      const job = startWorker(["src/auto-sync-worker.js"]);
      await runOf(config, 1, "running");
      await setUp(config);
      release();
      assert.equal(await job.exited, 0);
      assert.equal((await history(config))[0].status, status);
      assert.match(job.output, /Auto-sync worker finished/);
      assert.doesNotMatch(job.output, /stopped unexpectedly/);
    });
  }

  it("keeps the worker when PostgreSQL closes a connection inside a transaction", async () => {
    provider.state.status = 401;
    const config = await configuration();
    const worker = startWorker();
    await worker.ready();
    const release = hold();
    await requestRun(config);
    await runOf(config, 1, "running");
    await closeConnectionWhileRecording(config, release);
    await worker.ready(2);
    provider.state.status = 200;
    assert.equal((await requestRun(config)).body.state, "queued", "the lease still protects the interrupted run");
    await pool.query("UPDATE auto_sync_configs SET lease_until = NOW() - INTERVAL '1 second' WHERE id = $1", [config.id]);
    await runOf(config, 2, "success");
    assert.equal(worker.child.exitCode, null);
    assert.equal((await tokens()).length, 1);
  });

  it("applies roles and workspace boundaries before saving a request", async () => {
    const config = await configuration();
    const otherWorkspace = await createWorkspace();
    const otherConfig = await configuration({ workspace: otherWorkspace });
    const pending = async () => (await pool.query(
      "SELECT pending_manual_run FROM auto_sync_configs WHERE id = $1", [config.id])).rows[0].pending_manual_run;

    assert.equal((await requestRun(config, { as: "viewer" })).status, 403);
    assert.notEqual((await requestRun(config, { as: "outsider" })).status, 200);
    assert.equal((await requestRun(config, { workspace: otherWorkspace })).status, 404);
    await pool.query("UPDATE auto_sync_configs SET enabled = FALSE WHERE id = $1", [config.id]);
    assert.equal((await requestRun(config)).status, 404);
    assert.equal(await pending(), false);
    await pool.query("UPDATE auto_sync_configs SET enabled = TRUE WHERE id = $1", [config.id]);

    await startWorker().ready();
    const replies = await Promise.all([requestRun(config, { as: "workspace_manager" }), requestRun(otherConfig)]);
    assert.deepEqual(replies.map((reply) => reply.status), [200, 200]);
    await Promise.all([runOf(config, 1, "success"), runOf(otherConfig, 1, "success")]);
    assert.equal((await tokens(workspaceId)).length, 1);
    assert.equal((await tokens(otherWorkspace)).length, 1);
  });
});
