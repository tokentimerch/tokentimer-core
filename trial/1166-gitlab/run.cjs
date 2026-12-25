"use strict";
// Disposable check: auto-sync against a real GitLab CE server.
// ROOT selects the source tree. MODE=baseline records the assets of a scheduled run;
// MODE=candidate compares a scheduled and a requested run with that record.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn, execFile } = require("node:child_process");
// Asynchronous: a blocked event loop lets this script's own API connections expire.
const run = require("node:util").promisify(execFile);

const root = path.resolve(process.env.ROOT || ".");
const { MODE, GITLAB_URL, GITLAB_TOKEN, BASELINE } = process.env;
process.env.SESSION_SECRET = "trial-session-secret-trial-session-secret";
process.env.WORKER_API_KEY = "trial-worker-key";
const express = require(path.join(root, "apps/api/node_modules/express"));
const { pool } = require(path.join(root, "apps/api/db/database"));
const settings = require(path.join(root, "apps/api/services/systemSettings"));

const results = [];
const record = (name, detail) => { results.push(`PASS ${name}: ${detail}`); console.log(`RESULT PASS ${name}: ${detail}`); };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function until(what, check, timeoutMs = 120_000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) { const value = await check(); if (value) return value; await sleep(100); }
  throw new Error(`Timed out waiting for ${what}`);
}
async function gitlab(method, route, { body, token = GITLAB_TOKEN } = {}) {
  const response = await fetch(`${GITLAB_URL}/api/v4${route}`, {
    method, headers: { "PRIVATE-TOKEN": token, "Content-Type": "application/json" }, body: body && JSON.stringify(body),
  });
  const text = await response.text();
  assert.ok(response.ok, `${method} ${route} -> ${response.status}`);
  return text ? JSON.parse(text) : null;
}

let apiUrl; let userId; const children = new Set();
function worker(args) {
  const child = spawn(process.execPath, args, {
    cwd: path.join(root, "apps/worker"),
    env: { ...process.env, API_URL: apiUrl, ENABLE_METRICS: "false", WORKER_AUTO_SYNC_CRON: "0 0 1 1 *" },
  });
  const entry = { child, output: "" };
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => { entry.output += chunk; });
  entry.exited = new Promise((resolve) => child.once("exit", resolve));
  children.add(child);
  return entry;
}
async function workspace(token = GITLAB_TOKEN) {
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'GitLab trial', $2)", [id, userId]);
  await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1,$2,'admin')", [id, userId]);
  const { rows } = await pool.query(`INSERT INTO auto_sync_configs
    (workspace_id, provider, credentials_encrypted, scan_params, connection_key, created_by, next_sync_at, cleanup_obsolete)
    VALUES ($1, 'gitlab', $2, $3, 'Trial', $4, NOW() + INTERVAL '1 day', TRUE) RETURNING *`,
  [id, settings.encrypt(JSON.stringify({ baseUrl: GITLAB_URL, token })),
    { include: { tokens: true, keys: true }, filters: { includePATs: true, includeProjectTokens: true, includeGroupTokens: true, includeDeployTokens: true, includeSSHKeys: true } }, userId]);
  return rows[0];
}
async function assets(config) {
  const { rows } = await pool.query("SELECT * FROM tokens WHERE workspace_id = $1", [config.workspace_id]);
  const drop = /^(id|workspace_id|user_id|created_by|created_at|updated_at|imported_at|last_seen.*|scan_id|last_scan.*|.*_config_id|auto_sync.*|contact_group.*|import.*|.*sync.*|last_used|source_observed_at)$/;
  return rows.map((row) => Object.fromEntries(Object.entries(row).filter(([key]) => !drop.test(key))))
    .map((row) => JSON.stringify(row)).sort();
}
const runs = async (config) => (await pool.query("SELECT * FROM auto_sync_runs WHERE config_id_snapshot = $1 ORDER BY generation", [config.id])).rows;
async function schedule(config) {
  const generation = (await runs(config)).length + 1;
  await pool.query("UPDATE auto_sync_configs SET next_sync_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [config.id]);
  const exit = await worker(["src/auto-sync-worker.js"]).exited;
  return { exit, run: (await runs(config)).find((run) => Number(run.generation) === generation) };
}
async function request(config) {
  const response = await fetch(`${apiUrl}/api/v1/workspaces/${config.workspace_id}/auto-sync/${config.id}/run`, { method: "POST" });
  const body = await response.json();
  assert.equal(response.status, 200, JSON.stringify(body));
  const run = await until("the requested run", async () =>
    (await runs(config)).find((item) => item.generation === body.run_generation && item.status !== "running"));
  return { body, run, delay: new Date(run.started_at) - new Date(body.requested_at) };
}
const names = (list) => list.map((item) => JSON.parse(item).name);

async function main() {
  userId = (await pool.query(`INSERT INTO users(email, display_name, email_verified, password_hash)
    VALUES ($1, 'Trial', TRUE, 'test-only-hash') RETURNING id`, [`trial-${crypto.randomUUID()}@example.test`])).rows[0].id;
  await pool.query("UPDATE auto_sync_feature_state SET multi_config_enabled = TRUE WHERE id = TRUE");
  const app = express();
  app.use(express.json({ limit: "5mb" }));
  app.use((req, _res, next) => {
    const internal = req.get("Authorization") === `Bearer ${process.env.WORKER_API_KEY}`;
    req.user = internal ? null : { id: userId, email_verified: true };
    req.isAuthenticated = () => !internal;
    next();
  });
  app.use(require(path.join(root, "apps/api/routes/admin")));
  app.use(require(path.join(root, "apps/api/routes/integrations")));
  const server = http.createServer(app);
  apiUrl = await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`)));
  console.log("GitLab version", (await gitlab("GET", "/version")).version);

  const scheduled = await workspace();
  const first = await schedule(scheduled);
  assert.equal(first.exit, 0); assert.equal(first.run.status, "success");
  const expected = await assets(scheduled);
  assert.ok(expected.length >= 5, `only ${expected.length} assets`);
  if (MODE === "baseline") {
    fs.writeFileSync(BASELINE, JSON.stringify(expected));
    record("scheduled run on main", `${expected.length} assets: ${names(expected).join(", ")}`);
    return;
  }
  assert.deepEqual(expected, JSON.parse(fs.readFileSync(BASELINE, "utf8")));
  record("scheduled run on the candidate gives the assets of main", `${expected.length} identical assets`);

  const listener = worker(["src/runner.js", "auto-sync"]);
  await until("the listener", () => listener.output.includes("Auto-sync request listener ready"));
  const asked = await workspace();
  const sample = await request(asked);
  assert.equal(sample.run.status, "success"); assert.equal(sample.run.trigger, "manual");
  assert.deepEqual(await assets(asked), expected);
  record("a requested run gives the same assets as a scheduled run", `${expected.length} assets, started after ${sample.delay} ms`);

  const delays = [];
  for (let i = 0; i < 10; i += 1) delays.push((await request(asked)).delay);
  assert.ok(Math.max(...delays) < 5_000); assert.deepEqual(await assets(asked), expected);
  record("ten more requests create no duplicate", `start delays ${delays.join(" ")} ms`);

  // A token removed in GitLab disappears through the same cleanup in both cases.
  const project = (await gitlab("GET", "/projects?search=trial-project"))[0];
  const token = (await gitlab("GET", `/projects/${project.id}/access_tokens?state=active`))[0];
  await gitlab("DELETE", `/projects/${project.id}/access_tokens/${token.id}`);
  assert.equal((await request(asked)).run.status, "success");
  assert.equal((await schedule(scheduled)).run.status, "success");
  const after = await assets(asked);
  assert.deepEqual(after, await assets(scheduled));
  assert.equal(after.length, expected.length - 1);
  record("a revoked project token leaves the inventory in both cases", `${expected.length} -> ${after.length} assets`);

  // Revoked credential: same failure for both triggers, no credential in it, inventory kept.
  const limited = (await gitlab("POST", "/users/1/personal_access_tokens", { body: {
    name: "Short lived reader", scopes: ["api"], expires_at: new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10) } }));
  const [one, two] = [await workspace(limited.token), await workspace(limited.token)];
  assert.equal((await request(one)).run.status, "success"); assert.equal((await schedule(two)).run.status, "success");
  const kept = (await assets(one)).length;
  await gitlab("DELETE", `/personal_access_tokens/${limited.id}`);
  const [bad, badScheduled] = [(await request(one)).run, (await schedule(two)).run];
  assert.equal(bad.status, "failed"); assert.equal(badScheduled.status, "failed");
  assert.equal(bad.error_text, badScheduled.error_text); assert.ok(!JSON.stringify(bad).includes(limited.token));
  assert.ok(!listener.output.includes(limited.token));
  assert.equal((await assets(one)).length, kept);
  record("a revoked credential fails the same way for both triggers", `${bad.error_text} | ${kept} assets kept`);

  // GitLab stopped, then started again.
  await run("docker", ["stop", "-t", "30", "gitlab"]);
  const down = (await request(asked)).run;
  assert.equal(down.status, "failed"); assert.deepEqual(await assets(asked), after);
  await run("docker", ["start", "gitlab"]);
  await until("GitLab to answer", async () => {
    try { await gitlab("GET", "/version"); await gitlab("GET", "/projects"); return true; } catch { await sleep(3000); return false; }
  }, 600_000);
  const back = await request(asked);
  assert.equal(back.run.status, "success"); assert.deepEqual(await assets(asked), after);
  assert.equal(listener.child.exitCode, null);
  record("GitLab down then up", `failed with "${down.error_text}", then success after ${back.delay} ms; nothing deleted`);
}

main().then(() => 0, (error) => { console.error("RESULT FAIL", error); return 1; }).then((code) => {
  for (const child of children) child.kill("SIGKILL");
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### ${MODE}: ${code ? "FAILED" : "passed"}\n\n${results.map((line) => `- ${line}`).join("\n")}\n\n`);
  }
  process.exit(code);
});
