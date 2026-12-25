"use strict";
// Upgrade on one Linux host: 0.23.0 API images and the 0.23.0 agent, then the candidate API, workers and agent,
// then the documented way back: the 0.23.0 API on the backup taken before the upgrade, with the updated agent.
const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const repo = path.resolve(__dirname, "../..");
const API = "http://127.0.0.1:4000";
const MAILPIT = "http://127.0.0.1:8025";
const OLD_API = "ghcr.io/tokentimerch/tokentimer-core-api:0.23.0";
const OLD_WORKER = "ghcr.io/tokentimerch/tokentimer-core-worker:0.23.0";
const OLD_PACKAGE = process.env.OLD_AGENT_PACKAGE_DIR;
const NEW_PACKAGE = process.env.TRIAL_PACKAGE_DIR;
const INITIAL_GROUPS = (process.env.AGENT_GROUPS ?? "host-team").split(",").filter(Boolean);
const OUTAGE_GROUPS = (process.env.OUTAGE_GROUPS ?? "web-team").split(",").filter(Boolean);
const CERT_DIR = "/etc/ssl/trial-certificates";
const DEAD_GROUP = process.env.DEAD_GROUP === "true";
const TRIAL = process.env.TRIAL_NAME || "upgrade";
const suffix = crypto.randomBytes(3).toString("hex");
const env = {
  NODE_ENV: "test", DB_HOST: "127.0.0.1", DB_PORT: "5432", DB_USER: "tokentimer", DB_PASSWORD: "qualification-local-only", DB_NAME: "certops_qualification",
  TEST_API_URL: API, TT_TEST_DB_PORT: "5432", PORT: "4000", API_URL: API, APP_URL: "http://localhost:5173",
  SESSION_SECRET: "upgrade-session-secret-local-only",
  CERTOPS_ENABLED: "true", CERTOPS_SIGNING_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"), CERTOPS_REGISTRATION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"),
  ADMIN_EMAIL: "admin@localhost.local", ADMIN_PASSWORD: "SecureTest123!@#", ADMIN_NAME: "Test Admin", TT_DEPLOYMENT: "self-hosted",
  LOGIN_RATE_LIMIT_MAX: "10000", LOGIN_EMAIL_RATE_LIMIT_MAX: "10000", DELIVERY_WINDOW_DEFAULT_START: "00:00", DELIVERY_WINDOW_DEFAULT_END: "23:59",
  SMTP_HOST: "127.0.0.1", SMTP_PORT: "1025", SMTP_USER: "", SMTP_PASS: "", SMTP_SECURE: "false", SMTP_REQUIRE_TLS: "false",
  FROM_EMAIL: "noreply@example.test", RECIPIENT_VERIFICATION_MODE: "off",
};
Object.assign(process.env, env);
const { request, TestUtils } = require(path.join(repo, "tests/integration/setup"));
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const dockerFlags = Object.entries(env).flatMap(([key, value]) => ["-e", `${key}=${value}`]);
const docker = (args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
const quietly = (fn) => { try { return fn(); } catch (_) { return ""; } };
const results = [];
const pass = (text) => { results.push(text); console.log(`PASSED: ${text}`); };
const note = (text) => { results.push(`NOTE: ${text}`); console.log(`NOTE: ${text}`); };
async function until(what, check, seconds = 600) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`Timed out: ${what}`);
    await wait(2000);
  }
}
const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

async function collectMails() {
  const list = await (await fetch(`${MAILPIT}/api/v1/messages?limit=500`)).json();
  const out = [];
  for (const item of list.messages || []) {
    const full = await (await fetch(`${MAILPIT}/api/v1/message/${item.ID}`)).json();
    const addresses = (key) => (full[key] || []).map((entry) => String(entry.Address).toLowerCase());
    out.push({ id: item.ID, recipients: [...addresses("To"), ...addresses("Cc"), ...addresses("Bcc")].sort(), text: `${full.Subject}\n${full.Text}` });
  }
  return out;
}
const mailsAbout = async (name) => (await collectMails()).filter((mail) => mail.text.includes(name));

async function runWorkers(kind) {
  for (const script of ["src/queue-manager.js", "src/delivery-worker.js"]) {
    if (kind === "old") {
      docker(["run", "--rm", "--network", "host", ...dockerFlags, "-e", "NODE_ENV=development", "-w", "/app/apps/worker", OLD_WORKER, "node", script]);
    } else {
      execFileSync(process.execPath, [script], { cwd: path.join(repo, "apps/worker"), env: { ...process.env, NODE_ENV: "development" }, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
    }
  }
}

function startOldApi() {
  quietly(() => docker(["rm", "-f", "tt1167-old-api"]));
  docker(["run", "-d", "--name", "tt1167-old-api", "--network", "host", ...dockerFlags, OLD_API]);
}
const stopOldApi = () => quietly(() => docker(["rm", "-f", "tt1167-old-api"]));
let candidateApi = null;
function startCandidateApi() {
  const log = fs.openSync(path.join(os.tmpdir(), "candidate-api.log"), "w");
  candidateApi = spawn(process.execPath, ["index.js"], { cwd: path.join(repo, "apps/api"), stdio: ["ignore", log, log], env: process.env });
}
function stopCandidateApi() {
  if (candidateApi) candidateApi.kill();
  candidateApi = null;
}
const healthy = () => fetch(`${API}/health`).then((r) => r.status === 200, () => false);
const waitHealthy = () => until("API health", healthy, 180);

function createCertificate(name, days) {
  const file = path.join(CERT_DIR, `${name}.pem`);
  const key = path.join(os.tmpdir(), `${name}.key`);
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", String(days), "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`, "-keyout", key, "-out", file]);
  fs.rmSync(key);
  fs.chmodSync(file, 0o644);
}
function installAgent(pkgDir, workspaceId, token) {
  const args = ["--api-url", API, "--allow-insecure-local-http", "--workspace-id", workspaceId, "--no-trust-store"];
  const childEnv = token ? { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: token } : process.env;
  return execFileSync("bash", [path.join(pkgDir, "scripts/install-agent.sh"), ...args], { env: childEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}
function configureDiscovery() {
  const file = "/opt/tokentimer-agent/state/config.json";
  const config = JSON.parse(fs.readFileSync(file, "utf8"));
  config.discovery = { directories: [CERT_DIR], intervalMs: 5000 };
  fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`);
  execFileSync("systemctl", ["restart", "tokentimer-agent"]);
}
const restartAgent = () => execFileSync("systemctl", ["restart", "tokentimer-agent"]);

async function main() {
  fs.mkdirSync(CERT_DIR, { recursive: true });
  docker(["run", "--rm", "--network", "host", ...dockerFlags, OLD_API, "node", "apps/api/migrations/migrate.js"]);
  pass("the 0.23.0 API image migrates the empty database to its own schema");
  startOldApi();
  await waitHealthy();

  const admin = await TestUtils.createAuthenticatedUser();
  const manager = await TestUtils.createAuthenticatedUser();
  const as = (user, method, url) => request(API)[method](url).set("Cookie", user.cookie);
  const workspaceId = await TestUtils.ensureDedicatedTestWorkspace(admin.cookie, "Upgrade qualification");
  await TestUtils.execQuery("INSERT INTO workspace_memberships(user_id,workspace_id,role,invited_by) VALUES($1,$2,'workspace_manager',$3)", [manager.id, workspaceId, admin.id]);
  const groups = [];
  for (const name of ["host-team", "web-team", "workspace-default"]) {
    const contact = await as(admin, "post", `/api/v1/workspaces/${workspaceId}/contacts`).send({ first_name: name, last_name: "On call", details: { email: `${name}@example.test` } }).expect(201);
    groups.push({ id: name, name, email_contact_ids: [String(contact.body.id)] });
  }
  await as(admin, "put", `/api/v1/workspaces/${workspaceId}/alert-settings`).send({ contact_groups: groups, default_contact_group_id: "workspace-default",
    alert_thresholds: [30, 14, 7, 1, 0], delivery_window_start: "00:00", delivery_window_end: "23:59", delivery_window_tz: "UTC" }).expect(200);
  const certops = `/api/v1/workspaces/${workspaceId}/certops`;
  const bootstrap = await as(manager, "post", `${certops}/agent-bootstrap-tokens`).send({ name: `upgrade-${suffix}`, expiresAt: new Date(Date.now() + 3600000).toISOString(),
    downtimeAlertsEnabled: true, contactGroupIds: INITIAL_GROUPS }).expect(201);
  installAgent(OLD_PACKAGE, workspaceId, bootstrap.body.plaintextToken);
  const agentRow = await until("0.23.0 agent heartbeat", async () => (await as(manager, "get", `${certops}/agents`).expect(200)).body.items.find((item) => item.lastSeenAt || item.lastHeartbeatAt));
  assert.deepEqual(agentRow.contactGroupIds, INITIAL_GROUPS);
  const { rows: agentRows } = await TestUtils.execQuery("SELECT id FROM certops_agents WHERE workspace_id=$1", [workspaceId]);
  const agentId = agentRows[0].id;
  configureDiscovery();
  if (DEAD_GROUP) {
    // On 0.23.0 the agent's only group loses its only contact through the API, before any discovery.
    await as(admin, "delete", `/api/v1/workspaces/${workspaceId}/contacts/${groups[0].email_contact_ids[0]}`).expect(200);
    pass("0.23.0: the agent's only group loses its only contact through the API");
  }
  const expectedGroups = DEAD_GROUP ? [] : OUTAGE_GROUPS;
  const expectedMailIds = DEAD_GROUP ? ["workspace-default"] : OUTAGE_GROUPS;
  pass(`0.23.0 agent registered with groups [${INITIAL_GROUPS.join(", ")}] and downtime alerts on`);

  const names = { preDefault: `pre-default-${suffix}.example.test`, preOperator: `pre-operator-${suffix}.example.test`, lateSeven: `late-seven-${suffix}.example.test`,
    lateLong: `late-long-${suffix}.example.test`, postSeven: `post-seven-${suffix}.example.test`, newAgent: `new-agent-${suffix}.example.test`, rollback: `rollback-${suffix}.example.test` };
  const tokenFor = async (name) => {
    const { rows } = await TestUtils.execQuery("SELECT id FROM tokens WHERE workspace_id=$1 AND name LIKE $2", [workspaceId, `%${name}%`]);
    assert.ok(rows.length <= 1, `${name}: ${rows.length} tokens`);
    return rows[0] ? (await as(manager, "get", `/api/tokens/${rows[0].id}`).expect(200)).body : null;
  };
  const emails = (ids) => ids.map((id) => `${id}@example.test`).sort();
  const mailRecipients = async (name) => (await mailsAbout(name)).flatMap((mail) => mail.recipients).sort();

  // Before the upgrade: a default certificate, an operator-chosen group, and an alert already sent.
  createCertificate(names.preDefault, 7);
  const preDefault = await until("0.23.0 discovery of a certificate with default group", () => tokenFor(names.preDefault));
  assert.deepEqual(preDefault.contact_group_ids, []);
  pass("0.23.0 discovery: certificate gets the workspace default (no group), as before the feature");
  createCertificate(names.preOperator, 60);
  const preOperator = await until("0.23.0 discovery of operator certificate", () => tokenFor(names.preOperator));
  const put = await as(manager, "put", `/api/tokens/${preOperator.id}`).send({ contact_group_ids: ["web-team"] });
  note(`PUT token groups: HTTP ${put.status} ${JSON.stringify(put.body).slice(0, 300)}`);
  assert.equal(put.status, 200);
  assert.deepEqual((await tokenFor(names.preOperator)).contact_group_ids, ["web-team"]);
  pass("operator sets web-team on a 0.23.0 certificate");
  await runWorkers("old");
  const baselineDefault = await mailRecipients(names.preDefault);
  assert.deepEqual(baselineDefault, emails(["workspace-default"]));
  pass("0.23.0 alert for the default certificate goes to the workspace default only");

  // The API is stopped; the agent keeps finding certificates and must hold their observations back.
  stopOldApi();
  assert.equal(await healthy(), false);
  createCertificate(names.lateSeven, 7);
  createCertificate(names.lateLong, 60);
  await wait(20000);
  note(`during the outage the agent had groups [${INITIAL_GROUPS.join(", ")}] and found ${names.lateSeven} and ${names.lateLong}`);
  await TestUtils.execQuery("DELETE FROM certops_agent_contact_groups WHERE agent_id=$1 AND workspace_id=$2", [agentId, workspaceId]);
  for (const group of OUTAGE_GROUPS) await TestUtils.execQuery("INSERT INTO certops_agent_contact_groups (agent_id, workspace_id, contact_group_id) VALUES ($1,$2,$3)", [agentId, workspaceId, group]);
  note(`while the API was stopped, agent groups were set by direct SQL to [${OUTAGE_GROUPS.join(", ")}]`);

  // Backup before the upgrade, API and workers stopped, as docs/UPGRADE.md asks.
  const backup = path.join(os.tmpdir(), "pre-upgrade-backup.sql");
  execFileSync("sh", ["-c", `docker exec trial-postgres pg_dump -U ${env.DB_USER} ${env.DB_NAME} > ${backup}`], { stdio: ["ignore", "pipe", "pipe"] });
  assert.ok(fs.statSync(backup).size > 100000, "backup is not empty");
  pass("database backup taken with the 0.23.0 API and workers stopped");

  // Upgrade the control plane: same database, candidate migrations, candidate API and workers.
  const apiDir = path.join(repo, "apps/api");
  execFileSync(process.execPath, ["migrations/migrate.js"], { cwd: apiDir, env: process.env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  pass("candidate migrations run on the 0.23.0 database");
  startCandidateApi();
  await waitHealthy();
  const late = { lateSeven: await until("late certificate after upgrade", () => tokenFor(names.lateSeven)), lateLong: await until("late long certificate", () => tokenFor(names.lateLong)) };
  assert.deepEqual(late.lateSeven.contact_group_ids, expectedGroups, "admission-time groups");
  assert.deepEqual(late.lateLong.contact_group_ids, expectedGroups, "admission-time groups");
  pass(`held-back certificates, found with groups [${INITIAL_GROUPS.join(", ")}], are admitted with the groups at admission [${OUTAGE_GROUPS.join(", ")}]`);
  assert.deepEqual((await tokenFor(names.preDefault)).contact_group_ids, []);
  assert.deepEqual((await tokenFor(names.preOperator)).contact_group_ids, ["web-team"]);
  pass("certificates found before the upgrade keep their groups");
  await runWorkers("candidate");
  assert.deepEqual(await mailRecipients(names.preDefault), baselineDefault);
  assert.deepEqual(await mailRecipients(names.lateSeven), emails(expectedMailIds));
  pass("no alert sent twice for pre-upgrade certificates; held-back alert goes to the admission-time group only");

  // Replay: restart the agent so that it sends its reports again, unchanged.
  const mailsBefore = (await collectMails()).length;
  restartAgent();
  await wait(25000);
  await runWorkers("candidate");
  assert.equal((await collectMails()).length, mailsBefore);
  assert.deepEqual((await tokenFor(names.lateSeven)).contact_group_ids, expectedGroups);
  pass("agent restart and replay of the same reports create no token and send no mail");

  // New certificate after the upgrade takes the agent's current groups.
  createCertificate(names.postSeven, 7);
  await until("post-upgrade certificate", () => tokenFor(names.postSeven));
  await runWorkers("candidate");
  assert.deepEqual((await tokenFor(names.postSeven)).contact_group_ids, expectedGroups);
  assert.deepEqual(await mailRecipients(names.postSeven), emails(expectedMailIds));
  pass("certificate added after the upgrade takes the agent's groups and alerts them");

  // Upgrade the agent package (the same 0.23.0 version number in this candidate).
  const stateBefore = sha256("/opt/tokentimer-agent/state/config.json");
  // Documented for a host that is already enrolled: the value is not used.
  const out = installAgent(NEW_PACKAGE, workspaceId, "ttboot_unused");
  note(`candidate installer output tail: ${out.split(/\r?\n/).filter(Boolean).slice(-3).join(" | ")}`);
  assert.equal(sha256("/opt/tokentimer-agent/state/config.json"), stateBefore);
  pass("candidate agent installer keeps the agent state and configuration");
  createCertificate(names.newAgent, 7);
  await until("certificate found by the updated agent", () => tokenFor(names.newAgent));
  await runWorkers("candidate");
  assert.deepEqual((await tokenFor(names.newAgent)).contact_group_ids, expectedGroups);
  assert.deepEqual(await mailRecipients(names.newAgent), emails(expectedMailIds));
  assert.equal((await TestUtils.execQuery("SELECT count(*)::int AS n FROM certops_agents WHERE workspace_id=$1", [workspaceId])).rows[0].n, 1);
  pass("the updated agent keeps its registration, and a new certificate takes its groups and alerts them");

  // Way back, step 1: the 0.23.0 API refuses the migrated database instead of running on it.
  stopCandidateApi();
  await until("candidate API stopped", async () => !(await healthy()), 60);
  startOldApi();
  const refusal = await until("0.23.0 API refuses the migrated database", async () => {
    assert.equal(await healthy(), false, "the 0.23.0 API must not serve a migrated database");
    const [state, code] = docker(["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", "tt1167-old-api"]).trim().split(" ");
    if (state !== "exited") return null;
    assert.notEqual(code, "0");
    const log = execFileSync("sh", ["-c", "docker logs tt1167-old-api 2>&1"], { encoding: "utf8" });
    return log.match(/Unsupported Core migration history: unknown extension \w+/)?.[0] || log.match(/Migration \d+ is not supported by this build/)?.[0];
  }, 120);
  stopOldApi();
  pass(`the 0.23.0 API image refuses the database migrated by the candidate: "${refusal}"`);

  // Step 2: restore the backup into an empty database, then start the 0.23.0 API.
  const psql = (database, args, input) => execFileSync("docker", ["exec", "-i", "trial-postgres", "psql", "-U", env.DB_USER, `--dbname=${database}`, "--set=ON_ERROR_STOP=1", ...args],
    { input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], maxBuffer: 2 ** 28 });
  psql("postgres", ["-c", `DROP DATABASE ${env.DB_NAME} WITH (FORCE)`]);
  psql("postgres", ["-c", `CREATE DATABASE ${env.DB_NAME} OWNER ${env.DB_USER}`]);
  psql(env.DB_NAME, ["--single-transaction"], fs.readFileSync(backup));
  const foundAfterBackup = [names.lateSeven, names.lateLong, names.postSeven, names.newAgent];
  const { rows: restoredRows } = await TestUtils.execQuery("SELECT name FROM tokens WHERE workspace_id=$1", [workspaceId]);
  assert.equal(restoredRows.length, 2);
  for (const name of foundAfterBackup) assert.ok(!restoredRows.some((row) => row.name.includes(name)), name);
  pass("the backup restores into an empty database with the two certificates known before the upgrade");
  const restoredAt = new Date();
  startOldApi();
  await waitHealthy();
  pass("the 0.23.0 API image starts on the restored database");

  // Step 3: the agent that was already updated talks to the restored 0.23.0 API.
  await until("heartbeat of the updated agent on the restored API", async () => {
    const [row] = (await TestUtils.execQuery("SELECT last_seen_at FROM certops_agents WHERE id=$1", [agentId])).rows;
    return row?.last_seen_at && new Date(row.last_seen_at) > restoredAt;
  }, 180);
  pass("the updated agent sends heartbeats to the restored 0.23.0 API with its existing registration");
  const allBack = async () => { for (const name of foundAfterBackup) if (!(await tokenFor(name))) return false; return true; };
  const withoutRestart = await until("certificates found after the backup", allBack, 120).catch(() => false);
  if (!withoutRestart) { restartAgent(); await until("certificates found after the backup, agent restarted", allBack, 180); }
  note(`certificates found after the backup came back ${withoutRestart ? "without restarting the agent" : "after an agent restart"}`);
  for (const name of foundAfterBackup) assert.deepEqual((await tokenFor(name)).contact_group_ids, []);
  assert.deepEqual((await tokenFor(names.preDefault)).contact_group_ids, []);
  assert.deepEqual((await tokenFor(names.preOperator)).contact_group_ids, ["web-team"]);
  pass("the updated agent reports them again; as in 0.23.0 they use the workspace default, and earlier choices are kept");
  createCertificate(names.rollback, 7);
  await until("certificate added after the way back", () => tokenFor(names.rollback));
  const lateBefore = (await mailsAbout(names.lateSeven)).length;
  await runWorkers("old");
  assert.deepEqual((await tokenFor(names.rollback)).contact_group_ids, []);
  assert.deepEqual(await mailRecipients(names.rollback), emails(["workspace-default"]));
  assert.deepEqual(await mailRecipients(names.preDefault), baselineDefault);
  note(`the restored database does not know the alerts sent after the backup: ${(await mailsAbout(names.lateSeven)).length - lateBefore} new alert for a certificate already alerted by the candidate`);
  pass("a certificate added after the way back alerts the workspace default; nothing is sent twice for certificates alerted before the backup");
  console.log(results.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${TRIAL}\n\n${results.map((line) => `- ${line}`).join("\n")}\n`);
}

main().then(() => { stopCandidateApi(); quietly(() => docker(["rm", "-f", "tt1167-old-api"])); process.exit(0); }, (error) => {
  console.error(error);
  stopCandidateApi();
  try { console.error(fs.readFileSync(path.join(os.tmpdir(), "candidate-api.log"), "utf8").slice(-3000)); } catch (_) {}
  try { console.error(execFileSync("sh", ["-c", "docker logs --tail 150 tt1167-old-api 2>&1"], { encoding: "utf8" })); } catch (_) {}
  quietly(() => docker(["rm", "-f", "tt1167-old-api"]));
  process.exit(1);
});
