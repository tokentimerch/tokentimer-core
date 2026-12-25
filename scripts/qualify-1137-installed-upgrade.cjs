"use strict";
/* Trial only, for a disposable runner. One database and one installed agent go
 * through the published 0.23.0 versions and the candidate, in both directions:
 *   old API + old agent -> new API + old agent -> old agent + new helper
 *   -> new agent -> new agent + old helper -> new agent + old API (rollback)
 *   -> new API again.
 */
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { createRequire } = require("node:module");

const root = path.resolve(__dirname, "..");
const apiRequire = createRequire(path.join(root, "apps/api/package.json"));
const oldPackage = process.env.OLD_AGENT_PACKAGE;
const images = { old: process.env.OLD_API_IMAGE, new: process.env.NEW_API_IMAGE };
const helperName = "bin/tokentimer-observed-revocation-linux-amd64";
const installRoot = "/opt/tokentimer-agent", configPath = `${installRoot}/state/config.json`, installedHelper = `${installRoot}/app/${helperName}`;
const lab = "/etc/tokentimer-revocation-lab", api = "http://localhost:4000";
const print = (label, value) => console.log(`${label}: ${typeof value === "string" ? value : JSON.stringify(value)}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sha = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex").slice(0, 16);

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 300000, ...options });
  assert.equal(result.status, 0, `${command} ${args[0]} failed${options.quiet ? "" : `: ${String(result.stderr || result.stdout).slice(-1500)}`}`);
  return result.stdout;
}
const openssl = (...args) => run("openssl", args, { cwd: lab });
async function eventually(label, check, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs; let last;
  while (Date.now() < deadline) {
    last = await check().catch((error) => error.message);
    if (last === true) return;
    await sleep(500);
  }
  throw new Error(`${label} did not happen: ${JSON.stringify(last)}`);
}

// ---- API containers -------------------------------------------------------
const secrets = { SESSION_SECRET: crypto.randomBytes(48).toString("hex"), CERTOPS_SIGNING_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"), CERTOPS_REGISTRATION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex") };
const apiEnv = { DB_HOST: "127.0.0.1", DB_PORT: "5432", DB_NAME: "tokentimer", DB_USER: "tokentimer", DB_PASSWORD: "password", APP_URL: "http://localhost:5173", API_URL: api, CERTOPS_ENABLED: "true",
  GLOBAL_RATE_LIMIT_MAX: "100000", GLOBAL_SLOWDOWN_DELAY_AFTER: "100000", LOGIN_RATE_LIMIT_MAX: "10000", LOGIN_EMAIL_RATE_LIMIT_MAX: "10000", TRUST_PROXY_HOPS: "1", SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE: "true", ADMIN_EMAIL: "admin@example.test", ADMIN_PASSWORD: "Trial-Only-123!", ADMIN_NAME: "Trial", ...secrets };
const envArgs = () => Object.entries(apiEnv).flatMap(([key, value]) => ["-e", `${key}=${value}`]);
async function startApi(which, { refused = false } = {}) {
  const migrated = spawnSync("docker", ["run", "--rm", "--network", "host", ...envArgs(), images[which], "node", "apps/api/migrations/migrate.js"], { encoding: "utf8", timeout: 300000 });
  print(`migrations of the ${which} image`, { exit: migrated.status, last: String(migrated.stdout + migrated.stderr).trim().split("\n").slice(-2) });
  // The published release refuses a newer schema. The upgrade guide asks for a restored backup.
  assert.equal(migrated.status, refused ? 1 : 0);
  if (refused) assert.match(migrated.stdout + migrated.stderr, /Unsupported Core migration history/);
  if (refused) {
    spawnSync("docker", ["run", "-d", "--name", "trial-api", "--network", "host", ...envArgs(), images[which]], { encoding: "utf8" });
    await eventually("the refused start", async () => run("docker", ["inspect", "-f", "{{.State.Running}}", "trial-api"]).trim() === "false");
    const log = spawnSync("docker", ["logs", "trial-api"], { encoding: "utf8" });
    assert.match(log.stdout + log.stderr, /Unsupported Core migration history/);
    print(`${which} API`, "refuses to start on this database");
    return stopApi();
  }
  run("docker", ["run", "-d", "--name", "trial-api", "--network", "host", ...envArgs(), images[which]], { quiet: true });
  await eventually(`${which} API`, async () => (await fetch(`${api}/health`)).status === 200, 120000)
    .catch((error) => { print("api log", spawnSync("docker", ["logs", "--tail", "40", "trial-api"], { encoding: "utf8" }).stdout); throw error; });
}
const stopApi = () => spawnSync("docker", ["rm", "-f", "trial-api"], { encoding: "utf8" });

// ---- Sessions -------------------------------------------------------------
function session(email, password) {
  const cookies = new Map(); let csrf;
  async function request(route, method = "GET", body) {
    const response = await fetch(new URL(route, api), { method, signal: AbortSignal.timeout(30000),
      headers: { "content-type": "application/json", "x-forwarded-proto": "https", cookie: [...cookies].map(([key, value]) => `${key}=${value}`).join("; "), ...(csrf ? { "x-csrf-token": csrf } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    for (const value of response.headers.getSetCookie()) { const pair = value.split(";", 1)[0], at = pair.indexOf("="); cookies.set(pair.slice(0, at), pair.slice(at + 1)); }
    const text = await response.text();
    let parsed = null; try { parsed = JSON.parse(text); } catch { /* not JSON */ }
    return { status: response.status, body: parsed, text };
  }
  return { request, async login() {
    cookies.clear(); csrf = undefined;
    csrf = (await request("/api/csrf-token")).body.csrfToken;
    const result = await request("/auth/login", "POST", { email, password });
    assert.equal(result.status, 200, `login: ${result.status} ${result.text.slice(0, 200)}`);
    csrf = (await request("/api/csrf-token")).body.csrfToken;
  } };
}

// ---- CA and responders ----------------------------------------------------
function privateAddress() {
  for (const list of Object.values(os.networkInterfaces())) for (const item of list) if (item.family === "IPv4" && !item.internal) return item.address;
  throw new Error("no private address");
}
function serve(handler) {
  const requests = [];
  const server = http.createServer((req, res) => { requests.push(req.url); handler(req, res); });
  return new Promise((resolve) => server.listen(0, "0.0.0.0", () => resolve({ server, requests, port: server.address().port })));
}
function createCa() {
  fs.mkdirSync(path.join(lab, "certs"), { recursive: true, mode: 0o755 });
  fs.mkdirSync(path.join(lab, "private"), { mode: 0o700 });
  fs.writeFileSync(path.join(lab, "index.txt"), ""); fs.writeFileSync(path.join(lab, "crlnumber"), "01\n");
  fs.writeFileSync(path.join(lab, "ca.cnf"), `[ca]\ndefault_ca=lab\n[lab]\ndatabase=${lab}/index.txt\ncrlnumber=${lab}/crlnumber\ncertificate=${lab}/root.pem\nprivate_key=${lab}/private/root.key\ndefault_md=sha256\ndefault_crl_days=2\ncrl_extensions=crl\nunique_subject=no\n[crl]\nauthorityKeyIdentifier=keyid\n`);
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "private/root.key", "-out", "root.pem", "-days", "3", "-subj", "/CN=Upgrade Lab CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature");
}
function issue(name, serial, extension, revoked) {
  const base = `private/${name}`;
  fs.writeFileSync(path.join(lab, `${base}.ext`), `basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${name}.lab.test\nauthorityKeyIdentifier=keyid\n${extension}\n`);
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", `${base}.key`, "-out", `${base}.csr`, "-subj", `/CN=${name}.lab.test`);
  openssl("x509", "-req", "-in", `${base}.csr`, "-CA", "root.pem", "-CAkey", "private/root.key", "-set_serial", String(serial), "-days", "2", "-extfile", `${base}.ext`, "-out", `certs/${name}.pem`);
  openssl("ca", "-config", "ca.cnf", "-valid", `certs/${name}.pem`);
  if (revoked) openssl("ca", "-config", "ca.cnf", "-revoke", `certs/${name}.pem`);
}
const service = (action) => run("systemctl", [action, "tokentimer-agent.service"]);

async function main() {
  assert.equal(process.getuid(), 0);
  assert.equal(process.env.CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST, "1");
  assert.ok(!fs.existsSync(installRoot) && !fs.existsSync(lab));
  const oldInstaller = path.join(oldPackage, "scripts/install-agent.sh"), newInstaller = path.join(root, "packages/agent/scripts/install-agent.sh");
  const oldHelper = path.join(oldPackage, helperName), newHelper = path.join(root, "packages/agent", helperName);
  print("agent packages", { old: JSON.parse(fs.readFileSync(path.join(oldPackage, "package.json"))).version, oldHelper: sha(oldHelper), newHelper: sha(newHelper) });
  assert.notEqual(sha(oldHelper), sha(newHelper));
  const servers = []; let pool, status = "failed";
  try {
    const address = privateAddress();
    createCa();
    let flakyDown = false;
    const file = (name) => (_req, res) => res.end(fs.readFileSync(path.join(lab, name)));
    const published = await serve(file("current.crl")), stale = await serve(file("stale.crl")), blocked = await serve(file("current.crl"));
    const flaky = await serve((req, res) => { if (flakyDown) { res.writeHead(503); res.end(); } else file("current.crl")(req, res); });
    servers.push(published, stale, blocked, flaky);
    const at = ({ port }) => `http://${address}:${port}`, crl = (server) => `crlDistributionPoints=URI:${at(server)}/ca.crl`;
    const cases = { valid: [crl(published)], revoked: [crl(published), true], stale: [crl(stale)], blocked: [crl(blocked)], retained: [crl(flaky), true] };
    Object.entries(cases).forEach(([name, [extension, revoked]], index) => issue(name, 100 + index, extension, revoked));
    const publish = (name, ...dates) => { openssl("ca", "-config", "ca.cnf", "-gencrl", ...dates, "-out", `${name}.pem`); openssl("crl", "-in", `${name}.pem`, "-outform", "DER", "-out", `${name}.crl`); };
    publish("current"); publish("stale", "-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20200102000000Z");
    run("chmod", ["-R", "a+rX", path.join(lab, "certs"), path.join(lab, "root.pem")]);

    await startApi("old");
    const { Pool } = apiRequire("pg");
    pool = new Pool({ host: "127.0.0.1", port: 5432, user: "tokentimer", password: "password", database: "tokentimer" });
    const workspaceId = crypto.randomUUID(), password = crypto.randomBytes(24).toString("hex"), hash = await apiRequire("bcryptjs").hash(password, 10);
    const users = {};
    for (const role of ["admin", "viewer"]) {
      const email = `${role}-${workspaceId.slice(0, 8)}@example.test`;
      const id = (await pool.query("INSERT INTO users(email,display_name,password_hash,email_verified) VALUES ($1,$2,$3,true) RETURNING id", [email, role, hash])).rows[0].id;
      users[role] = { id, ...session(email, password) };
    }
    await pool.query("INSERT INTO workspaces(id,name,created_by) VALUES ($1,'Upgrade trial',$2)", [workspaceId, users.admin.id]);
    for (const role of ["admin", "viewer"]) await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,$3)", [workspaceId, users[role].id, role]);
    const login = async () => { await users.admin.login(); await users.viewer.login(); };
    await login();
    const base = `/api/v1/workspaces/${workspaceId}/certops`;
    const get = async (route, role = "admin") => { const response = await users[role].request(`${base}${route}`); assert.equal(response.status, 200, `${route}: ${response.status} ${response.text.slice(0, 200)}`); return response.body; };

    const install = async (installer) => {
      const token = await users.admin.request(`${base}/agent-bootstrap-tokens`, "POST", { name: `trial-${Date.now()}`, expiresAt: new Date(Date.now() + 600000).toISOString() });
      assert.equal(token.status, 201, token.text.slice(0, 200));
      run("sh", [installer, "--api-url", api, "--workspace-id", workspaceId, "--allow-insecure-local-http", "--no-trust-store"], { env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: token.body.plaintextToken } });
    };
    const identities = async (role) => Object.fromEntries((await get("/certificate-identities?limit=50", role)).items.map((item) => [String(item.commonName || item.name).replace(".lab.test", ""), item]));
    const view = ({ observedRevocation: result, securityStatus }) => ({ verdict: result?.verdict, reason: result?.reasonCode, last: result?.lastVerified?.verdict, security: securityStatus?.state });
    const counts = async () => (await pool.query(`SELECT (SELECT count(*)::int FROM managed_certificates WHERE workspace_id=$1) AS certificates,
      (SELECT count(*)::int FROM certificate_instances WHERE workspace_id=$1) AS instances, (SELECT count(*)::int FROM certops_agents WHERE workspace_id=$1) AS agents`, [workspaceId])).rows[0];
    // Waits for a complete new scan, then compares every certificate.
    async function phase(name, expected, since) {
      await eventually(`${name}: new report`, async () => { const found = await identities(); return Object.values(cases).length === Object.keys(found).length && Object.values(found).every((item) => Date.parse(item.observedRevocation?.checkedAt) > since) || Object.fromEntries(Object.entries(found).map(([key, item]) => [key, item.observedRevocation?.checkedAt])); });
      const found = await identities();
      const actual = Object.fromEntries(Object.keys(cases).map((key) => [key, view(found[key])]));
      print(`PHASE ${name}`, "");
      for (const [key, value] of Object.entries(actual)) print(`  ${key}`, value);
      const rows = await counts();
      print("  rows", rows);
      print("  requests", { published: published.requests.length, blocked: blocked.requests.length });
      for (const [key, value] of Object.entries(expected)) for (const [field, wanted] of Object.entries(value)) assert.equal(actual[key][field], wanted, `${name}: ${key}.${field}`);
      assert.deepEqual(rows, { certificates: 5, instances: 5, agents: 1 }, `${name}: records changed`);
      assert.equal(blocked.requests.length, 0, `${name}: an unapproved address was contacted`);
      const rejected = run("journalctl", ["-u", "tokentimer-agent.service", "--since", `@${Math.floor(since / 1000)}`, "--no-pager", "-o", "cat"]).split("\n").filter((line) => /reject|refus|invalid|HTTP 4\d\d|status 4\d\d|schema/i.test(line));
      print("  agent refusals", rejected.slice(0, 5));
      assert.equal(rejected.length, 0);
      return actual;
    }
    const origins = async () => { const { items } = await get("/revocation-origins"); assert.equal(items.length, 1); const { monitoring, reportsAddresses, approvedOriginCount, origins: list } = items[0]; const value = { monitoring, reportsAddresses, approvedOriginCount, origins: list.length }; print("  revocation-origins", value); return value; };
    // Calls every published read route as a viewer and searches for addresses.
    const spots = [published, stale, blocked, flaky].map(({ port }) => `:${port}`);
    async function viewerReads(name, source) {
      const routes = [...new Set([...fs.readFileSync(source, "utf8").matchAll(/router\.get\(\s*"(\/api\/v1\/workspaces\/:id\/certops\/[^"]+)"/g)].map((match) => match[1]))];
      const certificates = (await get("/certificates?limit=50")).items, ids = Object.values(await identities()).map((item) => item.id);
      const agentId = (await pool.query("SELECT agent_id FROM certops_agents WHERE workspace_id=$1", [workspaceId])).rows[0].agent_id;
      const seen = { ok: 0, refused: 0, other: [], leaks: [] };
      for (const route of routes) for (let index = 0; index < certificates.length; index += 1) {
        const target = route.replace(":id/", `${workspaceId}/`).replace(":certId", certificates[index].id).replace(":managedCertificateId", certificates[index].id).replace(":identityId", ids[index]).replace(":agentId", agentId);
        if (target.includes("/:") || (target === route.replace(":id/", `${workspaceId}/`) && index)) continue;
        const { status: code, text } = await users.viewer.request(target);
        if (code === 200) seen.ok += 1; else if (code === 403 || code === 404) seen.refused += 1; else seen.other.push(`${code} ${route}`);
        if (spots.some((spot) => text.includes(spot))) seen.leaks.push(`${code} ${route}`);
      }
      const audit = await users.viewer.request(`/api/v1/workspaces/${workspaceId}/audit-events?limit=200`);
      if (spots.some((spot) => audit.text.includes(spot))) seen.leaks.push(`${audit.status} audit`);
      print(`  viewer reads (${name})`, { routes: routes.length, ...seen, audit: audit.status, leaks: [...new Set(seen.leaks)] });
      return [...new Set(seen.leaks)];
    }

    // 1. Published API and published agent, with data to keep.
    await install(oldInstaller);
    const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
    print("0.23.0 default setting", config.observedRevocation);
    fs.writeFileSync(configPath, `${JSON.stringify({ ...config, discovery: { directories: [`${lab}/certs`], intervalMs: 3000 }, observedRevocation: { enabled: true, allowedOrigins: [published, stale, flaky].map(at), trustAnchorFiles: [`${lab}/root.pem`] } }, null, 2)}\n`);
    let since = Date.now(); service("restart");
    await phase("1 old API, old agent", { valid: { verdict: "good" }, revoked: { verdict: "revoked" }, stale: { verdict: "unknown" }, blocked: { verdict: "unknown" }, retained: { verdict: "revoked" } }, since);
    flakyDown = true; await sleep(1000); since = Date.now();
    const kept = { valid: { verdict: "good" }, revoked: { verdict: "revoked" }, stale: { verdict: "unknown" }, blocked: { verdict: "unknown" }, retained: { verdict: "unknown", last: "revoked", security: "last_known_revoked" } };
    await phase("1b the revocation server stops", kept, since);

    // 2. Upgrade the API on the same database; the published agent keeps running.
    const appConfig = fs.readFileSync(configPath, "utf8");
    stopApi();
    const database = (args, options) => run("docker", ["exec", "-i", "trial-db", ...args], { quiet: true, maxBuffer: 256 * 1024 * 1024, ...options });
    const backup = database(["pg_dump", "-U", "tokentimer", "--no-owner", "tokentimer"]);
    await startApi("new"); await login();
    const stored = Object.fromEntries(Object.entries(await identities()).map(([key, item]) => [key, view(item)]));
    print("stored results read by the new API", stored);
    since = Date.now();
    const older = { valid: { verdict: "good", reason: undefined }, revoked: { verdict: "revoked", reason: undefined }, stale: { verdict: "unknown", reason: "reason_not_reported" }, blocked: { verdict: "unknown", reason: "reason_not_reported" }, retained: { ...kept.retained, reason: "reason_not_reported" } };
    await phase("2 new API, old agent", older, since);
    assert.deepEqual(await origins(), { monitoring: "enabled", reportsAddresses: false, approvedOriginCount: null, origins: 0 });

    // 3. Published agent with the candidate helper.
    const swap = (source) => { service("stop"); fs.copyFileSync(source, installedHelper); fs.chmodSync(installedHelper, 0o755); assert.equal(sha(installedHelper), sha(source)); since = Date.now(); service("start"); };
    swap(newHelper);
    await phase("3 new API, old agent, new helper", older, since);

    // 4. Upgrade the agent with its installer.
    since = Date.now(); await install(newInstaller);
    assert.equal(fs.readFileSync(configPath, "utf8"), appConfig, "The upgrade changed the configuration");
    assert.equal(sha(installedHelper), sha(newHelper));
    const current = { valid: { verdict: "good" }, revoked: { verdict: "revoked" }, stale: { verdict: "unknown", reason: "response_stale" }, blocked: { verdict: "unknown", reason: "origin_not_allowed" }, retained: { ...kept.retained, reason: "responder_http_error" } };
    await phase("4 new API, new agent", current, since);
    assert.deepEqual(await origins(), { monitoring: "enabled", reportsAddresses: true, approvedOriginCount: 3, origins: 4 });
    assert.deepEqual(await viewerReads("new API", path.join(root, "apps/api/routes/certops.js")), []);
    // Control: the same search finds the addresses in what a manager reads.
    const managed = await users.admin.request(`${base}/revocation-origins`);
    assert.ok(spots.every((spot) => managed.text.includes(spot)), "the address search does not work");

    // 5. New agent with the published helper.
    swap(oldHelper);
    await phase("5 new API, new agent, old helper", { valid: { verdict: "good" }, revoked: { verdict: "revoked" }, stale: { verdict: "unknown", reason: "reason_not_reported" }, blocked: { verdict: "unknown", reason: "reason_not_reported" }, retained: kept.retained }, since);
    assert.deepEqual(await origins(), { monitoring: "enabled", reportsAddresses: false, approvedOriginCount: 3, origins: 0 });
    swap(newHelper);
    await phase("5b new API, new agent, new helper again", current, since);

    // 6. Back to the published API image on the migrated database. Two later
    // migrations of main block it. They do not belong to this change, so their
    // ledger rows are hidden to test the data that this change writes.
    stopApi();
    const stable = await counts();
    await startApi("old", { refused: true });
    assert.deepEqual(await counts(), stable);
    print("ledger rows hidden for this step", (await pool.query("DELETE FROM migrations WHERE version > 139 RETURNING version, name")).rows);
    await startApi("old"); await login();
    print("stored results read by the old API", Object.fromEntries(Object.entries(await identities()).map(([key, item]) => [key, view(item)])));
    since = Date.now();
    await phase("6 rollback: old API, new agent", kept, since);
    const leaks = await viewerReads("old API", process.env.OLD_ROUTES);
    print("addresses that a viewer reads from the old API", leaks);
    const before = (await pool.query("SELECT count(*)::int AS n FROM certificate_evidence WHERE workspace_id=$1", [workspaceId])).rows[0].n;
    service("stop"); await sleep(4000);
    const paused = (await pool.query("SELECT count(*)::int AS n FROM certificate_evidence WHERE workspace_id=$1", [workspaceId])).rows[0].n; await sleep(8000);
    const still = (await pool.query("SELECT count(*)::int AS n FROM certificate_evidence WHERE workspace_id=$1", [workspaceId])).rows[0].n;
    print("control: evidence rows", { running: before, stopped: paused, later: still });
    assert.equal(still, paused, "reports arrive without an agent");
    service("start");

    // 7. Documented recovery: published image with the backup made before the upgrade.
    stopApi();
    database(["psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "tokentimer", "tokentimer"], { input: `DROP SCHEMA public CASCADE; CREATE SCHEMA public;\n${backup}` });
    await startApi("old"); await login();
    since = Date.now();
    await phase("7 restored backup: old API, new agent", kept, since);

    // 8. Upgrade again.
    stopApi(); await startApi("new"); await login();
    since = Date.now();
    await phase("8 new API again, new agent", current, since);
    assert.deepEqual(await origins(), { monitoring: "enabled", reportsAddresses: true, approvedOriginCount: 3, origins: 4 });
    assert.deepEqual(leaks, [], "the old API shows responder addresses to viewers");
    status = "passed";
  } finally {
    if (status !== "passed") {
      print("agent log", spawnSync("journalctl", ["-u", "tokentimer-agent.service", "-n", "40", "--no-pager", "-o", "cat"], { encoding: "utf8" }).stdout);
      print("api log", spawnSync("docker", ["logs", "--tail", "40", "trial-api"], { encoding: "utf8" }).stdout);
    }
    for (const { server } of servers) { server.closeAllConnections(); server.close(); }
    await pool?.end().catch(() => {});
    print("RESULT", status);
  }
}
main().catch((error) => { console.error(error.stack); process.exitCode = 1; });
