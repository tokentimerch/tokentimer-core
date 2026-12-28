"use strict";

/**
 * Qualification: an operator revokes a certificate at its ACME CA through an
 * installed Linux agent.
 *
 * Runs only on a disposable systemd host, as root, with
 * TT_ISSUER_REVOCATION_DISPOSABLE_HOST=1. It installs the agent archives with
 * their own install-agent.sh, starts the API and the worker from source, and uses
 * the CA from helpers/issuer-revocation-lab.js. The candidate archive differs
 * from the shipped one only by the two capabilities under qualification.
 *
 * Every scenario compares records that TokenTimer does not control: how many
 * revocation requests reached the CA for one certificate, and the status that
 * the CA itself reports. It does not qualify a public CA.
 */
const assert = require("node:assert/strict");
const { createHash, randomUUID, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");
const { createApiFixture } = require("./helpers/certops-api-fixture");
const { ACME_HOST, startLab } = require("./helpers/issuer-revocation-lab");
const { extractVerified, verifyInstalled } = require("../../scripts/certops-agent-package");

const ROOT = path.resolve(__dirname, "../..");
const AGENT = "/opt/tokentimer-agent", STATE = `${AGENT}/state`, UNIT = "tokentimer-agent.service", USER = "tokentimer-agent";
const CERTIFICATES = "/var/lib/tokentimer-issuer-revocation-lab";
const BASE_URL = "http://127.0.0.1:4246";
const DOMAIN = "revocation.example.test";
const CAPABILITIES = ["issuer-acme-revocation-v1", "certbot-account-evidence-v1"];
const PUBLISHED_AGENT_SHA256 = "18bb4dd1f8ed6580ecc4fcef4e7809aaacbbe1bb69f6c117367e36dc9dedaa1f";
const LEASE_SECONDS = 45;

const inputs = {
  candidate: process.env.TT_LAB_CANDIDATE, shipped: process.env.TT_LAB_SHIPPED,
  baselineTree: process.env.TT_LAB_BASELINE_TREE, baselineArchive: process.env.TT_LAB_BASELINE_ARCHIVE,
  report: process.env.TT_LAB_REPORT, statusKind: process.env.TT_LAB_STATUS || "ocsp",
};

function run(file, args, options = {}) {
  const result = spawnSync(file, args, { encoding: "utf8", timeout: 180000, maxBuffer: 32 * 1024 * 1024, ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${path.basename(file)} ${args[0]} failed: ${String(result.stderr || result.stdout).slice(-1200)}`);
  return result.stdout.trim();
}
// The lab CA answers from this process, so its clients must not block it.
async function runAsync(file, args, options) {
  const child = spawn(file, args, { stdio: ["ignore", "ignore", "pipe"], ...options });
  let stderr = "";
  child.stderr.on("data", chunk => { stderr = (stderr + chunk).slice(-1200); });
  const code = await new Promise((resolve, reject) => { child.once("error", reject); child.once("close", resolve); });
  assert.equal(code, 0, `${path.basename(file)} ${args[0]} failed: ${stderr}`);
}
const sha256 = file => createHash("sha256").update(fs.readFileSync(file)).digest("hex");
const mainPid = () => Number(run("systemctl", ["show", UNIT, "--property=MainPID", "--value"]));

async function waitFor(check, description, timeout = 90000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await delay(400);
  }
  throw new Error(`Timed out: ${description}`);
}

async function main() {
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0, "The installer needs root on a disposable host");
  assert.equal(process.env.TT_ISSUER_REVOCATION_DISPOSABLE_HOST, "1");
  assert.match(process.env.DB_NAME || "", /_test$/);
  assert.equal(fs.existsSync(AGENT), false, "Refuse a host that already has an agent");
  assert.notEqual(spawnSync("id", [USER]).status, 0, "Refuse an existing agent account");
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "issuer-revocation-"));
  const database = { DB_HOST: process.env.DB_HOST, DB_PORT: process.env.DB_PORT, DB_NAME: process.env.DB_NAME, DB_USER: process.env.DB_USER, DB_PASSWORD: process.env.DB_PASSWORD };
  const settings = {
    ...process.env, ...database, NODE_ENV: "test", CERTOPS_ENABLED: "true",
    CERTOPS_JOB_LEASE_SECONDS: String(LEASE_SECONDS), CERTOPS_LEASE_HARD_GRACE_MS: "5000",
    CERTOPS_SIGNING_ENCRYPTION_KEY: createHash("sha256").update(randomUUID()).digest("hex"),
    CERTOPS_REGISTRATION_ENCRYPTION_KEY: createHash("sha256").update(randomUUID()).digest("hex"),
    SESSION_SECRET: randomUUID(), DISABLE_ADMIN_BOOTSTRAP: "true", ENABLE_METRICS: "false", HOST: "127.0.0.1", PORT: new URL(BASE_URL).port,
  };
  delete settings.CERTOPS_DISABLE_JOB_APPROVALS;
  const report = { schemaVersion: 1, scope: "issuer-revocation-installed", statusEvidence: inputs.statusKind, candidateSha: process.env.TT_LAB_CANDIDATE_SHA || null,
    startedAt: new Date().toISOString(), host: { release: run("sh", ["-c", ". /etc/os-release; echo $ID-$VERSION_ID"]), architecture: process.arch, node: process.version }, scenarios: [] };
  let api = null, lab = null, pool = null;

  async function scenario(id, action) {
    const started = Date.now();
    try {
      const facts = await action();
      report.scenarios.push({ id, status: "passed", seconds: Math.round((Date.now() - started) / 1000), facts });
      console.log(`ok   ${id} (${Math.round((Date.now() - started) / 1000)} s) ${JSON.stringify(facts)}`);
    } catch (error) {
      report.scenarios.push({ id, status: "failed" });
      console.log(`FAIL ${id}: ${error.stack}`);
      throw error;
    }
  }

  // ---- control plane
  async function startApi(tree = ROOT) {
    const log = fs.openSync(path.join(work, "api.log"), "a");
    api = spawn(process.execPath, ["index.js"], { cwd: path.join(tree, "apps/api"), stdio: ["ignore", log, log], env: settings });
    fs.closeSync(log);
    await waitFor(async () => {
      assert.equal(api.exitCode, null, "The API exited");
      return (await fetch(`${BASE_URL}/health`).catch(() => null))?.ok;
    }, "API health");
  }
  async function stopApi() {
    if (!api || api.exitCode !== null) return;
    const closed = new Promise(resolve => api.once("close", resolve));
    api.kill("SIGTERM");
    if (await Promise.race([closed.then(() => true), delay(8000, false)]) === false) { api.kill("SIGKILL"); await closed; }
  }
  const migrate = tree => run(process.execPath, ["apps/api/migrations/migrate.js"], { cwd: tree, env: settings });
  const worker = () => runAsync(process.execPath, ["src/certops-worker.js"], { cwd: path.join(ROOT, "apps/worker"), env: settings });
  const pg = { env: { ...process.env, PGPASSWORD: database.DB_PASSWORD } };
  const connection = ["-h", database.DB_HOST, "-p", database.DB_PORT, "-U", database.DB_USER];
  const backup = file => run("pg_dump", [...connection, "-Fc", "-f", file, database.DB_NAME], pg);
  const restore = file => {
    run("dropdb", [...connection, "--force", database.DB_NAME], pg);
    run("createdb", [...connection, database.DB_NAME], pg);
    run("pg_restore", [...connection, "--exit-on-error", "-d", database.DB_NAME, file], pg);
  };

  // ---- installed agent
  async function install(directory, bootstrap) {
    if (fs.existsSync(`/etc/systemd/system/${UNIT}`)) {
      run("systemctl", ["stop", UNIT]);
      run("systemctl", ["reset-failed", UNIT]);
    }
    fs.mkdirSync(`/etc/systemd/system/${UNIT}.d`, { recursive: true });
    fs.writeFileSync(`/etc/systemd/system/${UNIT}.d/99-lab-node.conf`, `[Service]\nExecStart=\nExecStart="${fs.realpathSync(process.execPath)}" ${AGENT}/app/bin/tokentimer-agent.js\n`);
    run("sh", [path.join(directory, "scripts/install-agent.sh"), "--api-url", BASE_URL, "--workspace-id", workspaceId, "--allow-insecure-local-http",
      "--no-trust-store", "--write-path", CERTIFICATES], { env: { ...process.env, PATH: `${path.dirname(process.execPath)}:/usr/sbin:/usr/bin:/sbin:/bin`, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: bootstrap } });
  }
  function configure(change) {
    const file = `${STATE}/config.json`;
    const config = change(JSON.parse(fs.readFileSync(file, "utf8")));
    // Written in place, so the owner and the private mode stay as installed.
    fs.writeFileSync(file, JSON.stringify(config, null, 2));
    return config;
  }
  const stopAgent = () => { run("systemctl", ["stop", UNIT]); assert.equal(mainPid(), 0); };
  const agentRow = async () => (await pool.query("SELECT * FROM certops_agents WHERE workspace_id = $1", [workspaceId])).rows[0];
  async function startAgent() {
    const { rows: [{ now }] } = await pool.query("SELECT NOW() AS now");
    // The lab restarts more often than the unit's start limit allows.
    run("systemctl", ["reset-failed", UNIT]);
    run("systemctl", ["restart", UNIT]);
    await waitFor(async () => { const agent = await agentRow(); return agent?.last_seen_at > now && agent.capabilities_updated_at > now; }, "agent heartbeat");
    return mainPid();
  }

  // ---- operator actions, through the public API
  let requester, reviewer, workspaceId, registrationId;
  const call = async (session, method, route, body, expected) => {
    // A blocking step can outlast the API's idle timeout. Notice closed
    // connections before reusing one.
    await delay(20);
    const response = await session.request(`/api/v1/workspaces/${workspaceId}/certops${route}`, method, body);
    assert.ok([expected].flat().includes(response.status), `${method} ${route}: ${response.status} ${JSON.stringify(response.body)}`);
    return response.body;
  };
  const revocation = () => `/certificates/${registrationId}/issuer-revocation`;
  const read = async (session = requester) => call(session, "GET", revocation(), undefined, 200);
  const current = async jobId => (await read()).requests.find(entry => entry.jobId === jobId);
  const requireApproval = value => call(requester, "PUT", "/settings", { certOpsRequireApprovalAlways: value }, 200);
  const ask = (fingerprint, { key = randomUUID(), expected = 201, session = requester } = {}) => call(session, "POST", revocation(),
    { confirmed: true, expectedFingerprintSha256: fingerprint, reason: 1, idempotencyKey: key }, expected);
  const job = async id => (await pool.query("SELECT * FROM certificate_jobs WHERE id = $1", [id])).rows[0];
  const finished = (id, status, timeout) => waitFor(async () => {
    const row = await job(id);
    if (["failed", "blocked", "succeeded", "orphaned_unknown_effect"].includes(row.status) && row.status !== status) {
      throw new Error(`Job ${row.operation} ended as ${row.status}: ${row.error_code} ${row.error_message}`);
    }
    return row.status === status && row;
  }, `${id} ${status}`, timeout);
  const certPath = `${CERTIFICATES}/${DOMAIN}.pem`;
  // The same leaf in the deployed file, the inventory, the agent's receipt and the CA.
  async function deployedLeaf(jobId, { receipt = true } = {}) {
    const pem = fs.readFileSync(certPath, "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0];
    const fingerprint = createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");
    const { rows: [record] } = await pool.query(`SELECT mc.fingerprint_sha256 AS inventory, r.fingerprint_sha256 AS receipt FROM managed_certificates mc
      LEFT JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = mc.workspace_id AND r.job_id = $2 WHERE mc.id = $1`, [registrationId, jobId]);
    assert.deepEqual(record, { inventory: fingerprint, receipt: receipt ? fingerprint : null });
    assert.equal(await lab.certificate(pem), "Valid");
    assert.deepEqual(lab.posts(fingerprint), []);
    return { pem, fingerprint };
  }
  async function renew(options) {
    const { job: created } = await call(requester, "POST", "/jobs", { operation: "renew", subjectType: "managed_certificate", subjectId: registrationId, idempotencyKey: randomUUID() }, 201);
    if (created.status === "pending_approval") await call(reviewer, "POST", `/jobs/${created.id}/approve`, {}, 200);
    await finished(created.id, "succeeded");
    return deployedLeaf(created.id, options);
  }
  // The operator's "check now". The last scenario covers the automatic checks.
  async function checkNow(jobId) {
    await call(requester, "POST", `${revocation()}/${jobId}/check`, {}, 202);
    await waitFor(async () => (await current(jobId)).confirmation.state === "confirmed", "revocation confirmed by signed status");
  }
  const scheduled = [];
  const accepted = [{ status: 200, problem: null }];
  const alreadyRevoked = { status: 400, problem: "urn:ietf:params:acme:error:alreadyRevoked" };

  try {
    run("systemctl", ["is-system-running", "--wait"], { timeout: 60000 });
  } catch { /* "degraded" is acceptable; the installer needs a live manager only. */ }
  try {
    fs.mkdirSync(CERTIFICATES, { mode: 0o755 });
    const candidateReceipt = JSON.parse(fs.readFileSync(path.join(inputs.candidate, "artifact.json"), "utf8"));
    const candidate = extractVerified({ tarball: path.join(inputs.candidate, "artifacts", candidateReceipt.archive), expectedSha256: candidateReceipt.sha256, destination: path.join(work, "candidate") });
    report.package = { archive: candidateReceipt.archive, sha256: candidateReceipt.sha256, candidateSha: candidateReceipt.candidateSha, sourceKind: candidateReceipt.sourceKind };
    lab = await startLab({ directory: fs.mkdtempSync(path.join(work, "ca-")), statusKind: inputs.statusKind });
    const { Pool } = require(path.join(ROOT, "apps/api/node_modules/pg"));
    const openPool = () => { pool = new Pool({ host: database.DB_HOST, port: Number(database.DB_PORT), user: database.DB_USER, password: database.DB_PASSWORD, database: database.DB_NAME }); pool.on("error", () => {}); };
    openPool();

    const upgrade = Boolean(inputs.baselineTree);
    const firstTree = upgrade ? inputs.baselineTree : ROOT;
    migrate(firstTree);
    await startApi(firstTree);
    requester = await createApiFixture(BASE_URL);
    reviewer = await createApiFixture(BASE_URL);
    workspaceId = requester.workspaceId;
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'workspace_manager')", [workspaceId, reviewer.userId]);
    const bootstrap = async () => (await call(requester, "POST", "/agent-bootstrap-tokens", { name: `lab-${randomUUID().slice(0, 8)}`, expiresAt: new Date(Date.now() + 3600000).toISOString() }, 201)).plaintextToken;

    // Faster than the default of 15 s, but well under the API's 120 requests per
    // minute and agent. A refused result can outlast the short lease, and the
    // API then rightly records no receipt.
    const operatorConfig = config => ({
      ...config, pollIntervalMs: 3000, heartbeatIntervalMs: 15000, declaredTargetSelectors: [DOMAIN], declaredCommandProfileNames: ["lab-certbot"],
      execution: { enabled: true, dryRun: false },
      policy: { allowedPaths: [CERTIFICATES, `${STATE}/keys`], allowedCommands: { "lab-certbot": { argv: ["certbot", "--agree-tos", "--register-unsafely-without-email"] } },
        allowedCaEndpoints: [lab.directoryUrl], allowedDnsZones: ["example.test"], allowedDnsProviders: ["pebble-challtestsrv"] },
      dnsProviders: { "pebble-challtestsrv": { credentialsFile: `${STATE}/lab-dns.json` }, zoneProviderMap: { "example.test": "pebble-challtestsrv" } },
      dnsPropagation: { resolvers: [lab.dns.resolver], checkAuthoritative: false, intervalMs: 500, timeoutMs: 30000 },
    });
    async function firstInstall(directory) {
      await install(directory, await bootstrap());
      const { uid, gid } = fs.statSync(`${STATE}/config.json`);
      const dns = `${STATE}/lab-dns.json`;
      fs.writeFileSync(dns, JSON.stringify({ baseUrl: lab.dns.api, allowInsecureLocalHttp: true }), { mode: 0o600 });
      fs.chownSync(dns, uid, gid);
      await waitFor(agentRow, "agent registration", 30000);
      configure(operatorConfig);
      await startAgent();
    }
    async function submitIssue() {
      const { job: created } = await call(requester, "POST", "/jobs", { operation: "issue", idempotencyKey: randomUUID(), payload: { sans: [DOMAIN],
        target: { type: "domain", reference: DOMAIN }, certPath, commandRef: "lab-certbot", caEndpoint: lab.directoryUrl, acmeKind: "certbot",
        dnsProvider: "pebble-challtestsrv", dnsZone: "example.test" } }, 201);
      registrationId = created.subjectId;
      if (created.status === "pending_approval") await call(reviewer, "POST", `/jobs/${created.id}/approve`, {}, 200);
      await finished(created.id, "succeeded");
      return created.id;
    }

    const kept = {};
    if (upgrade) await scenario("upgrade-from-published-release", async () => {
      assert.equal(sha256(inputs.baselineArchive), PUBLISHED_AGENT_SHA256);
      const published = extractVerified({ tarball: inputs.baselineArchive, expectedSha256: PUBLISHED_AGENT_SHA256, destination: path.join(work, "published") });
      await firstInstall(published.root);
      const issued = await submitIssue();
      kept.credential = sha256(`${STATE}/credential`);
      await stopApi();
      migrate(ROOT);
      await startApi();
      const leaf = await deployedLeaf(issued, { receipt: false });
      // The control plane comes first; the published agent keeps working and cannot revoke.
      const status = await read();
      assert.deepEqual(status.eligibility.reasons.map(reason => reason.code), ["receipt_missing"]);
      await ask(leaf.fingerprint, { expected: 409 });
      const shippedArchive = fs.readdirSync(inputs.shipped).find(name => name.endsWith(".tgz"));
      const shipped = extractVerified({ tarball: path.join(inputs.shipped, shippedArchive), expectedSha256: sha256(path.join(inputs.shipped, shippedArchive)), destination: path.join(work, "shipped") });
      const changed = [...new Set([...Object.keys(shipped.files), ...Object.keys(candidate.files)])].filter(file => JSON.stringify(shipped.files[file]) !== JSON.stringify(candidate.files[file])).sort();
      assert.deepEqual(changed, ["src/capabilities/qualified-capabilities.generated.js", "src/capabilities/qualified-capabilities.json"]);
      await install(shipped.root, await bootstrap());
      await startAgent();
      verifyInstalled(shipped.files, `${AGENT}/app`);
      const { declared_capabilities: declared } = await agentRow();
      assert.ok(CAPABILITIES.every(capability => !declared.includes(capability)), "The shipped package must not advertise the capability");
      await ask(leaf.fingerprint, { expected: 409 });
      await install(candidate.root, await bootstrap());
      await startAgent();
      assert.equal(sha256(`${STATE}/credential`), kept.credential);
      assert.equal(lab.allPosts(), 0);
      return { from: "0.23.0", publishedArchiveSha256: PUBLISHED_AGENT_SHA256, shippedArchiveRefuses: true, differingFiles: changed, credentialKept: true, revocationRequestsAtCa: 0 };
    });
    else { await firstInstall(candidate.root); await deployedLeaf(await submitIssue(), { receipt: false }); }
    verifyInstalled(candidate.files, `${AGENT}/app`);
    const { declared_capabilities: declaredCapabilities, agent_id: agentId } = await agentRow();
    assert.ok(CAPABILITIES.every(capability => declaredCapabilities.includes(capability)));

    let leaf;
    await scenario("renewal-records-the-mapped-account", async () => {
      const accounts = `${STATE}/acme/certbot/config/accounts/${ACME_HOST}/dir`;
      const [accountId, ...others] = fs.readdirSync(accounts);
      assert.deepEqual(others, []);
      const { uri: accountUri } = JSON.parse(fs.readFileSync(`${accounts}/${accountId}/regr.json`, "utf8"));
      const root = `${STATE}/lab-ca-root.pem`;
      const { uid, gid } = fs.statSync(`${STATE}/config.json`);
      // The documented operator step: the host's umask or default ACL can leave
      // account files that the agent refuses because its group can change them.
      const wide = () => run("find", [`${STATE}/acme`, "-perm", "/022", "!", "-type", "l", "-printf", "%m %P\n"]).toString().trim().split("\n").filter(Boolean)
        .map(line => line.replaceAll(accountId, "<account>"));
      const accountFilesWritableByOthers = wide();
      const pid = run("systemctl", ["show", UNIT, "-p", "MainPID", "--value"]).toString().trim();
      const serviceUmask = fs.readFileSync(`/proc/${pid}/status`, "utf8").match(/^Umask:\s*(\d+)/m)[1];
      const acl = spawnSync("getfacl", ["-cdp", `${STATE}/acme`], { encoding: "utf8" });
      const defaultAcl = acl.status === 0 ? acl.stdout.split("\n").filter(Boolean) : null;
      run("chmod", ["-R", "go-w", `${STATE}/acme/certbot/config/accounts`]);
      fs.copyFileSync(lab.issuerRoot, root);
      fs.chownSync(root, uid, gid);
      fs.chmodSync(root, 0o600);
      configure(config => ({ ...config,
        observedRevocation: { enabled: true, allowedOrigins: [lab.statusOrigin], trustAnchorFiles: [root] },
        issuerRevocationMappings: [{ workspaceId, registrationId, agentId, accountId, accountUri, directoryUrl: lab.directoryUrl,
          approvedOrigin: new URL(lab.directoryUrl).origin, accountDirectory: `${accounts}/${accountId}` }],
      }));
      await startAgent();
      leaf = await renew();
      const status = await read();
      assert.deepEqual(status.eligibility.reasons, []);
      assert.equal(status.certificate.fingerprintSha256, leaf.fingerprint);
      return { eligible: true, sameLeafInFileInventoryReceiptAndCa: true, fingerprint: leaf.fingerprint, serviceUmask, defaultAcl, accountFilesWritableByOthers };
    });

    if (inputs.statusKind === "ocsp") await scenario("approval-required-and-duplicates", async () => {
      await requireApproval(true);
      const key = randomUUID();
      const { job: { id, status } } = await ask(leaf.fingerprint, { key });
      assert.equal(status, "pending_approval");
      assert.equal((await ask(leaf.fingerprint, { key, expected: 200 })).job.id, id);
      const others = await Promise.all([ask(leaf.fingerprint, { expected: 409 }), ask(leaf.fingerprint, { expected: 409, session: reviewer })]);
      assert.equal(others.length, 2);
      await call(requester, "POST", `/jobs/${id}/approve`, {}, [403, 409]);
      await delay(5000);
      assert.deepEqual(lab.posts(leaf.fingerprint), [], "Nothing may leave before the approval");
      const before = await current(id);
      assert.deepEqual([before.request.state, before.approval.state, before.caResponse.state, before.confirmation.state], ["waiting", "pending", "none", "not_started"]);
      await call(reviewer, "POST", `/jobs/${id}/approve`, {}, 200);
      await finished(id, "succeeded");
      const answered = await current(id);
      assert.deepEqual([answered.approval.state, answered.caResponse.state, answered.confirmation.state], ["approved", "accepted", "checking"]);
      assert.equal(await lab.certificate(leaf.pem), "Revoked");
      await ask(leaf.fingerprint, { expected: 409 });
      assert.deepEqual(lab.posts(leaf.fingerprint), accepted);
      scheduled.push({ id, fingerprint: leaf.fingerprint });
      return { selfApprovalRefused: true, duplicatesRefused: 3, revocationRequestsAtCa: 1, caStatus: "Revoked" };
    });

    await scenario("approval-off", async () => {
      await requireApproval(false);
      if (inputs.statusKind === "ocsp") leaf = await renew();
      const { job: { id, status } } = await ask(leaf.fingerprint);
      assert.equal(status, "pending");
      await finished(id, "succeeded");
      assert.equal((await current(id)).approval.state, "not_required");
      await checkNow(id);
      const { confirmation } = await current(id);
      assert.equal(confirmation.lastObservation.verdict, "revoked");
      assert.deepEqual(lab.posts(leaf.fingerprint), accepted);
      return { revocationRequestsAtCa: 1, caStatus: await lab.certificate(leaf.pem), confirmedBySignedStatus: inputs.statusKind };
    });

    if (inputs.statusKind === "crl") await scenario("partitioned-crl-confirms-nothing", async () => {
      leaf = await renew();
      lab.setStatus("partitioned");
      const { job: { id } } = await ask(leaf.fingerprint);
      await finished(id, "succeeded");
      assert.equal(await lab.certificate(leaf.pem), "Revoked");
      await call(requester, "POST", `${revocation()}/${id}/check`, {}, 202);
      await waitFor(async () => (await current(id)).confirmation.lastObservation, "a status check of the partitioned CRL");
      assert.ok(lab.partitionedReads() > 0, "The agent never read the partitioned CRL");
      const { confirmation } = await current(id);
      assert.deepEqual([confirmation.state, confirmation.lastObservation.verdict], ["checking", "unknown"]);
      await ask(leaf.fingerprint, { expected: 409 });
      lab.setStatus("live");
      await checkNow(id);
      assert.deepEqual(lab.posts(leaf.fingerprint), accepted);
      return { partitionedCrlVerdict: "unknown", confirmedByPartitionedCrl: false, confirmedByFullCrl: true, revocationRequestsAtCa: 1 };
    });

    if (inputs.statusKind === "ocsp") {
      await scenario("lost-reply-restart-and-replacement", async () => {
        leaf = await renew();
        const cut = lab.interrupt("revocation", "after");
        const { job: { id } } = await ask(leaf.fingerprint);
        await cut.seen;
        cut.release();
        await finished(id, "orphaned_unknown_effect");
        assert.equal((await current(id)).caResponse.state, "no_reply");
        const before = mainPid();
        assert.notEqual(await startAgent(), before);
        const replacement = await renew();
        assert.notEqual(replacement.fingerprint, leaf.fingerprint);
        const shown = await current(id);
        assert.deepEqual([shown.replaced, shown.confirmation.state, shown.certificate.fingerprintSha256], [true, "checking", leaf.fingerprint]);
        assert.equal(lab.posts(leaf.fingerprint).length, 1);
        assert.equal(await lab.certificate(replacement.pem), "Valid");
        scheduled.push({ id, fingerprint: leaf.fingerprint });
        const facts = { caResponseShown: "no_reply", agentRestarted: true, certificateReplaced: true, revocationRequestsAtCa: 1, replacementStillValid: true };
        leaf = replacement;
        return facts;
      });

      await scenario("policy-change-while-waiting-and-before-sending", async () => {
        await requireApproval(true);
        const { job: { id } } = await ask(leaf.fingerprint);
        await call(reviewer, "POST", `/jobs/${id}/reject`, { reason: "lab" }, 200);
        const { job: { id: waiting } } = await ask(leaf.fingerprint);
        await requireApproval(false);
        await requireApproval(true);
        assert.equal((await current(waiting)).request.state, "cleared");
        await call(reviewer, "POST", `/jobs/${waiting}/approve`, {}, 409);
        await delay(4000);
        assert.deepEqual(lab.posts(leaf.fingerprint), []);
        await requireApproval(false);
        const held = lab.interrupt("directory", "before");
        await call(requester, "POST", `${revocation()}/${waiting}/confirm`, { confirmed: true, expectedFingerprintSha256: leaf.fingerprint }, 200);
        await held.seen;
        assert.ok(["claimed", "running"].includes((await job(waiting)).status));
        await requireApproval(true);
        held.release();
        await waitFor(async () => !["claimed", "running"].includes((await job(waiting)).status), "the agent stops before sending", (LEASE_SECONDS + 60) * 1000);
        const stopped = await current(waiting);
        assert.deepEqual(lab.posts(leaf.fingerprint), []);
        assert.equal(await lab.certificate(leaf.pem), "Valid");
        return { clearedWhileWaiting: true, statusAfterChangeDuringClaim: stopped.jobStatus, caResponseShown: stopped.caResponse.state, revocationRequestsAtCa: 0, caStatus: "Valid" };
      });

      await scenario("killed-while-the-ca-answers-and-deadline", async () => {
        await requireApproval(false);
        leaf = await renew();
        const cut = lab.interrupt("revocation", "after");
        const { job: { id } } = await ask(leaf.fingerprint);
        await cut.seen;
        run("systemctl", ["kill", "--signal=SIGKILL", "--kill-whom=all", UNIT]);
        cut.release();
        await startAgent();
        await waitFor(async () => { await worker(); return (await job(id)).status === "orphaned_unknown_effect"; }, "the expired claim becomes uncertain", (LEASE_SECONDS + 60) * 1000);
        lab.setStatus("offline");
        await call(requester, "POST", `${revocation()}/${id}/check`, {}, 202);
        await waitFor(async () => (await current(id)).confirmation.lastObservation, "a status check without an answer");
        lab.setStatus("live");
        assert.equal((await current(id)).confirmation.state, "checking");
        // The deadline is fixed at 7 days, so the lab moves the stored record.
        await pool.query("ALTER TABLE certops_issuer_revocation_verifications DISABLE TRIGGER trg_certops_issuer_revocation_verifications_history");
        await pool.query(`UPDATE certops_issuer_revocation_verifications SET started_at = started_at - INTERVAL '8 days', deadline_at = deadline_at - INTERVAL '8 days', next_check_at = NOW() WHERE job_id = $1`, [id]);
        await pool.query("ALTER TABLE certops_issuer_revocation_verifications ENABLE TRIGGER trg_certops_issuer_revocation_verifications_history");
        const checks = async () => (await pool.query("SELECT COUNT(*)::int AS total FROM certificate_jobs WHERE operation = 'verify-issuer-revocation' AND subject_id = $1", [id])).rows[0].total;
        const before = await checks();
        await worker();
        await worker();
        assert.equal((await current(id)).confirmation.state, "deadline_passed");
        assert.equal(await checks(), before, "No automatic check after the deadline");
        await checkNow(id);
        assert.equal(lab.posts(leaf.fingerprint).length, 1);
        return { killedAfterTheCaApplied: true, revocationRequestsAtCa: 1, deadlineRecordShiftedByLab: true, sevenDaysElapsed: false, deadlineShown: true, automaticChecksAfterDeadline: 0, manualCheckConfirmed: true };
      });

      await scenario("automatic-status-checks-on-schedule", async () => {
        const facts = [];
        for (const { id, fingerprint } of scheduled) {
          await waitFor(async () => { await worker(); return (await current(id)).confirmation.state === "confirmed"; }, "automatic confirmation", 420000);
          const { confirmation } = await current(id);
          const seconds = Math.round((Date.parse(confirmation.confirmedAt) - Date.parse(confirmation.startedAt)) / 1000);
          assert.ok(seconds >= 300, "The first automatic check waits 5 minutes");
          assert.equal(lab.posts(fingerprint).length, 1);
          facts.push({ confirmedAfterSeconds: seconds, revocationRequestsAtCa: 1 });
        }
        return { accepted: facts[0], lostReplyOfReplacedCertificate: facts[1] };
      });

      await scenario("restore-after-the-request-was-sent", async () => {
        leaf = await renew();
        stopAgent();
        const { job: { id } } = await ask(leaf.fingerprint);
        const file = path.join(work, "before-send.dump");
        backup(file);
        const agentBackup = path.join(work, "agent-state");
        run("cp", ["-a", STATE, agentBackup]);
        await startAgent();
        await finished(id, "succeeded");
        assert.deepEqual(lab.posts(leaf.fingerprint), accepted);
        stopAgent();
        const rollback = async () => {
          await stopApi();
          await pool.end();
          restore(file);
          openPool();
          await startApi();
        };
        await rollback();
        assert.equal((await job(id)).status, "pending", "The restored database predates the request");
        await startAgent();
        await waitFor(async () => !["pending", "claimed", "running"].includes((await job(id)).status), "the restored job ends", (LEASE_SECONDS + 60) * 1000);
        // The agent recognizes the request it already sent and only reads the status.
        await waitFor(async () => (await current(id)).confirmation.state === "confirmed", "restored request confirmed");
        assert.equal(lab.posts(leaf.fingerprint).length, 1, "The agent journal prevents a second request");
        const database = { jobStatus: (await job(id)).status, revocationRequestsAtCa: 1, confirmedBySignedStatus: true };
        // Without the agent's own record nothing on this side remembers the request,
        // so it is sent again. The certificate stays revoked either way.
        stopAgent();
        await rollback();
        fs.rmSync(STATE, { recursive: true });
        run("cp", ["-a", agentBackup, STATE]);
        await startAgent();
        await finished(id, "succeeded");
        await checkNow(id);
        assert.deepEqual(lab.posts(leaf.fingerprint), [...accepted, alreadyRevoked]);
        assert.equal(await lab.certificate(leaf.pem), "Revoked");
        return { databaseRestored: database, databaseAndAgentStateRestored: { jobStatus: "succeeded", revocationRequestsAtCa: 2, confirmedBySignedStatus: true } };
      });

      await scenario("already-revoked-at-the-ca", async () => {
        leaf = await renew();
        // Someone revokes the certificate at the CA without TokenTimer, with the
        // same Certbot account.
        await runAsync("certbot", ["revoke", "--non-interactive", "--no-delete-after-revoke", "--reason", "keycompromise", "--server", lab.directoryUrl,
          "--cert-path", certPath, "--config-dir", `${STATE}/acme/certbot/config`, "--work-dir", path.join(work, "certbot-work"), "--logs-dir", path.join(work, "certbot-logs")]);
        assert.deepEqual(lab.posts(leaf.fingerprint), accepted);
        assert.equal(await lab.certificate(leaf.pem), "Revoked");
        const { job: { id } } = await ask(leaf.fingerprint);
        await finished(id, "succeeded");
        assert.deepEqual(lab.posts(leaf.fingerprint), [...accepted, alreadyRevoked]);
        const answered = await current(id);
        assert.deepEqual([answered.caResponse.state, answered.confirmation.state], ["accepted", "checking"]);
        await checkNow(id);
        return { problem: alreadyRevoked.problem, caResponseShown: "accepted", confirmedBySignedStatus: true };
      });

      await scenario("ca-rejects-the-account", async () => {
        leaf = await renew();
        await lab.forgetAccounts();
        const refusal = { status: 400, problem: "urn:ietf:params:acme:error:accountDoesNotExist" };
        const { job: { id } } = await ask(leaf.fingerprint);
        await finished(id, "blocked");
        const shown = await current(id);
        assert.deepEqual([shown.caResponse.state, shown.confirmation.state], ["rejected", "not_started"]);
        await worker();
        await delay(4000);
        assert.deepEqual(lab.posts(leaf.fingerprint), [refusal], "A rejection is never retried automatically");
        // Only a person can ask again.
        const { job: { id: again } } = await ask(leaf.fingerprint);
        await finished(again, "blocked");
        assert.deepEqual(lab.posts(leaf.fingerprint), [refusal, refusal]);
        return { caResponseShown: "rejected", problem: refusal.problem, automaticRetries: 0, newExplicitRequestAllowed: true };
      });
    }

    verifyInstalled(candidate.files, `${AGENT}/app`);
    report.status = "passed";
  } catch (error) {
    report.status = "failed";
    console.log(`Failure: ${error.message}`);
    const tail = (label, text) => console.log(`--- ${label}\n${text.split("\n").slice(-60).join("\n")}`);
    if (fs.existsSync(path.join(work, "api.log"))) {
      const lines = fs.readFileSync(path.join(work, "api.log"), "utf8").split("\n");
      tail("API", lines.filter(line => /warn|error/.test(line.slice(0, 20)) && !line.includes("AUTH_ATTEMPT")).join("\n"));
    }
    tail("agent", spawnSync("journalctl", ["-u", UNIT, "--since", `@${Math.floor(Date.parse(report.startedAt) / 1000)}`, "-n", "60", "--no-pager", "-o", "cat"], { encoding: "utf8" }).stdout || "");
    process.exitCode = 1;
  } finally {
    report.finishedAt = new Date().toISOString();
    // Only what this run created: its agent, its API, its CA and its work folder.
    spawnSync("systemctl", ["stop", UNIT]);
    if (fs.existsSync(path.join(work, "candidate"))) spawnSync("sh", [path.join(work, "candidate/package/scripts/install-agent.sh"), "--uninstall"]);
    await stopApi().catch(() => {});
    for (const session of [requester, reviewer]) await session?.pool.end().catch(() => {});
    await pool?.end().catch(() => {});
    await lab?.close();
    spawnSync("userdel", [USER]);
    for (const owned of [AGENT, `/etc/systemd/system/${UNIT}.d`, CERTIFICATES, work]) fs.rmSync(owned, { recursive: true, force: true });
    if (inputs.report) { fs.mkdirSync(path.dirname(inputs.report), { recursive: true }); fs.writeFileSync(inputs.report, `${JSON.stringify(report, null, 2)}\n`); }
    console.log(`Issuer revocation qualification: ${report.status}, ${report.scenarios.filter(entry => entry.status === "passed").length} scenario(s) passed`);
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
