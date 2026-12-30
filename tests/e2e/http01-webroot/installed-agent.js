"use strict";

/**
 * HTTP-01 on an installed Linux agent: package, installer, systemd service,
 * signed jobs from the API, Certbot, an ACME test CA and a real web server.
 *
 *   sudo node tests/e2e/http01-webroot/installed-agent.js
 *
 * It installs a system service, so it runs only on a disposable GitHub-hosted
 * runner. It needs the migrated test stack and Certbot in /opt/certbot.
 */

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { randomUUID, X509Certificate, createPrivateKey } = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");
const { after, before, it } = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");
const tls = require("node:tls");

const { buildCandidate } = require("../../../scripts/certops-agent-package");
const { createApiFixture } = require("../helpers/certops-api-fixture");
const { renewByToken, verifyServedLeaf } = require("./automation-renewal");

const REPO = path.resolve(__dirname, "../../..");
const API = "http://127.0.0.1:4000";
const CAPABILITY = "acme-http01-webroot-v1";
const CA = "https://localhost:14000/dir";
const UNIT = "tokentimer-agent.service";
const STATE = "/opt/tokentimer-agent/state";
const USER = "tokentimer-agent";
const SITE_NAMES = ["served.example.test", "www.served.example.test"];
const DNS_NAMES = ["dns.example.test", "*.dns.example.test"];

assert.equal(process.platform, "linux");
assert.equal(process.getuid(), 0, "run as root");
assert.equal(process.env.GITHUB_ACTIONS, "true", "runs only on a disposable GitHub-hosted runner");
assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
assert.ok(!fs.existsSync("/opt/tokentimer-agent"), "an agent is already installed on this host");

const lab = fs.mkdtempSync("/var/lib/tokentimer-http01-");
const webroot = path.join(lab, "site");
const wellKnown = path.join(webroot, ".well-known");
const challengeDir = path.join(wellKnown, "acme-challenge");
const deployDir = path.join(lab, "deployed");
const caRoot = path.join(lab, "ca.pem");
const tlsServers = [];

let agentRowId;
let agentUid;
let fixture;
let installer;
let site;
let dnsSite;

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 5 * 60_000, ...options });
  assert.equal(result.status, 0, `${command} ${args[0]} failed: ${result.error?.message ?? result.stderr}`);
  return result.stdout.trim();
}

function compose(...args) {
  const files = ["compose.yml", "installed.yml"].flatMap((name) => ["--file", path.join(__dirname, name)]);
  return run("docker", ["compose", "--project-name", path.basename(lab).toLowerCase(), ...files, ...args], {
    env: { ...process.env, LAB_DIR: lab },
  });
}

async function waitFor(check, message, timeoutMs = 120_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    assert.ok(Date.now() < deadline, `timed out: ${message}`);
    await delay(1000);
  }
}

async function api(route, method, body, status = 200) {
  const response = await fixture.request(`/api/v1/workspaces/${fixture.workspaceId}/certops/${route}`, method, body);
  assert.equal(response.status, status, JSON.stringify(response.body));
  return response.body;
}

const unitProperty = (name) => run("systemctl", ["show", UNIT, `--property=${name}`, "--value"]);
const mode = (file) => fs.statSync(file).mode & 0o777;
const agentCanWrite = (directory) =>
  spawnSync("runuser", ["-u", USER, "--", "test", "-w", directory]).status === 0;

/** Distinct challenge tokens the web server delivered to the CA for a name. */
function servedTokens(name) {
  const prefix = `${name} 200 /.well-known/acme-challenge/`;
  const lines = fs.readFileSync(path.join(lab, "logs/access.log"), "utf8").split("\n");
  return new Set(lines.filter((line) => line.startsWith(prefix)).map((line) => line.slice(prefix.length)));
}

function siteValidations() {
  return SITE_NAMES.map((name) => servedTokens(name).size);
}

function requireFreshChallenges() {
  // The service account only needs access to the lab.
  run("runuser", ["-u", USER, "--", "/opt/certbot/bin/python", "-I", "-", "systemd", caRoot], {
    cwd: lab,
    input: fs.readFileSync(path.join(__dirname, "require-fresh-challenges.py")),
    timeout: 30_000,
  });
}

async function install() {
  const bootstrap = await api("agent-bootstrap-tokens", "POST", {
    name: `http01-${randomUUID()}`,
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  }, 201);
  run("sh", [
    installer, "--api-url", API, "--workspace-id", fixture.workspaceId, "--allow-insecure-local-http",
    "--no-trust-store", "--write-path", deployDir, "--acme-webroot", webroot,
  ], { env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: bootstrap.plaintextToken } });
  await waitFor(() => !fs.existsSync(path.join(STATE, "bootstrap.env")), "agent registration");
}

/** Changes config.json in place, which keeps its owner and mode, then restarts. */
async function configure(change) {
  const file = path.join(STATE, "config.json");
  fs.writeFileSync(file, JSON.stringify(change(JSON.parse(fs.readFileSync(file, "utf8")))));
  await restart();
}

async function restart() {
  const previous = unitProperty("MainPID");
  const since = new Date();
  run("systemctl", ["restart", UNIT]);
  await waitFor(async () => {
    const { items } = await api("agents");
    return unitProperty("ActiveState") === "active" && unitProperty("MainPID") !== previous &&
      new Date(items.find(({ id }) => id === agentRowId)?.lastSeenAt ?? 0) > since;
  }, "agent heartbeat after the restart");
}

async function finishedJob(id) {
  return waitFor(async () => {
    const { job } = await api(`jobs/${id}`);
    return ["succeeded", "failed", "rejected", "blocked", "orphaned_unknown_effect"].includes(job.status) && job;
  }, `job ${id}`, 180_000);
}

function issueBody(names, certPath, challenge, verifyPort) {
  return {
    operation: "issue",
    idempotencyKey: randomUUID(),
    assignedAgentId: agentRowId,
    payload: {
      target: { type: "domain", reference: names[0] },
      sans: names,
      certPath,
      commandRef: "certbot",
      caEndpoint: CA,
      acmeKind: "certbot",
      verifyHost: names[0],
      verifyPort,
      ...challenge,
    },
  };
}

const http01 = { challengeType: "http-01", webrootRef: "site" };

/** Presents whatever certificate is on disk when the agent connects. */
async function serve(certificate) {
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    try {
      const secureContext = tls.createSecureContext({
        cert: fs.readFileSync(certificate.certPath),
        key: fs.readFileSync(certificate.keyPath),
      });
      const secure = new tls.TLSSocket(socket, { isServer: true, secureContext });
      secure.on("error", () => {});
      secure.on("secure", () => secure.end());
    } catch {
      socket.destroy();
    }
  });
  tlsServers.push(server);
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  return server.address().port;
}

/** Issues a certificate that a TLS server presents once the agent deployed it. */
async function issue(names, name, challenge) {
  const certificate = { names, certPath: path.join(deployDir, name) };
  const port = await serve(certificate);
  certificate.port = port;
  const { job } = await api("jobs", "POST", issueBody(names, certificate.certPath, challenge, port), 201);
  assert.ok(job.subjectId);
  certificate.id = job.subjectId;
  certificate.keyPath = path.join(STATE, "keys", `${job.subjectId}.key.pem`);
  return { certificate, job: await finishedJob(job.id) };
}

function readLeaf({ certPath, keyPath, names }) {
  const leaf = new X509Certificate(fs.readFileSync(certPath));
  assert.ok(leaf.checkPrivateKey(createPrivateKey(fs.readFileSync(keyPath))), "the key must match the certificate");
  assert.deepEqual(leaf.subjectAltName.split(", ").sort(), names.map((name) => `DNS:${name}`).sort());
  assert.equal(fs.statSync(keyPath).uid, agentUid);
  assert.equal(mode(keyPath), 0o600);
  return leaf;
}

async function storedProfile({ id }) {
  const { rows } = await fixture.pool.query(
    `SELECT cp.id, cp.public_metadata->'renewalProfile' AS renewal
       FROM managed_certificates mc
       JOIN certificate_profiles cp ON cp.id = mc.profile_id AND cp.workspace_id = mc.workspace_id
      WHERE mc.workspace_id = $1 AND mc.id = $2`,
    [fixture.workspaceId, id],
  );
  assert.equal(rows.length, 1, "issuance must create a renewal profile");
  return rows[0];
}

before(async () => {
  fs.chmodSync(lab, 0o755);
  for (const directory of [webroot, path.join(lab, "logs"), deployDir]) fs.mkdirSync(directory, { mode: 0o755 });
  fs.writeFileSync(path.join(webroot, "index.html"), "site");
  fs.appendFileSync("/etc/hosts", `\n127.0.0.1 ${[...SITE_NAMES, DNS_NAMES[0]].join(" ")}\n`);
  compose("up", "--detach", "ca", "dns", "web");
  compose("cp", "ca:/test/certs/pebble.minica.pem", caRoot);
  fs.chmodSync(caRoot, 0o644);

  const candidate = path.join(lab, "candidate");
  const { archive } = buildCandidate({
    sourcePackage: path.join(REPO, "packages/agent"),
    outputRoot: candidate,
    capabilities: [],
    candidateSha: run("git", ["-c", `safe.directory=${REPO}`, "-C", REPO, "rev-parse", "HEAD"]),
  });
  const unpacked = path.join(lab, "package");
  fs.mkdirSync(unpacked);
  run("tar", ["-xzf", path.join(candidate, "artifacts", archive), "-C", unpacked]);
  installer = path.join(unpacked, "package/scripts/install-agent.sh");

  // The service uses the tested Node, not the one the runner image provides.
  fs.mkdirSync(`/etc/systemd/system/${UNIT}.d`);
  fs.writeFileSync(`/etc/systemd/system/${UNIT}.d/99-node.conf`,
    `[Service]\nExecStart=\nExecStart=${process.execPath} /opt/tokentimer-agent/app/bin/tokentimer-agent.js\n`);

  fixture = await createApiFixture(API);
  await install();
  agentRowId = (await api("agents")).items[0].id;
  agentUid = Number(run("id", ["-u", USER]));
}, { timeout: 10 * 60_000 });

after(async () => {
  if (installer) spawnSync("sh", [installer, "--uninstall"]);
  for (const server of tlsServers) server.close();
  await fixture?.cleanup();
  compose("down", "--volumes", "--timeout", "2");
  fs.rmSync(lab, { recursive: true, force: true });
});

const step = (name, task) => it(name, { timeout: 10 * 60_000 }, task);

step("the installer opens only the challenge directory", () => {
  for (const directory of [webroot, wellKnown]) {
    assert.equal(fs.statSync(directory).uid, 0);
    assert.equal(agentCanWrite(directory), false, directory);
  }
  assert.equal(fs.statSync(challengeDir).uid, 0);
  assert.equal(agentCanWrite(challengeDir), true);
  const writable = unitProperty("ReadWritePaths").split(/\s+/).map((entry) => entry.replace(/^-/, ""));
  assert.ok(writable.includes(challengeDir));
  assert.ok(!writable.includes(webroot));
  assert.equal(unitProperty("ProtectSystem"), "strict");
});

step("an inaccessible webroot leaves the installed agent and running service intact", () => {
  const previous = fs.statSync("/opt/tokentimer-agent/app").ino;
  const invocation = unitProperty("InvocationID");
  const grants = unitProperty("ReadWritePaths");
  const parent = fs.mkdtempSync(path.join(lab, "private-"));
  const siteRoot = path.join(parent, "site");
  fs.mkdirSync(siteRoot);
  const result = spawnSync("sh", [
    installer, "--api-url", API, "--workspace-id", fixture.workspaceId, "--allow-insecure-local-http",
    "--no-trust-store", "--write-path", deployDir, "--acme-webroot", siteRoot,
  ], {
    encoding: "utf8",
    env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "ttboot_unused_test_value" },
    timeout: 60_000,
  });
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /search permission/);
  assert.equal(fs.statSync("/opt/tokentimer-agent/app").ino, previous);
  assert.equal(unitProperty("InvocationID"), invocation);
  assert.equal(unitProperty("ReadWritePaths"), grants);
  assert.equal(unitProperty("ActiveState"), "active");
});

step("the agent offers HTTP-01 once a webroot is configured", async () => {
  await configure((config) => ({
    ...config,
    pollIntervalMs: 3000,
    heartbeatIntervalMs: 5000,
    declaredTargetSelectors: [...SITE_NAMES, DNS_NAMES[0]],
    declaredCommandProfileNames: ["certbot"],
    execution: { enabled: true, dryRun: false },
    acmeWebroots: { site: { path: webroot, domains: ["example.test"] } },
    policy: {
      allowedPaths: [deployDir, path.join(STATE, "keys")],
      allowedCaEndpoints: [CA],
      allowedWebroots: ["site"],
      allowedCommands: {
        certbot: {
          argv: ["env", `REQUESTS_CA_BUNDLE=${caRoot}`, "/opt/certbot/bin/certbot", "--agree-tos", "--register-unsafely-without-email"],
        },
      },
    },
  }));
  await waitFor(async () => (await api("agents")).items[0].declaredCapabilities.includes(CAPABILITY), "declared capability");
});

step("the API refuses a wildcard and explains the alternative", async () => {
  const response = await api("jobs", "POST",
    issueBody([`*.${SITE_NAMES[0]}`], path.join(deployDir, "wildcard.pem"), http01, 443), 400);
  assert.match(response.error, /Use DNS-01/);
  assert.equal((await api("jobs")).items.length, 0);
});

step("issues and deploys a certificate without any DNS provider", async () => {
  const config = JSON.parse(fs.readFileSync(path.join(STATE, "config.json"), "utf8"));
  assert.equal(config.dnsProviders, undefined);
  const { certificate, job } = await issue(SITE_NAMES, "site.pem", http01);
  assert.equal(job.status, "succeeded", job.errorMessage);
  site = { ...certificate, leaf: readLeaf(certificate), profile: await storedProfile(certificate) };
  for (const name of SITE_NAMES) assert.equal(servedTokens(name).size, 1);
  assert.deepEqual(fs.readdirSync(challengeDir), []);
  assert.deepEqual(site.profile.renewal.challenge, { type: "http-01", webrootRef: "site" });
  assert.equal(site.profile.renewal.dns, undefined);
  assert.ok(!JSON.stringify(site.profile.renewal).includes(webroot), "the control plane must not learn the path");
});

step("a missing challenge directory stops one job, and the installer restores it", async () => {
  fs.rmSync(wellKnown, { recursive: true });
  await restart();
  const before = servedTokens(SITE_NAMES[1]).size;
  const refused = await issue([SITE_NAMES[1]], "www.pem", http01);
  assert.equal(refused.job.status, "failed");
  assert.match(refused.job.errorMessage, /webroot|acme-challenge/i);
  assert.equal(fs.existsSync(refused.certificate.certPath), false);
  assert.equal(servedTokens(SITE_NAMES[1]).size, before);

  await install();
  assert.equal(agentCanWrite(challengeDir), true);
  const retried = await issue([SITE_NAMES[1]], "www.pem", http01);
  assert.equal(retried.job.status, "succeeded", retried.job.errorMessage);
});

step("DNS-01 still issues a wildcard on the same agent", async () => {
  const credentialsFile = path.join(STATE, "dns.json");
  fs.writeFileSync(credentialsFile, JSON.stringify({ baseUrl: "http://127.0.0.1:8055", allowInsecureLocalHttp: true }), { mode: 0o600 });
  fs.chownSync(credentialsFile, agentUid, Number(run("id", ["-g", USER])));
  await configure((config) => ({
    ...config,
    dnsProviders: { "pebble-challtestsrv": { credentialsFile }, zoneProviderMap: { "example.test": "pebble-challtestsrv" } },
    dnsPropagation: { resolvers: ["127.0.0.1:8053"], checkAuthoritative: false, intervalMs: 500, timeoutMs: 30_000 },
    policy: { ...config.policy, allowedDnsZones: ["example.test"], allowedDnsProviders: ["pebble-challtestsrv"] },
  }));
  const { certificate, job } = await issue(DNS_NAMES, "dns.pem", { dnsZone: "example.test", dnsProvider: "pebble-challtestsrv" });
  assert.equal(job.status, "succeeded", job.errorMessage);
  dnsSite = { ...certificate, leaf: readLeaf(certificate), profile: await storedProfile(certificate) };
  assert.deepEqual(dnsSite.profile.renewal.dns, { provider: "pebble-challtestsrv", zone: "example.test" });
  assert.equal(dnsSite.profile.renewal.challenge, undefined);
  assert.equal(servedTokens(DNS_NAMES[0]).size, 0);
});

step("the scheduler renews both certificates after a restart", async () => {
  for (const { profile } of [site, dnsSite]) await api(`profiles/${profile.id}`, "PATCH", { renewBeforeDays: 30 });
  await restart();
  const tokens = siteValidations();
  requireFreshChallenges();
  const { runRenewalSchedulerSweep } = require("../../../apps/api/services/certops/renewalScheduler");
  const sweep = await runRenewalSchedulerSweep({ dbPool: fixture.pool, env: process.env });
  assert.deepEqual(sweep.errors, []);

  for (const certificate of [site, dnsSite]) {
    const { rows } = await fixture.pool.query(
      `SELECT id, payload FROM certificate_jobs
        WHERE workspace_id = $1 AND subject_id = $2 AND operation = 'renew' AND source = 'automation'`,
      [fixture.workspaceId, String(certificate.id)],
    );
    assert.equal(rows.length, 1);
    const job = await finishedJob(rows[0].id);
    assert.equal(job.status, "succeeded", job.errorMessage);
    const leaf = readLeaf(certificate);
    assert.notEqual(leaf.serialNumber, certificate.leaf.serialNumber);
    assert.deepEqual((await storedProfile(certificate)).renewal, certificate.profile.renewal);
    const fields = Object.keys(rows[0].payload);
    assert.equal(fields.includes("challengeType"), certificate === site);
    assert.equal(fields.includes("dnsProvider"), certificate === dnsSite);
  }
  assert.deepEqual(siteValidations(), tokens.map((count) => count + 1));
  assert.deepEqual(fs.readdirSync(challengeDir), []);
});

step("a workspace token renews the served certificate after independent approval", async () => {
  const previous = readLeaf(site);
  await verifyServedLeaf(site.port, SITE_NAMES[0], previous);
  const challenges = siteValidations();
  requireFreshChallenges();
  const reviewer = await createApiFixture(API);
  try {
    await fixture.pool.query(
      "INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'workspace_manager')",
      [fixture.workspaceId, reviewer.userId],
    );
    await fixture.pool.query("UPDATE workspaces SET certops_require_approval_always=true WHERE id=$1", [fixture.workspaceId]);
    await renewByToken({ origin: API, owner: fixture, reviewer, certificateId: site.id, finishedJob });
    const renewed = readLeaf(site);
    assert.notEqual(renewed.serialNumber, previous.serialNumber);
    await verifyServedLeaf(site.port, SITE_NAMES[0], renewed);
    assert.deepEqual(siteValidations(), challenges.map((count) => count + 1));
    assert.deepEqual(fs.readdirSync(challengeDir), []);
  } finally {
    await reviewer.cleanup();
  }
});
