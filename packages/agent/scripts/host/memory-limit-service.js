"use strict";

/**
 * Checks the memory limit of the installed Linux service, on a disposable host.
 *
 * Uses the real installer, systemd unit and kernel limits, against a loopback
 * control plane. Scenarios:
 *
 *   renewal  packaged limit, operator override across reinstalls, then real
 *            Certbot renewals against a local Pebble CA
 *   backlog  a large backlog of undelivered outcomes: outage, restart, recovery
 *   stops    what the journal says when the agent, its heap or a child runs out
 *
 * Needs root, systemd, Node.js, and for "renewal" certbot, pebble and
 * pebble-challtestsrv on PATH. It installs and removes the agent, so it refuses
 * to run where one is already installed.
 *
 *   CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST=1 node memory-limit-service.js renewal
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { withPrograms } = require("./helper-programs");
const { MIB, createFaultServer, delay, entryIds, makeEntriesDue, seedEntries } = require("./outage-memory");
const { generateSigningKeyPair, signJobPayload } = require("../../src/signing");

const INSTALLER = path.resolve(__dirname, "../install-agent.sh");
const UNIT = "tokentimer-agent.service";
const ROOT = "/opt/tokentimer-agent";
const STATE = `${ROOT}/state`;
const DROPINS = `/etc/systemd/system/${UNIT}.d`;
// Readable from the sandboxed service, unlike /tmp (PrivateTmp) or /root.
const WORK = "/var/lib/tokentimer-memory-check";
// sudo resets PATH, and the installer must check the Node.js running this.
const PATH = `${path.dirname(process.execPath)}:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`;
const EXTRA_DROPINS = [`${DROPINS}/zz-node.conf`, `${DROPINS}/zz-leak.conf`];
const DEPLOY = `${WORK}/deployed`;
const PACKAGED_LIMIT = 512 * MIB;
const AGENT_ID = "agent-memory-check";
const PEBBLE_DIRECTORY = "https://127.0.0.1:14000/dir";

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 120_000, env: { ...process.env, PATH }, ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${command} ${args.join(" ")}\n${result.stdout}\n${result.stderr}`);
  return result.stdout.trim();
}

const property = (name) => run("systemctl", ["show", UNIT, "--property", name, "--value"]);
const mainPid = () => Number(property("MainPID"));
const journal = () => run("journalctl", ["-u", UNIT, "-o", "cat", "--no-pager"]);

function restart() {
  // These checks restart far more often than RestartSec allows in production.
  run("systemctl", ["reset-failed", UNIT]);
  run("systemctl", ["restart", UNIT]);
}

async function waitFor(check, label, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await delay(200);
  }
  throw new Error(`timed out waiting for: ${label}\n${journal().split("\n").slice(-25).join("\n")}`);
}

/** Highest memory charged to the service, sampled from its own cgroup. */
function watchCgroup() {
  const directory = `/sys/fs/cgroup${property("ControlGroup")}`;
  const peak = { anonMiB: 0, processes: 0 };
  const timer = setInterval(() => {
    try {
      const anon = Number(/^anon (\d+)$/m.exec(fs.readFileSync(`${directory}/memory.stat`, "utf8"))[1]);
      const pids = fs.readFileSync(`${directory}/cgroup.procs`, "utf8").trim().split("\n").length;
      peak.anonMiB = Math.max(peak.anonMiB, Math.round(anon / MIB));
      peak.processes = Math.max(peak.processes, pids);
    } catch {
      // The cgroup disappears between a stop and the next start.
    }
  }, 20);
  timer.unref();
  return () => {
    clearInterval(timer);
    // Page cache included, so this can be well above what the agent needs.
    const file = `${directory}/memory.peak`;
    return {
      ...peak,
      chargedMiB: fs.existsSync(file) ? Math.round(Number(fs.readFileSync(file, "utf8")) / MIB) : null,
    };
  };
}

function install(serverUrl, extra = []) {
  run("sh", [INSTALLER, "--api-url", serverUrl, "--workspace-id", "memory-check",
    "--allow-insecure-local-http", "--no-trust-store", "--write-path", DEPLOY, ...extra], {
    env: { ...process.env, PATH, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "ttboot_memory_check" },
  });
}

function configure(change) {
  const file = `${STATE}/config.json`;
  const config = { ...JSON.parse(fs.readFileSync(file, "utf8")), ...change };
  fs.writeFileSync(file, JSON.stringify(config, null, 2));
  restart();
}

const executionConfig = (certbotArgv) => ({
  pollIntervalMs: 500,
  heartbeatIntervalMs: 1000,
  execution: { enabled: true, dryRun: false },
  declaredTargetSelectors: ["memory.example.test"],
  policy: {
    allowedPaths: [DEPLOY, `${STATE}/keys`],
    allowedCommands: { certbot: { argv: certbotArgv } },
    allowedCaEndpoints: [PEBBLE_DIRECTORY],
    allowedDnsZones: ["example.test"],
    allowedDnsProviders: ["pebble-challtestsrv"],
  },
  dnsProviders: {
    "pebble-challtestsrv": { credentialsFile: `${STATE}/dns.json` },
    zoneProviderMap: { "example.test": "pebble-challtestsrv" },
  },
  dnsPropagation: { resolvers: ["127.0.0.1:8053"], checkAuthoritative: false, intervalMs: 500, timeoutMs: 30_000 },
});

function renewalJob(signingKey, index) {
  const now = Date.now();
  const job = {
    schemaVersion: 1,
    jobId: crypto.randomUUID(),
    workspaceId: "11111111-1111-4111-8111-111111111111",
    agentId: AGENT_ID,
    certificateId: "memory-check",
    action: "renew",
    target: { type: "domain", reference: "memory.example.test" },
    sans: ["memory.example.test", "*.memory.example.test"],
    requestedAt: new Date(now).toISOString(),
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 10 * 60_000).toISOString(),
    nonce: `nonce-${index}-${crypto.randomBytes(16).toString("hex")}`,
    claimId: `claim-${index}`,
    mode: "real",
    commandRef: "certbot",
    caEndpoint: PEBBLE_DIRECTORY,
    acmeKind: "certbot",
    dnsProvider: "pebble-challtestsrv",
    dnsZone: "example.test",
    certPath: `${DEPLOY}/fullchain.pem`,
    signingKeyId: signingKey.signingKeyId,
  };
  return { ...job, signature: signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem }) };
}

function writeDnsCredentials() {
  const file = `${STATE}/dns.json`;
  fs.writeFileSync(file, JSON.stringify({ baseUrl: "http://127.0.0.1:8055", allowInsecureLocalHttp: true }), { mode: 0o600 });
  run("chown", ["tokentimer-agent:tokentimer-agent", file]);
}

/** Runs `task` while a local Pebble CA and its DNS server are up. */
function withPebble(task) {
  const key = `${WORK}/pebble-key.pem`;
  const certificate = `${WORK}/pebble-cert.pem`;
  run("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", key, "-out", certificate]);
  const config = `${WORK}/pebble.json`;
  fs.writeFileSync(config, JSON.stringify({ pebble: {
    listenAddress: "127.0.0.1:14000", managementListenAddress: "127.0.0.1:15000",
    certificate, privateKey: key, httpPort: 5002, tlsPort: 5001,
  } }));
  // Options of Pebble v2.8.0, the version that the workflow installs.
  const programs = [
    { command: "pebble-challtestsrv", args: ["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "",
      "-dns01", "127.0.0.1:8053", "-management", "127.0.0.1:8055"] },
    // Pebble rejects 5% of valid nonces by default and Certbot retries only once.
    { command: "pebble", args: ["-config", config, "-dnsserver", "127.0.0.1:8053"],
      env: { ...process.env, PEBBLE_VA_NOSLEEP: "1", PEBBLE_WFE_NONCEREJECT: "0" } },
  ];
  const reachable = (client, url) => new Promise((resolve) => {
    const request = client.get(url, { rejectUnauthorized: false }, (response) => { response.resume(); resolve(true); });
    request.on("error", () => resolve(false));
  });
  return withPrograms(programs,
    async () => await reachable(https, PEBBLE_DIRECTORY) && await reachable(http, "http://127.0.0.1:8055/"), task);
}

async function checkRenewal({ server, signingKey }) {
  const url = server.url();
  assert.equal(Number(property("MemoryMax")), PACKAGED_LIMIT);
  assert.equal(Number(property("MemorySwapMax")), 0);
  install(url, ["--memory-max", "640M"]);
  assert.equal(Number(property("MemoryMax")), 640 * MIB);
  install(url);
  assert.equal(Number(property("MemoryMax")), 640 * MIB, "an upgrade must keep the operator's limit");
  install(url, ["--memory-max", "default"]);
  assert.equal(Number(property("MemoryMax")), PACKAGED_LIMIT);

  const report = {};
  await withPebble(async () => {
    writeDnsCredentials();
    // The TLS override is for the loopback test CA only.
    configure(executionConfig(["certbot", "--no-verify-ssl", "--agree-tos", "--register-unsafely-without-email"]));
    let finish = watchCgroup();
    await delay(5000);
    report.idle = finish();
    const restarts = property("NRestarts");
    finish = watchCgroup();
    const serials = new Set();
    for (let index = 0; index < 3; index += 1) {
      const job = renewalJob(signingKey, index);
      server.jobs.push(job);
      await waitFor(() => server.results.has(job.jobId), `renewal ${index + 1}`, 120_000);
      const result = server.results.get(job.jobId);
      assert.equal(result.status, "succeeded", result.errorMessage);
      serials.add(new crypto.X509Certificate(fs.readFileSync(job.certPath)).serialNumber);
    }
    assert.equal(serials.size, 3, "each renewal must deploy a new certificate");
    report.renewals = finish();
    assert.equal(property("NRestarts"), restarts, "no restart during the renewals");
  });
  return report;
}

async function checkBacklog({ server }) {
  const backlog = 900;
  run("systemctl", ["stop", UNIT]);
  const outbox = `${STATE}/outbox`;
  seedEntries(outbox, 0, backlog, 400 * 1024);
  run("chown", ["-R", "tokentimer-agent:tokentimer-agent", outbox]);
  await server.setMode("http-503");
  configure({ pollIntervalMs: 500, heartbeatIntervalMs: 1000, execution: { enabled: true, dryRun: true } });
  let finish = watchCgroup();
  await delay(15_000);
  const report = { backlogMiB: Math.round((backlog * 400) / 1024), outage: finish() };
  assert.equal(property("NRestarts"), "0", journal().slice(-2000));
  assert.equal(entryIds(outbox).length, backlog, "the outage must not lose an outcome");

  // A host reboot during the outage. Retry times persist, so clear them, as if
  // the retry delay had passed.
  run("systemctl", ["kill", "--signal=SIGKILL", UNIT]);
  await waitFor(() => property("NRestarts") === "1" && mainPid() > 0, "restart after a kill");
  assert.equal(entryIds(outbox).length, backlog, "a restart must not lose an outcome");
  run("systemctl", ["stop", UNIT]);
  makeEntriesDue(outbox);
  await server.setMode("healthy");
  run("systemctl", ["start", UNIT]);
  const restarts = property("NRestarts");
  finish = watchCgroup();
  await waitFor(() => entryIds(outbox).length === 0, "delivery after the outage", 180_000);
  report.recovery = finish();
  assert.equal(property("NRestarts"), restarts, "no restart while draining the backlog");
  assert.equal(server.delivered.size, backlog);
  return report;
}

/** Makes the real agent process grow, as a leak would. */
function installLeak(source) {
  const file = `${WORK}/leak.js`;
  fs.writeFileSync(file, `if (process.argv[1]?.endsWith("tokentimer-agent.js")) { ${source} }\n`);
  fs.writeFileSync(EXTRA_DROPINS[1], `[Service]\nEnvironment="NODE_OPTIONS=--require ${file}"\n`);
  run("systemctl", ["daemon-reload"]);
  restart();
}

function removeLeak() {
  fs.rmSync(EXTRA_DROPINS[1], { force: true });
  run("systemctl", ["daemon-reload"]);
}

const lines = (pattern) => journal().split("\n").filter((line) => pattern.test(line));

async function checkStops({ server, signingKey }) {
  const report = {};
  const explained = /tokentimer-agent: stopped: /;
  restart();
  await delay(1000);
  run("systemctl", ["kill", "--signal=SIGKILL", UNIT]);
  await waitFor(() => property("NRestarts") === "1" && mainPid() > 0, "restart after a manual kill");
  assert.deepEqual(lines(explained), [], "an ordinary stop or kill must not be blamed on memory");

  installLeak("const held = []; setInterval(() => held.push(Buffer.alloc(16 * 1024 * 1024, 1)), 20);");
  await waitFor(() => lines(explained).length > 0, "explanation of a kernel kill");
  report.serviceLimit = lines(/stopped: |OOM killer|Failed with result/).slice(0, 4);
  assert.match(lines(explained)[0], /service reached its memory limit \(512 MiB\)/);

  installLeak("const held = []; setInterval(() => { for (let i = 0; i < 2e5; i += 1) held.push({ i }); }, 5);");
  await waitFor(() => lines(/heap was full/).length > 0, "explanation of a heap abort", 90_000);
  report.heap = lines(/heap was full|heap out of memory/).slice(0, 2);
  removeLeak();

  // Only the ACME client exceeds the limit: the agent must live and report it.
  const hungry = `${WORK}/certbot`;
  fs.writeFileSync(hungry, "#!/usr/bin/python3\nheld = []\nwhile True: held.append(bytearray(16 * 1024 * 1024))\n", { mode: 0o755 });
  writeDnsCredentials();
  configure(executionConfig([hungry]));
  await waitFor(() => mainPid() > 0, "agent start");
  const pid = mainPid();
  const job = renewalJob(signingKey, 0);
  server.jobs.push(job);
  await waitFor(() => server.results.has(job.jobId), "result of the killed ACME client", 90_000);
  const result = server.results.get(job.jobId);
  assert.equal(result.status, "failed");
  assert.match(result.errorMessage, /killed \(SIGKILL\)/);
  assert.equal(mainPid(), pid, "the agent must survive the loss of a child process");
  report.child = { job: result.errorMessage, journal: lines(/OOM killer/).slice(-1) };
  return report;
}

async function main() {
  const scenarios = { renewal: checkRenewal, backlog: checkBacklog, stops: checkStops };
  const name = process.argv[2];
  assert.ok(Object.hasOwn(scenarios, name), `Usage: memory-limit-service.js ${Object.keys(scenarios).join("|")}`);
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0, "run as root");
  assert.equal(process.env.CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST, "1", "only for a disposable host");
  for (const target of [ROOT, `/etc/systemd/system/${UNIT}`, DROPINS, WORK]) {
    assert.equal(fs.existsSync(target), false, `${target} already exists`);
  }
  const signingKey = generateSigningKeyPair();
  const server = createFaultServer({ registration: {
    agentId: AGENT_ID,
    credential: `ttagent_${"a".repeat(16)}_${crypto.randomBytes(24).toString("hex")}`,
    protocolVersion: "1.0.0",
    signingKeyId: signingKey.signingKeyId,
    signingPublicKeyPem: signingKey.publicKeyPem,
  } });
  fs.mkdirSync(WORK, { recursive: true, mode: 0o755 });
  await server.start();
  try {
    // Run the service with this Node.js, which may not be on systemd's PATH.
    fs.mkdirSync(DROPINS, { mode: 0o755 });
    fs.writeFileSync(EXTRA_DROPINS[0],
      `[Service]\nExecStart=\nExecStart=${process.execPath} ${ROOT}/app/bin/tokentimer-agent.js\n`);
    install(server.url());
    await waitFor(() => fs.existsSync(`${STATE}/credential`), "registration");
    const report = await scenarios[name]({ server, signingKey });
    process.stdout.write(`${JSON.stringify({ scenario: name, node: process.version, ...report }, null, 2)}\n`);
  } finally {
    // First, so that a failed cleanup cannot leave it listening and keep this process alive.
    await server.stop();
    for (const file of EXTRA_DROPINS) fs.rmSync(file, { force: true });
    run("sh", [INSTALLER, "--uninstall"]);
    assert.equal(fs.existsSync(DROPINS), false, "uninstall must remove the generated drop-ins");
    fs.rmSync(ROOT, { recursive: true, force: true });
    fs.rmSync(WORK, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
