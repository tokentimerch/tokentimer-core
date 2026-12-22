"use strict";
/**
 * Installs the exact Windows agent package with bundled Node.js on a disposable
 * GitHub runner, then lets the agent issue and renew one IIS certificate through
 * the real API, the real renewal scheduler and a local Pebble ACME server.
 *
 * node scripts/windows-bundle-acme-iis.js --candidate DIR --version X.Y.Z
 *   --source-commit SHA --report FILE [--unsigned]
 *
 * Without --unsigned the publisher signatures of the package are mandatory. With
 * it, the report says that it does not qualify the package.
 */
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const tls = require("node:tls");
const { spawn, spawnSync } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");
const { pathToFileURL } = require("node:url");
const { parseArgs } = require("node:util");
const { withPebble } = require("./certops-real-acme");
const { createApiFixture } = require("../tests/e2e/helpers/certops-api-fixture");
const { buildPublicWindowsIssue } = require("../tests/e2e/helpers/certops-windows-public-issuance");
const { renewalEnvironments, sweep } = require("../tests/e2e/helpers/certops-windows-two-renewals");

const root = path.resolve(__dirname, "..");
const installRoot = path.join(process.env.ProgramFiles || "", "TokenTimerAgent");
const bundledNode = path.join(installRoot, "app", "runtime", "amd64", "node.exe");
const { values: args } = parseArgs({ options: {
  candidate: { type: "string" }, version: { type: "string" }, "source-commit": { type: "string" },
  report: { type: "string" }, unsigned: { type: "boolean", default: false },
} });

// NTE_NOT_SUPPORTED and NTE_BAD_KEY_STATE: the key policy forbids the export. A
// missing right gives another error, which would prove nothing.
const EXPORT_REFUSED = { pkcs8: "0x80090029", pfx: "0x8009000B" };

const run = crypto.randomBytes(6).toString("hex");
const names = { target: `renewed-${run}.example.test`, witness: `witness-${run}.example.test` };
const work = path.join(process.env.ProgramFiles || "", `TokenTimerAgentAcmeIis-${run}`);

// acme.sh 3.1.2 does not quote the paths of its home folder, so it fails with the
// agent state in "C:\Program Files". Its command profile therefore replaces that
// folder with one without spaces, as an operator has to do with this package.
const acmeHome = path.join(process.env.SystemDrive || "", `/TokenTimerAcme-${run}`);
const ACME_WRAPPER = `#!/usr/bin/env bash
home="$1"; client="$2"; shift 2
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --home|--config-home) args+=("$1" "$home"); shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
LE_CONFIG_HOME="$home" exec bash "$client" "\${args[@]}"
`;

function powershell(argv, env = {}) {
  const clean = { ...process.env, ...env };
  // Windows PowerShell must not load the modules of PowerShell 7.
  for (const key of Object.keys(clean)) if (key.toLowerCase() === "psmodulepath") delete clean[key];
  const program = path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const result = spawnSync(program, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", ...argv],
    { encoding: "utf8", timeout: 600_000, env: clean, windowsHide: true });
  if (result.status !== 0) throw new Error(`PowerShell failed (${result.error?.code ?? result.status}): ${result.stdout}\n${result.stderr}`);
  return result.stdout.trim();
}

function windows(action, options = {}, env = {}) {
  console.log(`== ${action}`);
  const output = powershell(["-File", path.join(__dirname, "windows-bundle-acme-iis.ps1"), "-Action", action,
    "-CandidateDirectory", args.candidate, "-Version", args.version, "-SourceCommit", args["source-commit"],
    "-WorkDirectory", work, ...(args.unsigned ? ["-UnsignedTest"] : [])],
  { TT_ACTION_OPTIONS: JSON.stringify({ ...names, acmeHome, ...options }), ...env }).split(/\r?\n/);
  const result = output.pop();
  if (output.length) console.log(output.join("\n"));
  return JSON.parse(result);
}

async function until(what, condition, seconds = 180) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const value = await condition();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`Timed out: ${what}`);
    await delay(1000);
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer().once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function startApi() {
  const port = await freePort();
  const secret = () => crypto.randomBytes(32).toString("hex");
  const child = spawn(process.execPath, ["index.js"], { cwd: path.join(root, "apps", "api"), stdio: "ignore", env: {
    ...process.env, NODE_ENV: "test", HOST: "127.0.0.1", PORT: String(port), CERTOPS_ENABLED: "true", SESSION_SECRET: secret(),
    CERTOPS_SIGNING_ENCRYPTION_KEY: secret(), CERTOPS_REGISTRATION_ENCRYPTION_KEY: secret(),
    DISABLE_ADMIN_BOOTSTRAP: "true", ENABLE_METRICS: "false",
  } });
  const url = `http://127.0.0.1:${port}`;
  await until("API start", async () => {
    assert.equal(child.exitCode, null, "The API stopped during its start");
    return fetch(`${url}/health`).then(response => response.ok, () => false);
  });
  return { url, stop: () => child.kill() };
}

function download(url, ca) {
  return new Promise((resolve, reject) => {
    https.get(url, { ca, timeout: 10_000 }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => response.statusCode === 200 ? resolve(Buffer.concat(chunks)) : reject(new Error(`${url}: ${response.statusCode}`)));
    }).on("error", reject);
  });
}

// What a client sees: a verified TLS connection with SNI, as a DER certificate.
function served(host, port, ca) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host: "127.0.0.1", port, servername: host, ca, rejectUnauthorized: true, timeout: 10_000 }, () => {
      resolve(new crypto.X509Certificate(socket.getPeerCertificate().raw));
      socket.end();
    });
    socket.once("error", reject).once("timeout", () => socket.destroy(new Error(`TLS timeout: ${host}`)));
  });
}

const thumbprint = certificate => certificate.fingerprint.replace(/:/g, "");
const describe = certificate => ({
  serial: certificate.serialNumber, thumbprint: thumbprint(certificate), notAfter: certificate.validToDate.toISOString(),
  publicKeySha256: crypto.createHash("sha256").update(certificate.publicKey.export({ type: "spki", format: "der" })).digest("hex"),
});

async function journey(pebble, report, owned) {
  const before = windows("prepare");
  Object.assign(report, { system: before.system, build: before.build, assets: before.assets });
  const port = await freePort();
  owned.before = before;
  owned.port = port;

  const pebbleTls = fs.readFileSync(pebble.CERTOPS_PEBBLE_HTTPS_CERT);
  const authorities = [];
  for (const [route, store] of [["roots/0", "Root"], ["intermediates/0", "CA"]]) {
    const authority = new crypto.X509Certificate(await download(`https://127.0.0.1:15000/${route}`, pebbleTls));
    const entry = `${store}\\${thumbprint(authority)}`;
    assert.ok(!before.certificates.includes(entry), "The server already trusts this test authority");
    const file = path.join(work, `${store}.cer`);
    fs.writeFileSync(file, authority.raw);
    owned.certificates.push(entry);
    powershell(["-Command", `$null = Import-Certificate -FilePath '${file}' -CertStoreLocation Cert:\\LocalMachine\\${store}`]);
    authorities.push(authority.toString());
  }

  const witness = windows("sites", { port });
  owned.certificates.push(`My\\${witness.thumbprint}`);
  const witnessCertificate = new crypto.X509Certificate(Buffer.from(witness.certificate, "base64"));
  const witnessState = async () => ({
    tls: (await served(names.witness, port, witnessCertificate.toString())).raw.toString("base64"),
    binding: windows("bindings", { port })[names.witness],
  });
  const witnessBefore = await witnessState();
  assert.equal(witnessBefore.tls, witness.certificate);
  assert.ok(witnessBefore.binding.httpSys.toLowerCase().includes(witness.thumbprint.toLowerCase()));

  const api = await startApi();
  owned.stopApi = api.stop;
  const fixture = await createApiFixture(api.url);
  owned.fixture = fixture;
  const { pool, workspaceId, request } = fixture;
  const bootstrap = await request(`/api/v1/workspaces/${workspaceId}/certops/agent-bootstrap-tokens`, "POST",
    { name: "Bundled package", expiresAt: new Date(Date.now() + 3600_000).toISOString() });
  assert.equal(bootstrap.status, 201);
  windows("install", { apiUrl: api.url, workspaceId }, { TT_BOOTSTRAP_TOKEN: bootstrap.body.plaintextToken });
  const agent = await until("registration", async () =>
    (await pool.query("SELECT id,agent_id,agent_version FROM certops_agents WHERE workspace_id=$1 AND last_seen_at IS NOT NULL", [workspaceId])).rows[0]);
  assert.equal(agent.agent_version, args.version);

  fs.cpSync(path.join(installRoot, "state", "acme", "acme.sh", "dnsapi"), path.join(acmeHome, "dnsapi"), { recursive: true });
  const acmeWrapper = path.join(acmeHome, "acme-home.sh");
  fs.writeFileSync(acmeWrapper, ACME_WRAPPER);

  // What the operator adds after the installation: DNS credentials, local policy and ACME client.
  const credentialsFile = path.join(work, "dns.json");
  fs.writeFileSync(credentialsFile, JSON.stringify({ baseUrl: pebble.CERTOPS_PEBBLE_DNS_API, allowInsecureLocalHttp: true }));
  powershell(["-Command", `icacls.exe '${credentialsFile}' /inheritance:r /grant:r 'SYSTEM:(F)' '*S-1-5-32-544:(F)' /Q; exit $LASTEXITCODE`]);
  const configFile = path.join(installRoot, "state", "config.json");
  const config = JSON.parse(fs.readFileSync(configFile, "utf8"));
  Object.assign(config, {
    pollIntervalMs: 2000, heartbeatIntervalMs: 5000,
    declaredTargetSelectors: [names.target], declaredCommandProfileNames: ["qualification-acmesh"],
    execution: { enabled: true, dryRun: false },
    policy: {
      allowedPaths: [work], allowedCaEndpoints: [pebble.CERTOPS_PEBBLE_DIRECTORY],
      allowedCommands: { "qualification-acmesh": { argv: [process.env.CERTOPS_WINDOWS_BASH, acmeWrapper,
        acmeHome.replace(/\\/g, "/"), process.env.CERTOPS_WINDOWS_ACMESH, "--insecure", "--accountemail", "certops@example.test"] } },
      allowedDnsZones: ["example.test"], allowedDnsProviders: ["pebble-challtestsrv"],
    },
    dnsProviders: { "pebble-challtestsrv": { credentialsFile }, zoneProviderMap: { "example.test": "pebble-challtestsrv" } },
    dnsPropagation: { resolvers: [pebble.CERTOPS_PEBBLE_DNS_RESOLVER], checkAuthoritative: false, intervalMs: 500, timeoutMs: 30_000 },
  });
  fs.writeFileSync(configFile, JSON.stringify(config, null, 2));
  powershell(["-Command", "Restart-Service -Name TokenTimerAgent -Force"]);
  const started = windows("agent");
  assert.equal(started.nodePath.toLowerCase(), bundledNode.toLowerCase());
  assert.notEqual(started.nodePath.toLowerCase(), process.execPath.toLowerCase());

  // The job must have been claimed and completed by the installed agent.
  const finished = (what, id) => until(what, async () => {
    const job = (await pool.query("SELECT status,source,operation,claimed_by_agent_id,error_code,error_message FROM certificate_jobs WHERE id=$1", [id])).rows[0];
    assert.ok(!["failed", "rejected", "cancelled"].includes(job.status), `${what}: ${job.status}, ${job.error_code}: ${job.error_message}`);
    if (job.status !== "succeeded") return null;
    assert.equal(job.claimed_by_agent_id, agent.id);
    return { operation: job.operation, source: job.source, status: job.status };
  }, 300);
  const deployed = async () => {
    const certificate = await served(names.target, port, authorities);
    owned.certificates.push(`My\\${thumbprint(certificate)}`);
    assert.equal(certificate.checkHost(names.target), names.target);
    const binding = windows("bindings", { port })[names.target];
    assert.equal(binding.hash.toUpperCase(), thumbprint(certificate));
    assert.equal(binding.sslFlags, 1);
    assert.ok(binding.httpSys.toLowerCase().includes(thumbprint(certificate).toLowerCase()));
    const key = windows("key", { thumbprint: thumbprint(certificate) });
    assert.equal(key.usable, true);
    assert.equal(key.machineKey, true);
    assert.deepEqual({ pkcs8: key.pkcs8, pfx: key.pfx }, EXPORT_REFUSED);
    return { ...describe(certificate), key };
  };

  // The same attempt succeeds with the exportable key of the witness.
  const control = windows("key", { thumbprint: witness.thumbprint });
  assert.deepEqual([control.usable, control.pkcs8, control.pfx], [true, "exported", "exported"]);
  report.exportControl = control;
  report.acmeClient = "acme.sh 3.1.2, with a home folder outside the agent state";

  const issue = buildPublicWindowsIssue({ workspaceId, keyProfile: { keyAlgorithm: "rsa", keySize: 2048 }, domain: names.target,
    site: names.target, port, caEndpoint: pebble.CERTOPS_PEBBLE_DIRECTORY });
  const created = await request(issue.route, "POST", issue.body);
  assert.equal(created.status, 201, JSON.stringify(created.body));
  report.issue = { job: await finished("issuance", created.body.job.id), certificate: await deployed() };

  // The scheduler decides the renewal. Pebble issues six-day certificates, so the
  // supported 30-day threshold makes them due at once.
  const worker = await import(pathToFileURL(path.join(root, "apps", "worker", "src", "certops-worker.js")).href);
  const scheduled = await sweep(worker, pool, renewalEnvironments(worker, process.env).scheduled);
  assert.equal(scheduled.created, 1);
  const renewal = (await pool.query("SELECT id FROM certificate_jobs WHERE workspace_id=$1 AND subject_id=$2 AND operation='renew' AND source='automation'",
    [workspaceId, String(created.body.job.subjectId)])).rows;
  assert.equal(renewal.length, 1);
  report.renewal = { job: await finished("renewal", renewal[0].id), certificate: await deployed() };
  for (const field of ["serial", "thumbprint", "publicKeySha256"]) {
    assert.notEqual(report.renewal.certificate[field], report.issue.certificate[field], `The renewal kept the ${field}`);
  }

  assert.deepEqual(await witnessState(), witnessBefore, "The other site changed");
  report.witness = { unchanged: true, thumbprint: witness.thumbprint, tlsSha256: crypto.createHash("sha256").update(witnessCertificate.raw).digest("hex") };
  const ended = windows("agent");
  assert.deepEqual(ended, started, "The agent did not keep the same process");
  report.agent = { ...ended, testNodePath: process.execPath, sameProcessSinceConfiguration: true };
}

async function cleanup(owned) {
  const errors = [];
  let after;
  const attempt = async action => { try { await action(); } catch (error) { errors.push(error); } };
  await attempt(() => { if (owned.before) after = windows("cleanup", { port: owned.port, certificates: owned.certificates }); });
  await attempt(() => owned.fixture?.cleanup());
  await attempt(() => owned.stopApi?.());
  await attempt(() => {
    if (!after) return;
    assert.deepEqual(after.leftovers, []);
    assert.deepEqual(after.sites, owned.before.sites);
    // Windows may add public roots by itself, so only a removal is an error.
    assert.deepEqual(owned.before.certificates.filter(entry => !after.certificates.includes(entry)), []);
  });
  if (errors.length) throw new AggregateError(errors, `Cleanup failed: ${errors.map(error => error.message).join("; ")}`);
}

async function main() {
  assert.equal(process.platform, "win32");
  assert.ok(process.env.GITHUB_ACTIONS === "true" && process.env.RUNNER_ENVIRONMENT === "github-hosted", "A GitHub-hosted runner is required");
  for (const name of ["candidate", "version", "source-commit", "report"]) assert.ok(args[name], `--${name} is required`);
  const report = {
    schemaVersion: 1, kind: "windows-bundled-agent-acme-iis", status: "failed", signed: !args.unsigned,
    qualification: args.unsigned ? "none: this package is not signed" : "ACME and IIS renewal only",
    sourceSha: args["source-commit"], version: args.version, architecture: "amd64",
  };
  const owned = { certificates: [] };
  try {
    await withPebble(async pebble => {
      const errors = [];
      await journey(pebble, report, owned).catch(error => errors.push(error));
      await cleanup(owned).catch(error => errors.push(error));
      if (errors.length) throw new AggregateError(errors, errors[0].message);
    }, { deterministicNonces: true });
    report.status = "passed";
  } finally {
    fs.writeFileSync(args.report, `${JSON.stringify(report, null, 2)}\n`);
    console.log(JSON.stringify(report, null, 2));
  }
}

// The worker keeps its own database pool open.
main().then(() => process.exit(0), error => {
  console.error(error);
  process.exit(1);
});
