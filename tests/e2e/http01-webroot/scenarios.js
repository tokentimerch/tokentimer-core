"use strict";

/**
 * HTTP-01 webroot scenarios, run inside the lab's agent container.
 *
 * They use the agent's own key, CSR, webroot and process code against a real
 * Certbot, CA and web server. The other Certbot arguments come from the agent's
 * DNS-01 adapter; only the challenge arguments are replaced.
 *
 * `node scenarios.js issue <name>` performs one issuance as a separate agent
 * process. `node --test scenarios.js` runs everything, and LAB_PHASE selects the
 * first issuance or the renewal that follows a restart.
 */

const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const dns = require("node:dns/promises");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

const { createAcmeAdapter } = require("/opt/agent/src/acme");
const { execWithoutShell } = require("/opt/agent/src/acme/command");
const { withWebrootChallenge } = require("/opt/agent/src/acme/http01-challenge");
const {
  authorizeHttp01,
  classifyCertbotHttp01Failure,
  inspectWebroot,
  validateAcmeWebroots,
} = require("/opt/agent/src/acme/http01-webroot");
const { generateCsr, generateKeyPairToFile } = require("/opt/agent/src/keys");

const DIRECTORY_URL = "https://pebble:14000/dir";
const CHALLENGE_DIR = "/var/www/html/.well-known/acme-challenge";
const STATE_DIR = "/state";
const CERTBOT_CONFIG_DIR = path.join(STATE_DIR, "acme", "certbot", "config");
const ISSUED_DIR = path.join(STATE_DIR, "issued");
const SERVED = "served.example.test";
const COMMAND_PROFILE = {
  argv: [
    "env", "REQUESTS_CA_BUNDLE=/opt/lab-ca.pem",
    "certbot", "--agree-tos", "--register-unsafely-without-email",
  ],
};
const ACME_WEBROOTS = validateAcmeWebroots({ site: { path: "/var/www/html", domains: ["example.test"] } });

/** Certbot arguments the agent uses today, with only the challenge replaced. */
async function certbotCommand({ domains, csrPath, outCertPath, challengeArgs }) {
  let command;
  const adapter = createAcmeAdapter({
    kind: "certbot",
    commandProfile: COMMAND_PROFILE,
    execFileImpl: (file, args, options, callback) => {
      command = { argv: [file, ...args], env: options.env };
      callback(null, "", "");
    },
  });
  await adapter.runRenewal({
    caEndpoint: DIRECTORY_URL,
    domains,
    csrPath,
    outCertPath,
    stateDir: STATE_DIR,
    checkCaEndpoint: () => ({ allowed: true }),
  });
  const start = command.argv.indexOf("--preferred-challenges");
  const end = command.argv.indexOf("--csr");
  assert.ok(start > 0 && end > start);
  command.argv.splice(start, end - start, ...challengeArgs);
  assert.ok(!command.argv.some((argument) => /dns|manual/i.test(argument)), "no DNS argument may remain");
  return command;
}

async function issue(domains, { signal = null } = {}) {
  const authorization = authorizeHttp01({
    webrootRef: "site",
    domains,
    acmeKind: "certbot",
    acmeWebroots: ACME_WEBROOTS,
    allowedWebroots: ["site"],
    protectedPaths: [STATE_DIR],
  });
  if (!authorization.ok) return authorization;

  fs.mkdirSync(ISSUED_DIR, { recursive: true, mode: 0o700 });
  const base = path.join(ISSUED_DIR, `${domains[0]}-${crypto.randomBytes(4).toString("hex")}`);
  const files = { key: `${base}.key.pem`, csr: `${base}.csr.pem`, cert: `${base}.pem`, fullchain: `${base}.fullchain.pem` };
  generateKeyPairToFile({ keyPath: files.key });
  fs.writeFileSync(files.csr, generateCsr({ keyPath: files.key, subject: { commonName: domains[0] }, altNames: domains }).csrPem);

  const run = await withWebrootChallenge(
    { webroot: authorization.webroot, certbotConfigDir: CERTBOT_CONFIG_DIR, protectedPaths: [STATE_DIR], signal },
    async (challengeArgs) => {
      const { argv, env } = await certbotCommand({ domains, csrPath: files.csr, outCertPath: files.cert, challengeArgs });
      return execWithoutShell(childProcess.execFile, argv, 60_000, env, signal);
    },
  );
  if (!run.ok) return run;
  const { exitCode, stdout, stderr } = run.value;
  const removedChallengeFiles = run.removedChallengeFiles;
  if (exitCode !== 0) {
    const failure = classifyCertbotHttp01Failure({ stdout, stderr });
    return { ok: false, exitCode, removedChallengeFiles, issued: fs.existsSync(files.cert), stdout, stderr, ...failure };
  }
  const leaf = new crypto.X509Certificate(fs.readFileSync(files.cert));
  const privateKey = crypto.createPrivateKey(fs.readFileSync(files.key));
  assert.ok(leaf.checkPrivateKey(privateKey), "the certificate must match the agent's local key");
  assert.deepEqual(leaf.subjectAltName.split(", ").sort(), domains.map((name) => `DNS:${name}`).sort());
  assert.ok(fs.readFileSync(files.fullchain, "utf8").match(/BEGIN CERTIFICATE/g).length >= 2);
  return { ok: true, serial: leaf.serialNumber, removedChallengeFiles };
}

async function pointName(name, address) {
  for (const [endpoint, body] of [["clear-a", { host: name }], ["add-a", { host: name, addresses: [address] }]]) {
    const response = await fetch(`http://dns:8055/${endpoint}`, { method: "POST", body: JSON.stringify(body) });
    assert.equal(response.status, 200);
  }
}

async function waitForServices() {
  const deadline = Date.now() + 20_000;
  for (;;) {
    const attempts = await Promise.allSettled([
      ...["http://web/", "http://dns:8055/"].map((url) => fetch(url)),
      new Promise((resolve, reject) => {
        const socket = require("node:net").connect(14000, "pebble", () => resolve(socket.destroy()));
        socket.on("error", reject);
      }),
    ]);
    if (attempts.every(({ status }) => status === "fulfilled")) return;
    assert.ok(Date.now() < deadline, "lab services did not start");
    await delay(200);
  }
}

function webRequests(host) {
  return fs.readFileSync("/logs/access.log", "utf8").split("\n").filter((line) => line.startsWith(`${host} `));
}

/** Distinct tokens served to the CA, which fetches each one from several places. */
function servedTokens(host) {
  const served = webRequests(host).filter((line) => line.startsWith(`${host} 200 /.well-known/acme-challenge/`));
  return [...new Set(served.map((line) => line.slice(line.lastIndexOf("/") + 1)))];
}

/** Holds port 80 open without answering, so a challenge stays in progress. */
async function withStalledWebServer(name, task) {
  const address = Object.values(os.networkInterfaces()).flat().find((entry) => entry.family === "IPv4" && !entry.internal).address;
  const server = http.createServer(() => {});
  await new Promise((resolve, reject) => server.once("error", reject).listen(80, address, resolve));
  await pointName(name, address);
  try {
    return await task();
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await pointName(name, (await dns.lookup("web", 4)).address);
  }
}

async function challengeFile() {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const [token] = fs.readdirSync(CHALLENGE_DIR);
    if (token) return token;
    await delay(20);
  }
  throw new Error("Certbot did not write a challenge file");
}

function certbotPids() {
  return fs.readdirSync("/proc").filter((entry) => /^\d+$/.test(entry)).map(Number).filter((pid) => {
    try {
      return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").includes("certonly");
    } catch (_err) {
      return false;
    }
  });
}

function startAgentProcess(name) {
  const child = childProcess.spawn(process.execPath, [__filename, "issue", name], { stdio: ["ignore", "pipe", "inherit"] });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  const exited = new Promise((resolve) => child.once("close", (code) => resolve({ code, output })));
  return { child, exited };
}

function assertFailed(result, code) {
  assert.equal(result.ok, false);
  assert.equal(result.code, code, JSON.stringify(result, null, 2));
  assert.ok(!result.issued, "a failed order must not leave a certificate");
}

function defineScenarios() {
  const { afterEach, before, it } = require("node:test");

  before(async () => {
    await waitForServices();
    const web = (await dns.lookup("web", 4)).address;
    for (const name of [SERVED, `www.${SERVED}`, "wrong-root.example.test", "redirect-served.example.test", "redirect-login.example.test"]) {
      await pointName(name, web);
    }
    await pointName("closed.example.test", (await dns.lookup("dns", 4)).address);
  });
  afterEach(() => assert.deepEqual(fs.readdirSync(CHALLENGE_DIR), [], "no challenge file may remain published"));

  const serialFile = path.join(STATE_DIR, "first-serial");

  if (process.env.LAB_PHASE === "renew") {
    it("renews after a restart with a new validation and the same ACME account", async () => {
      const previousTokens = servedTokens(SERVED);
      const accounts = () => fs.readdirSync(path.join(CERTBOT_CONFIG_DIR, "accounts", "pebble:14000", "dir"));
      const accountsBefore = accounts();
      const renewed = await issue([SERVED, `www.${SERVED}`]);
      assert.equal(renewed.ok, true, JSON.stringify(renewed));
      assert.notEqual(renewed.serial, fs.readFileSync(serialFile, "utf8"));
      assert.equal(servedTokens(SERVED).length, previousTokens.length + 1);
      assert.deepEqual(accounts(), accountsBefore);
      assert.equal(accountsBefore.length, 1);
    });
    return;
  }

  it("issues a certificate for every requested name", async () => {
    const issued = await issue([SERVED, `www.${SERVED}`]);
    assert.equal(issued.ok, true, JSON.stringify(issued));
    assert.equal(servedTokens(SERVED).length, 1);
    assert.equal(servedTokens(`www.${SERVED}`).length, 1);
    fs.writeFileSync(serialFile, issued.serial);
  });

  it("reports an unreachable port 80", async () => {
    const result = await issue(["closed.example.test"]);
    assertFailed(result, "HTTP01_PORT80_UNREACHABLE");
    // Reporting stderr alone would hide the cause from the operator.
    assert.match(result.stderr, /Some challenges have failed/);
    assert.doesNotMatch(result.stderr, /Type:|Detail:|port 80|refused/);
  });

  it("reports a site that does not serve the configured webroot", async () => {
    assertFailed(await issue(["wrong-root.example.test"]), "HTTP01_CHALLENGE_NOT_SERVED");
    assert.ok(webRequests("wrong-root.example.test").every((line) => line.includes(" 404 ")));
  });

  it("follows a redirect that still serves the challenge", async () => {
    const before = servedTokens(SERVED).length;
    const issued = await issue(["redirect-served.example.test"]);
    assert.equal(issued.ok, true, JSON.stringify(issued));
    assert.ok(webRequests("redirect-served.example.test").some((line) => line.includes(" 301 ")));
    assert.equal(servedTokens(SERVED).length, before + 1);
  });

  it("reports a redirect to a login page", async () => {
    assertFailed(await issue(["redirect-login.example.test"]), "HTTP01_CHALLENGE_NOT_SERVED");
  });

  it("refuses wildcards and unlisted names before contacting the CA", async () => {
    assertFailed(await issue([`*.${SERVED}`]), "HTTP01_WILDCARD_UNSUPPORTED");
    assertFailed(await issue(["other.example.org"]), "HTTP01_DOMAIN_NOT_ALLOWED");
  });

  it("recognizes a directory the sandbox mounts read-only", () => {
    const webrootPath = "/srv/read-only";
    const result = inspectWebroot({ webrootPath, challengeDir: `${webrootPath}/.well-known/acme-challenge` });
    assert.equal(result.code, "HTTP01_WEBROOT_READ_ONLY");
  });

  it("serializes two agent processes that share one state directory", async () => {
    const results = await Promise.all([SERVED, `www.${SERVED}`].map((name) => startAgentProcess(name).exited));
    const issued = results.map(({ code, output }) => ({ code, ...JSON.parse(output) }));
    assert.ok(issued.every(({ code, ok }) => code === 0 && ok), JSON.stringify(issued));
    assert.notEqual(issued[0].serial, issued[1].serial);
  });

  it("cleans up when the execution lease is cancelled", async () => {
    await withStalledWebServer(SERVED, async () => {
      const lease = new AbortController();
      const pending = issue([SERVED], { signal: lease.signal });
      await challengeFile();
      lease.abort();
      const result = await pending;
      assert.equal(result.ok, false);
      assert.equal(result.exitCode, null);
      assert.deepEqual(certbotPids(), []);
    });
  });

  it("recovers after the agent and Certbot are killed during a challenge", async () => {
    const orphan = await withStalledWebServer(SERVED, async () => {
      const { child, exited } = startAgentProcess(SERVED);
      const token = await challengeFile();
      child.kill("SIGKILL");
      await exited;
      for (const pid of certbotPids()) process.kill(pid, "SIGKILL");
      while (certbotPids().length > 0) await delay(20);
      return token;
    });
    const otherToken = crypto.randomBytes(32).toString("base64url");
    const otherClient = path.join(CHALLENGE_DIR, otherToken);
    fs.writeFileSync(otherClient, `${otherToken}.${crypto.randomBytes(32).toString("base64url")}`);
    try {
      assert.deepEqual(fs.readdirSync(CHALLENGE_DIR).sort(), [orphan, otherToken].sort());
      const issued = await issue([SERVED]);
      assert.equal(issued.ok, true, JSON.stringify(issued));
      assert.equal(issued.removedChallengeFiles, 1);
      assert.deepEqual(fs.readdirSync(CHALLENGE_DIR), [otherToken]);
    } finally {
      fs.rmSync(otherClient, { force: true });
    }
  });
}

if (process.argv[2] === "issue") {
  issue(process.argv.slice(3)).then((result) => {
    process.stdout.write(JSON.stringify(result));
    process.exitCode = result.ok ? 0 : 1;
  });
} else {
  defineScenarios();
}
