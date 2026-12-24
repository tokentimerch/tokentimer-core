"use strict";

/**
 * HTTP-01 across a reboot of the agent host. The machine runs the packaged
 * agent, the distribution's nginx and the distribution's Certbot. The API and
 * the ACME test CA stay up on the runner, as they would in production.
 *
 *   node --test trial/http01-distros/reboot.js
 */

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { randomUUID, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, it } = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");

const { buildCandidate } = require("../../scripts/certops-agent-package");
const { createApiFixture } = require("../../tests/e2e/helpers/certops-api-fixture");

assert.equal(process.env.GITHUB_ACTIONS, "true", "runs only on a disposable GitHub-hosted runner");
assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");

const REPO = path.resolve(__dirname, "../..");
const LAB = path.join(REPO, "tests/e2e/http01-webroot");
const API = "http://127.0.0.1:4000";
const CA = "https://localhost:14000/dir";
const NAME = "reboot.example.test";
const WEBROOT = "/var/www/lab";
const CHALLENGES = `${WEBROOT}/.well-known/acme-challenge`;
const STATE = "/opt/tokentimer-agent/state";
const DEPLOYED = "/etc/lab-tls/site.pem";
const SSH = ["-i", `${process.env.VM_DIR}/key`, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
  "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"];

let agentRowId;
let certificateId;
let fixture;
let profileId;
let serial;
let tunnel;
let closing = false;

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 5 * 60_000, ...options });
  assert.equal(result.status, 0, `${command} failed: ${result.error?.message ?? ""} ${result.stderr} ${result.stdout}`);
  return result.stdout.trim();
}

/** Runs a script as root on the machine. */
const guest = (script) => run("ssh", ["-p", "2222", ...SSH, "lab@127.0.0.1", "sudo env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash -se"], { input: `set -e\n${script}\n` });
const upload = (from, to) => run("scp", ["-P", "2222", ...SSH, from, `lab@127.0.0.1:${to}`]);
const bootId = () => guest("cat /proc/sys/kernel/random/boot_id");

function compose(...args) {
  const files = ["compose.yml", "installed.yml"].flatMap((name) => ["--file", path.join(LAB, name)]);
  return run("docker", ["compose", "--project-name", "http01-reboot", ...files, ...args], { env: { ...process.env, LAB_DIR: "/tmp/unused" } });
}

/** The API and the CA keep their loopback addresses on the machine. */
function keepTunnel() {
  tunnel = spawn("ssh", ["-N", "-p", "2222", ...SSH, "-o", "ExitOnForwardFailure=yes",
    "-R", "127.0.0.1:4000:127.0.0.1:4000", "-R", "127.0.0.1:14000:127.0.0.1:14000", "lab@127.0.0.1"], { stdio: "ignore" });
  tunnel.once("exit", () => { if (!closing) setTimeout(keepTunnel, 1000); });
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

const agentRow = async () => (await api("agents")).items.find(({ id }) => id === agentRowId);
const seenAfter = (since) => waitFor(async () => new Date((await agentRow())?.lastSeenAt ?? 0) > since, "agent heartbeat", 5 * 60_000);

async function finishedJob(id, expected = "succeeded") {
  const job = await waitFor(async () => {
    const { job: current } = await api(`jobs/${id}`);
    return ["succeeded", "failed", "rejected", "blocked", "orphaned_unknown_effect"].includes(current.status) && current;
  }, `job ${id}`, 180_000);
  assert.equal(job.status, expected, job.errorMessage);
  return job;
}

const deployedSerial = () => new X509Certificate(guest(`cat ${DEPLOYED}`)).serialNumber;
const servedTokens = () => new Set(guest("cat /var/log/nginx/lab.log 2>/dev/null || true").split("\n")
  .filter((line) => line.startsWith(`${NAME} 200 /.well-known/acme-challenge/`))).size;

/** Nothing on the machine was repaired by hand between the boot and these checks. */
async function backAfterBoot(cut) {
  const previous = bootId();
  const processBefore = guest("systemctl show tokentimer-agent --property=MainPID --value");
  cut();
  await waitFor(() => {
    const result = spawnSync("ssh", ["-p", "2222", ...SSH, "lab@127.0.0.1", "cat /proc/sys/kernel/random/boot_id"], { encoding: "utf8", timeout: 15_000 });
    return result.status === 0 && result.stdout.trim() !== previous;
  }, "the machine did not boot again", 5 * 60_000);
  await seenAfter(new Date());
  assert.equal(guest("systemctl is-active tokentimer-agent nginx"), "active\nactive");
  assert.ok((await agentRow()).declaredCapabilities.includes("acme-http01-webroot-v1"));
  const writable = guest("systemctl show tokentimer-agent --property=ReadWritePaths --value").split(/\s+/).map((entry) => entry.replace(/^-/, ""));
  assert.ok(writable.includes(CHALLENGES));
  assert.ok(!writable.includes(WEBROOT));
  console.log(`agent back: process ${processBefore} before, ${guest("systemctl show tokentimer-agent --property=MainPID,NRestarts,ActiveEnterTimestamp | tr '\\n' ' '")}`);
}

async function renewsBySchedule() {
  const tokens = servedTokens();
  const { runRenewalSchedulerSweep } = require("../../apps/api/services/certops/renewalScheduler");
  assert.deepEqual((await runRenewalSchedulerSweep({ dbPool: fixture.pool, env: process.env })).errors, []);
  const { rows } = await fixture.pool.query(
    `SELECT id, payload FROM certificate_jobs WHERE workspace_id = $1 AND subject_id = $2 AND operation = 'renew'
      AND source = 'automation' ORDER BY created_at DESC LIMIT 1`, [fixture.workspaceId, String(certificateId)]);
  assert.equal(rows[0].payload.challengeType, "http-01");
  await finishedJob(rows[0].id);
  const renewed = deployedSerial();
  assert.notEqual(renewed, serial);
  assert.equal(servedTokens(), tokens + 1, "the CA must read a new file through the web server");
  assert.equal(guest(`ls -A ${CHALLENGES}`), "");
  serial = renewed;
}

before(async () => {
  compose("up", "--detach", "ca", "dns");
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "http01-reboot-"));
  const { archive } = buildCandidate({
    sourcePackage: path.join(REPO, "packages/agent"), outputRoot: path.join(work, "candidate"), capabilities: [],
    candidateSha: run("git", ["-C", REPO, "rev-parse", "HEAD"]),
  });
  upload(path.join(work, "candidate/artifacts", archive), "/tmp/agent.tgz");
  upload(path.join(LAB, "pki/ca.pem"), "/tmp/ca.pem");
  upload(path.join(__dirname, "tls-server.js"), "/tmp/tls-server.js");
  guest(`
    install -m 0644 /tmp/ca.pem /etc/lab-ca.pem
    install -m 0644 /tmp/tls-server.js /usr/local/lib/lab-tls.js
    echo '127.0.0.1 ${NAME}' >> /etc/hosts
    install -d -m 0755 /var/www ${WEBROOT} /etc/lab-tls
    echo site > ${WEBROOT}/index.html
    if command -v restorecon >/dev/null; then restorecon -R /var/www; fi
    cat > /etc/nginx/conf.d/lab.conf <<'CONF'
log_format lab '$host $status $uri';
server { listen 80; server_name ${NAME}; root ${WEBROOT}; access_log /var/log/nginx/lab.log lab; }
CONF
    cat > /etc/systemd/system/lab-tls.service <<'UNIT'
[Service]
ExecStart=/usr/local/bin/node /usr/local/lib/lab-tls.js
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now nginx lab-tls
    install -d /srv/agent && tar -xzf /tmp/agent.tgz -C /srv/agent
  `);
  fixture = await createApiFixture(API);
  keepTunnel();
  await waitFor(() => guest("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4000/ || true") !== "000", "tunnel to the API");
}, { timeout: 15 * 60_000 });

after(async () => {
  console.log(guest("journalctl -u tokentimer-agent --no-pager -n 60 || true"));
  closing = true;
  tunnel?.kill();
  await fixture?.cleanup();
  compose("down", "--volumes", "--timeout", "2");
});

const step = (name, options, task = options) => it(name, { timeout: 15 * 60_000, ...(task === options ? {} : options) }, task);

step("installs the agent and issues with the distribution's nginx and Certbot", async () => {
  const bootstrap = await api("agent-bootstrap-tokens", "POST", {
    name: `reboot-${randomUUID()}`, expiresAt: new Date(Date.now() + 3_600_000).toISOString() }, 201);
  console.log(guest(`TOKENTIMER_AGENT_BOOTSTRAP_TOKEN='${bootstrap.plaintextToken}' sh /srv/agent/package/scripts/install-agent.sh \
    --api-url ${API} --workspace-id ${fixture.workspaceId} --allow-insecure-local-http --write-path /etc/lab-tls --acme-webroot ${WEBROOT} 2>&1`));
  await waitFor(() => guest(`test -e ${STATE}/bootstrap.env && echo waiting || true`) === "", "agent registration");
  agentRowId = (await api("agents")).items[0].id;
  const settings = {
    pollIntervalMs: 3000, heartbeatIntervalMs: 5000, declaredTargetSelectors: [NAME], declaredCommandProfileNames: ["certbot"],
    execution: { enabled: true, dryRun: false }, acmeWebroots: { site: { path: WEBROOT, domains: ["example.test"] } },
    policy: {
      allowedPaths: ["/etc/lab-tls", `${STATE}/keys`], allowedCaEndpoints: [CA], allowedWebroots: ["site"],
      allowedCommands: { certbot: { argv: ["env", "REQUESTS_CA_BUNDLE=/etc/lab-ca.pem", "/usr/bin/certbot", "--agree-tos", "--register-unsafely-without-email"] } },
    },
  };
  guest(`node -e '
    const fs = require("fs"), file = "${STATE}/config.json";
    fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file)), ...JSON.parse(process.argv[1]) }));
  ' '${JSON.stringify(settings)}'
  systemctl restart tokentimer-agent`);
  await waitFor(async () => (await agentRow()).declaredCapabilities.includes("acme-http01-webroot-v1"), "declared capability");

  const { job } = await api("jobs", "POST", {
    operation: "issue", idempotencyKey: randomUUID(), assignedAgentId: agentRowId,
    payload: { target: { type: "domain", reference: NAME }, sans: [NAME], certPath: DEPLOYED, commandRef: "certbot", caEndpoint: CA,
      acmeKind: "certbot", verifyHost: NAME, verifyPort: 8443, challengeType: "http-01", webrootRef: "site" },
  }, 201);
  await finishedJob(job.id);
  certificateId = job.subjectId;
  serial = deployedSerial();
  assert.equal(servedTokens(), 1);
  const { rows } = await fixture.pool.query("SELECT profile_id FROM managed_certificates WHERE id = $1", [certificateId]);
  profileId = rows[0].profile_id;
  await api(`profiles/${profileId}`, "PATCH", { renewBeforeDays: 30 });
});

step("renews after a full reboot, without a manual step", async () => {
  await backAfterBoot(() => spawnSync("ssh", ["-p", "2222", ...SSH, "lab@127.0.0.1", "sudo systemctl reboot"], { timeout: 30_000 }));
  await renewsBySchedule();
});

step("renews after a power cut", async () => {
  await backAfterBoot(() => run("bash", [path.join(__dirname, "vm.sh"), "reset"]));
  await renewsBySchedule();
});

/** Runs the installer again on the registered agent, with only the given options. */
async function reinstall(options) {
  guest(`TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused sh /srv/agent/package/scripts/install-agent.sh \
    --api-url ${API} --workspace-id ${fixture.workspaceId} --allow-insecure-local-http --write-path /etc/lab-tls ${options} 2>&1`);
  await seenAfter(new Date());
  assert.equal((await api("agents")).items.length, 1, "the same agent must come back");
  return {
    memoryMax: guest("systemctl show tokentimer-agent --property=MemoryMax --value"),
    site: guest("systemctl show tokentimer-agent --property=ReadWritePaths --value").includes(CHALLENGES),
  };
}

async function issueSecond(name, expected) {
  const { job } = await api("jobs", "POST", {
    operation: "issue", idempotencyKey: randomUUID(), assignedAgentId: agentRowId,
    payload: { target: { type: "domain", reference: NAME }, sans: [NAME], certPath: `/etc/lab-tls/${name}.pem`, commandRef: "certbot",
      caEndpoint: CA, acmeKind: "certbot", challengeType: "http-01", webrootRef: "site" },
  }, 201);
  return finishedJob(job.id, expected);
}

step("an upgrade with a memory limit and a webroot applies both", async () => {
  assert.equal(guest("systemctl show tokentimer-agent --property=MemoryMax --value"), String(512 * 1024 ** 2));
  assert.deepEqual(await reinstall(`--memory-max 768M --acme-webroot ${WEBROOT}`), { memoryMax: String(768 * 1024 ** 2), site: true });
  await issueSecond("second", "succeeded");
});

step("without the options, a later upgrade keeps the limit and closes the site", async () => {
  assert.deepEqual(await reinstall(""), { memoryMax: String(768 * 1024 ** 2), site: false });
  const job = await issueSecond("third", "failed");
  console.log(`refused: ${job.errorCode} ${job.errorMessage}`);
  assert.match(job.errorMessage, /webroot|acme-challenge/i);
  assert.equal(guest("test -e /etc/lab-tls/third.pem && echo written || true"), "");
  assert.equal(deployedSerial(), serial, "the certificate in use must not change");
  assert.deepEqual(await reinstall(`--acme-webroot ${WEBROOT}`), { memoryMax: String(768 * 1024 ** 2), site: true });
  await issueSecond("third", "succeeded");
});

step("SELinux stays enforcing and refuses nothing", { skip: process.env.DISTRO !== "almalinux-9" }, () => {
  assert.equal(guest("getenforce"), "Enforcing");
  assert.equal(guest("systemctl is-active auditd"), "active");
  const denials = guest("ausearch --input-logs -m AVC,USER_AVC -i 2>&1 || true");
  console.log(denials.slice(0, 4000));
  assert.doesNotMatch(denials, /comm=(nginx|certbot|node|python)/);
});
