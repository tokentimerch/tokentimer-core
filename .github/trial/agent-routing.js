"use strict";
// A packaged agent, installed on this disposable machine, finds certificates. The alerts must
// reach the contact groups of that agent. Real API, database, installer, service and workers.
const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const windows = process.platform === "win32";
const repo = path.resolve(__dirname, "../..");
const packageDir = process.env.TRIAL_PACKAGE_DIR;
const API = "http://127.0.0.1:4000";
Object.assign(process.env, {
  NODE_ENV: "test", TEST_API_URL: API, TT_TEST_DB_PORT: process.env.DB_PORT, CERTOPS_ENABLED: "true", SESSION_SECRET: "trial-session-secret",
  CERTOPS_SIGNING_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"), CERTOPS_REGISTRATION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"),
});
const { request, TestUtils } = require(path.join(repo, "tests/integration/setup"));
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const run = (file, args, options = {}) => execFileSync(file, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...options });
const powershell = (script, env = {}) => run("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", `$ErrorActionPreference='Stop'; ${script}`],
  { env: { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toLowerCase() !== "psmodulepath")), ...env } });
const results = [];
const pass = (text) => { results.push(text); console.log(`PASSED: ${text}`); };
async function until(what, check, seconds = 180) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`Timed out: ${what}`);
    await wait(1000);
  }
}

const mails = [];
// Linux runners use a real SMTP server (Mailpit) when MAILPIT_API is set; Windows keeps the socket receiver.
const MAILPIT = process.env.MAILPIT_API || "";
async function collectMails() {
  if (!MAILPIT) return mails;
  const list = await (await fetch(`${MAILPIT}/api/v1/messages?limit=500`)).json();
  const out = [];
  for (const item of list.messages || []) {
    const full = await (await fetch(`${MAILPIT}/api/v1/message/${item.ID}`)).json();
    const addresses = (key) => (full[key] || []).map((entry) => String(entry.Address).toLowerCase());
    out.push({ id: item.ID, recipients: [...addresses("To"), ...addresses("Cc"), ...addresses("Bcc")].sort(), text: `${full.Subject}\n${full.Text}` });
  }
  return out;
}
function decode(raw) {
  const text = [raw, raw.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))];
  for (const block of raw.match(/(?:^[A-Za-z0-9+/=]{40,}\r?\n?)+(?:^[A-Za-z0-9+/=]+\r?$)?/gm) || []) text.push(Buffer.from(block.replace(/\s/g, ""), "base64").toString("utf8"));
  return text.join("\n");
}
const smtp = net.createServer((socket) => {
  let buffer = "", data = null, recipients = [];
  socket.on("error", () => {});
  socket.write("220 localhost\r\n");
  socket.on("data", (chunk) => {
    buffer += chunk;
    for (let end; (end = buffer.indexOf("\r\n")) >= 0;) {
      const line = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      if (data) {
        if (line !== ".") { data.push(line); continue; }
        mails.push({ recipients, text: decode(data.join("\r\n")) });
        data = null; recipients = [];
        socket.write("250 accepted\r\n");
      } else if (/^DATA/i.test(line)) { data = []; socket.write("354 send\r\n"); }
      else if (/^QUIT/i.test(line)) socket.end("221 bye\r\n");
      else { if (/^RCPT TO/i.test(line)) recipients.push(line.match(/<([^>]+)>/)[1]); socket.write("250 ok\r\n"); }
    }
  });
});

const certificateDir = windows ? "C:\\ProgramData\\trial-certificates" : "/etc/ssl/trial-certificates";
function createCertificate(name, store) {
  if (!windows) {
    const key = path.join(os.tmpdir(), `${name}.key`);
    run("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7", "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`, "-keyout", key, "-out", path.join(certificateDir, `${name}.pem`)]);
    fs.rmSync(key);
    fs.chmodSync(path.join(certificateDir, `${name}.pem`), 0o644);
    return;
  }
  // "file": only a PEM file stays. "store": only the Windows store has the certificate.
  powershell(`$c = New-SelfSignedCertificate -DnsName '${name}' -Subject 'CN=${name}' -CertStoreLocation Cert:\\${store ? "LocalMachine" : "CurrentUser"}\\My -NotAfter (Get-Date).AddDays(7);
    ${store ? "" : `$pem = "-----BEGIN CERTIFICATE-----\`n" + [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks') + "\`n-----END CERTIFICATE-----\`n";
    [IO.File]::WriteAllText('${certificateDir}\\${name}.pem', $pem); Remove-Item -LiteralPath "Cert:\\CurrentUser\\My\\$($c.Thumbprint)"`}`);
}

function installAgent(workspaceId, token) {
  const args = ["--api-url", API, "--allow-insecure-local-http", "--workspace-id", workspaceId];
  const env = { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: token };
  const output = windows
    ? powershell(`& '${packageDir}\\scripts\\install-agent.ps1' ${args.join(" ")} *>&1 | Out-String -Width 250; if ($LASTEXITCODE) { exit $LASTEXITCODE }`, env)
    : run("bash", [path.join(packageDir, "scripts/install-agent.sh"), ...args, "--no-trust-store"], { env });
  assert.ok(!output.includes(token), "the installer must not print the token");
  console.log(output.split(/\r?\n/).filter(Boolean).slice(-12).join("\n"));
}
function configureDiscovery() {
  const file = windows
    ? ["C:\\Program Files\\TokenTimerAgent\\state\\config.json", "C:\\ProgramData\\TokenTimerAgent\\state\\config.json"].find((candidate) => fs.existsSync(candidate))
    : "/opt/tokentimer-agent/state/config.json";
  assert.ok(file, "agent configuration");
  const config = JSON.parse(fs.readFileSync(file, "utf8"));
  config.discovery = { directories: [certificateDir], intervalMs: 5000 };
  if (windows) config.windowsDiscovery = { ...config.windowsDiscovery, enabled: true, intervalMs: 5000 };
  fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`);
  if (windows) powershell("Restart-Service TokenTimerAgent"); else run("systemctl", ["restart", "tokentimer-agent"]);
  return file;
}
const serviceState = () => windows
  ? powershell("$s = Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\"; \"$($s.State) as $($s.StartName), $($s.PathName)\"").trim()
  : run("systemctl", ["show", "tokentimer-agent", "-p", "ActiveState", "-p", "User", "-p", "ExecMainStatus"]).trim().replace(/\n/g, " ");

async function main() {
  if (!MAILPIT) await new Promise((resolve) => smtp.listen(0, "127.0.0.1", resolve));
  const mailEnv = { SMTP_HOST: "127.0.0.1", SMTP_PORT: MAILPIT ? "1025" : String(smtp.address().port), SMTP_USER: MAILPIT ? "" : "trial@example.test", SMTP_PASS: MAILPIT ? "" : "local-only", SMTP_SECURE: "false",
    SMTP_REQUIRE_TLS: "false", FROM_EMAIL: "noreply@example.test", RECIPIENT_VERIFICATION_MODE: "off" };
  const apiLog = fs.openSync(path.join(os.tmpdir(), "trial-api.log"), "w");
  const api = spawn(process.execPath, ["index.js"], { cwd: path.join(repo, "apps/api"), stdio: ["ignore", apiLog, apiLog], env: { ...process.env, ...mailEnv, PORT: "4000", API_URL: API,
    APP_URL: "http://localhost:5173", ADMIN_EMAIL: "admin@localhost.local", ADMIN_PASSWORD: "SecureTest123!@#", ADMIN_NAME: "Test Admin", TT_DEPLOYMENT: "self-hosted",
    LOGIN_RATE_LIMIT_MAX: "10000", LOGIN_EMAIL_RATE_LIMIT_MAX: "10000", DELIVERY_WINDOW_DEFAULT_START: "00:00", DELIVERY_WINDOW_DEFAULT_END: "23:59" } });
  try {
    await until("API", async () => { assert.equal(api.exitCode, null, "API stopped"); return fetch(`${API}/`).then((r) => r.ok, () => false); });
    const admin = await TestUtils.createAuthenticatedUser(), manager = await TestUtils.createAuthenticatedUser();
    const as = (user, method, url) => request(API)[method](url).set("Cookie", user.cookie);
    const workspaceId = await TestUtils.ensureDedicatedTestWorkspace(admin.cookie, "Installed agent routing");
    await TestUtils.execQuery("INSERT INTO workspace_memberships(user_id,workspace_id,role,invited_by) VALUES($1,$2,'workspace_manager',$3)", [manager.id, workspaceId, admin.id]);
    const groups = [];
    for (const name of ["host-team", "web-team", "workspace-default"]) {
      const contact = await as(admin, "post", `/api/v1/workspaces/${workspaceId}/contacts`).send({ first_name: name, last_name: "On call", details: { email: `${name}@example.test` } }).expect(201);
      groups.push({ id: name, name, email_contact_ids: [String(contact.body.id)] });
    }
    await as(admin, "put", `/api/v1/workspaces/${workspaceId}/alert-settings`).send({ contact_groups: groups, default_contact_group_id: "workspace-default",
      alert_thresholds: [30, 14, 7, 1, 0], delivery_window_start: "00:00", delivery_window_end: "23:59", delivery_window_tz: "UTC" }).expect(200);

    // A workspace manager chooses the group, with downtime alerts off.
    const certops = `/api/v1/workspaces/${workspaceId}/certops`;
    const bootstrap = await as(manager, "post", `${certops}/agent-bootstrap-tokens`).send({ name: os.hostname(), expiresAt: new Date(Date.now() + 3600000).toISOString(),
      downtimeAlertsEnabled: false, contactGroupIds: ["host-team"] }).expect(201);
    fs.mkdirSync(certificateDir, { recursive: true });
    installAgent(workspaceId, bootstrap.body.plaintextToken);
    const row = await until("agent heartbeat", async () => (await as(manager, "get", `${certops}/agents`).expect(200)).body.items.find((item) => item.lastSeenAt || item.lastHeartbeatAt));
    assert.deepEqual(row.contactGroupIds, ["host-team"]);
    assert.equal(row.downtimeAlertsEnabled, false);
    console.log(`Agent ${row.agentVersion || ""} on ${row.hostname || os.hostname()} (${row.platform || process.platform}), service ${serviceState()}`);
    pass("the packaged agent is installed, registered and has its contact group");
    console.log(`Configuration: ${configureDiscovery()}`);

    const suffix = crypto.randomBytes(4).toString("hex");
    const settings = `${certops}/agents/${row.id}/alert-settings`;
    const token = async (name) => {
      const { rows } = await TestUtils.execQuery("SELECT id FROM tokens WHERE workspace_id=$1 AND name LIKE $2", [workspaceId, `%${name}%`]);
      assert.ok(rows.length <= 1, `${name}: ${rows.length} tokens`);
      return rows[0] && (await as(manager, "get", `/api/tokens/${rows[0].id}`).expect(200)).body;
    };
    const expected = {};
    async function discover(label, group, store) {
      const name = `${label}-${suffix}.example.test`;
      createCertificate(name, store);
      const found = await until(`discovery of ${name}`, () => token(name));
      assert.deepEqual(found.contact_group_ids, group ? [group] : [], name);
      expected[name] = `${group || "workspace-default"}@example.test`;
      pass(`the service found ${label} (${windows ? (store ? "Windows store" : "PEM file") : "PEM file"}): ${group ? `group ${group}` : "no group, workspace default"}`);
    }
    await discover("first", "host-team", true);
    await discover("first-file", "host-team", false);
    await as(manager, "patch", settings).send({ contactGroupIds: ["web-team"] }).expect(200);
    await discover("after-change", "web-team", true);
    await as(manager, "patch", settings).send({ contactGroupIds: [] }).expect(200);
    await discover("without-group", null, true);

    const workers = async () => {
      for (const script of ["src/queue-manager.js", "src/delivery-worker.js"]) {
        await TestUtils.runNode(process.execPath, [script], path.join(repo, "apps/worker"), { ...process.env, ...mailEnv, NODE_ENV: "development" }, { timeoutMs: 120000 });
      }
    };
    const received = async () => {
      const all = await collectMails();
      return Object.fromEntries(Object.keys(expected).map((name) => [name, all.filter((mail) => mail.text.includes(name)).flatMap((mail) => mail.recipients).sort()]));
    };
    const wantedMails = () => Object.fromEntries(Object.entries(expected).map(([name, to]) => [name, [to]]));
    let wanted = wantedMails();
    await workers();
    console.log(JSON.stringify(await received(), null, 2));
    assert.deepEqual(await received(), wanted);
    pass(`each of the ${Object.keys(expected).length} certificates alerts its own group once, and no other group`);

    // The agent's only group loses its only contact through the API: the certificate keeps the workspace default.
    const deadContact = groups.find((group) => group.id === "host-team").email_contact_ids[0];
    await as(manager, "patch", settings).send({ contactGroupIds: ["host-team"] }).expect(200);
    await as(admin, "delete", `/api/v1/workspaces/${workspaceId}/contacts/${deadContact}`).expect((res) => { if (res.status >= 300) throw new Error(`contact delete ${res.status}`); });
    await discover("deleted-contact", null, true);
    await workers();
    wanted = wantedMails();
    console.log(JSON.stringify(await received(), null, 2));
    assert.deepEqual(await received(), wanted);
    pass("an agent whose only group lost its only contact: the certificate keeps the default group, and the default gets the alert");

    // Discovery again after a restart, with other groups on the agent.
    await as(manager, "patch", settings).send({ contactGroupIds: ["workspace-default"] }).expect(200);
    if (windows) powershell("Restart-Service TokenTimerAgent"); else run("systemctl", ["restart", "tokentimer-agent"]);
    await wait(25000);
    await workers();
    for (const [name, to] of Object.entries(expected)) {
      const group = to.split("@")[0];
      assert.deepEqual((await token(name)).contact_group_ids, group === "workspace-default" ? [] : [group], name);
    }
    assert.deepEqual(await received(), wanted);
    pass("after a restart, another discovery and a change of the agent's group, nothing is reassigned or sent twice");
    console.log(`Service ${serviceState()}`);
    console.log("ALL PASSED");
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${process.env.TRIAL_NAME}\n\n${results.map((line) => `- ${line}`).join("\n")}\n`);
  } finally {
    api.kill();
    if (!MAILPIT) smtp.close();
  }
}
main().then(() => process.exit(0), (error) => {
  console.error(error);
  for (const text of [error.stdout, error.stderr]) if (text) console.error(String(text).slice(-3000));
  console.error(fs.readFileSync(path.join(os.tmpdir(), "trial-api.log"), "utf8").slice(-3000));
  process.exit(1);
});
