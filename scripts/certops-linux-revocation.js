/**
 * Qualify revocation origin approval with an installed Linux agent.
 * certops-linux-systemd.yml runs this on a disposable runner. It creates a local
 * CA, controlled CRL/OCSP servers, and a real systemd installation, then follows
 * discovery, approval, removal, and deactivation through the public API. With
 * CERTOPS_BROWSER_URL set, Chromium reads the configuration block that is applied.
 * It must not run on a shared machine: it installs and removes the agent. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");
const { createApiFixture } = require("../tests/e2e/helpers/certops-api-fixture");

const root = path.resolve(__dirname, "..");
const installer = path.join(root, "packages/agent/scripts/install-agent.sh");
const installRoot = "/opt/tokentimer-agent";
const configPath = `${installRoot}/state/config.json`;
const lab = "/etc/tokentimer-revocation-lab";
const reportPath = path.join(root, "qualification-results/linux-revocation.json");
const report = { suite: "linux-revocation", scenarios: [] };

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 180000, ...options });
  // Installer output can describe a credential location; keep it out of errors.
  assert.equal(result.status, 0, `${path.basename(command)} ${args[0]} failed${options.quiet ? "" : `: ${String(result.stderr).slice(-600)}`}`);
  return result.stdout;
}
const openssl = (...args) => run("openssl", args, { cwd: lab });

function privateAddress() {
  for (const list of Object.values(os.networkInterfaces()))
    for (const item of list) if (item.family === "IPv4" && !item.internal) return item.address;
  throw new Error("A non-loopback IPv4 address is required");
}

function serve(handler) {
  const requests = [];
  const server = http.createServer((req, res) => { requests.push(req.url); handler(req, res); });
  return new Promise((resolve) => server.listen(0, "0.0.0.0", () => resolve({ server, requests, port: server.address().port })));
}

function createCa() {
  fs.mkdirSync(path.join(lab, "certs"), { recursive: true, mode: 0o755 });
  fs.mkdirSync(path.join(lab, "private"), { mode: 0o700 });
  fs.writeFileSync(path.join(lab, "index.txt"), "");
  fs.writeFileSync(path.join(lab, "crlnumber"), "01\n");
  fs.writeFileSync(path.join(lab, "ca.cnf"), `[ca]\ndefault_ca=lab\n[lab]\ndatabase=${lab}/index.txt\ncrlnumber=${lab}/crlnumber\ncertificate=${lab}/root.pem\nprivate_key=${lab}/private/root.key\ndefault_md=sha256\ndefault_crl_days=2\ncrl_extensions=crl\nunique_subject=no\n[crl]\nauthorityKeyIdentifier=keyid\n`);
  openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "private/root.key", "-out", "root.pem", "-days", "3", "-subj", "/CN=Revocation Lab CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature");
}

function issue(name, serial, address, revoked = false) {
  const base = `private/${name}`;
  fs.writeFileSync(path.join(lab, `${base}.ext`), `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:${name}.lab.test\nauthorityKeyIdentifier=keyid\n${address ? `${address}\n` : ""}`);
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", `${base}.key`, "-out", `${base}.csr`, "-subj", `/CN=${name}.lab.test`);
  openssl("x509", "-req", "-in", `${base}.csr`, "-CA", "root.pem", "-CAkey", "private/root.key", "-set_serial", String(serial), "-days", "2", "-extfile", `${base}.ext`, "-out", `certs/${name}.pem`);
  openssl("ca", "-config", "ca.cnf", "-valid", `certs/${name}.pem`);
  if (revoked) openssl("ca", "-config", "ca.cnf", "-revoke", `certs/${name}.pem`);
}

const readConfig = () => JSON.parse(fs.readFileSync(configPath, "utf8"));
function editConfig(change) {
  // An operator edits the file in place: owner and mode stay as installed.
  fs.writeFileSync(configPath, `${JSON.stringify(change(readConfig()), null, 2)}\n`);
}
const service = (action) => run("systemctl", [action, "tokentimer-agent.service"]);
const restart = () => service("restart");

async function eventually(label, check, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await check().catch((error) => error.message);
    if (last === true) return;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`${label} did not happen: ${JSON.stringify(last)}`);
}

// The dashboard copies a property followed by a comma for the next property in config.json.
function configWithRevocationSetting(config, setting) {
  const { observedRevocation } = JSON.parse(`{${setting.trim().replace(/,$/, "")}}`);
  assert.equal(typeof observedRevocation?.enabled, "boolean");
  assert.ok(Array.isArray(observedRevocation.allowedOrigins));
  return { ...config, observedRevocation: { ...config.observedRevocation, ...observedRevocation } };
}

async function main() {
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0, "Root is required");
  assert.equal(process.env.CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST, "1", "Only a disposable host may run this qualification");
  assert.ok(!fs.existsSync(installRoot) && !fs.existsSync(lab), "An agent or lab already exists on this host");
  const apiUrl = process.env.CERTOPS_CSR_API_URL || "http://localhost:4000";
  const { planRevocationChange } = await import(pathToFileURL(path.join(root, "apps/dashboard/src/components/certops/revocationOriginsPlan.js")).href);
  const servers = [], children = [];
  let fixture, browser;
  try {
    const address = privateAddress();
    createCa();
    const file = (name) => (req, res) => res.end(fs.readFileSync(path.join(lab, name)));
    const published = await serve((req, res) => file("current.crl")(req, res));
    const stale = await serve(file("stale.crl"));
    const blocked = await serve(file("current.crl"));
    const redirect = await serve((req, res) => { res.writeHead(302, { location: `http://${address}:${published.port}/redirect-target.crl` }); res.end(); });
    const oversized = await serve((req, res) => res.end(Buffer.alloc(9 * 1024 * 1024)));
    const closed = await serve(() => {});
    const ocspPort = await serve(() => {});
    servers.push(published, stale, blocked, redirect, oversized);
    await Promise.all([closed, ocspPort].map(({ server }) => new Promise((resolve) => server.close(resolve))));
    const at = ({ port }) => `http://${address}:${port}`;
    const crl = (server) => `crlDistributionPoints=URI:${at(server)}/ca.crl`;

    // name: [address extension, result once approved]
    const cases = {
      valid: [crl(published), "good"],
      revoked: [crl(published), "revoked", true],
      "ocsp-valid": [`authorityInfoAccess=OCSP;URI:${at(ocspPort)}`, "good"],
      "ocsp-revoked": [`authorityInfoAccess=OCSP;URI:${at(ocspPort)}`, "revoked", true],
      blocked: [crl(blocked), "origin_not_allowed"],
      unreachable: [crl(closed), "responder_unreachable"],
      stale: [crl(stale), "response_stale"],
      redirect: [crl(redirect), "responder_redirected"],
      oversized: [crl(oversized), "response_too_large"],
      ldap: ["crlDistributionPoints=URI:ldap://pki.lab.test/CN=CA?certificateRevocationList", "unsupported_format"],
      silent: [null, "no_endpoint_published"],
    };
    Object.entries(cases).forEach(([name, [extension, , revoked]], index) => issue(name, 100 + index, extension, revoked));
    // Distribution points serve DER (RFC 5280, section 4.2.1.13).
    const publish = (name, ...dates) => {
      openssl("ca", "-config", "ca.cnf", "-gencrl", ...dates, "-out", `${name}.pem`);
      openssl("crl", "-in", `${name}.pem`, "-outform", "DER", "-out", `${name}.crl`);
    };
    publish("current");
    publish("stale", "-crl_lastupdate", "20200101000000Z", "-crl_nextupdate", "20200102000000Z");
    children.push(spawn("openssl", ["ocsp", "-index", "index.txt", "-port", String(ocspPort.port), "-rsigner", "root.pem", "-rkey", "private/root.key", "-CA", "root.pem", "-nmin", "60", "-resp_no_certs"], { cwd: lab, stdio: "ignore" }));
    run("chmod", ["-R", "a+rX", path.join(lab, "certs"), path.join(lab, "root.pem")]);

    fixture = await createApiFixture(apiUrl);
    const base = `/api/v1/workspaces/${fixture.workspaceId}/certops`;
    const get = async (route) => { const response = await fixture.request(`${base}${route}`); assert.equal(response.status, 200, route); return response.body; };
    const statuses = async () => Object.fromEntries((await get("/certificate-identities?limit=50")).items
      .map(({ commonName, name, observedRevocation }) => [String(commonName || name).replace(".lab.test", ""), observedRevocation]));
    const summary = (value) => (value ? value.reasonCode || value.verdict : null);
    const expectStatuses = (label, expected) => eventually(label, async () => {
      const found = await statuses();
      const actual = Object.fromEntries(Object.keys(expected).map((name) => [name, summary(found[name])]));
      return JSON.stringify(actual) === JSON.stringify(expected) || actual;
    });
    const every = (value) => Object.fromEntries(Object.keys(cases).map((name) => [name, value]));
    const origins = async () => { const { items } = await get("/revocation-origins"); assert.equal(items.length, 1); return items[0]; };
    const contacts = () => servers.reduce((sum, { requests }) => sum + requests.length, 0);
    const scenario = async (name, work) => { await work(); report.scenarios.push({ name, status: "passed" }); console.log(`passed: ${name}`); };
    const install = async () => {
      const token = await fixture.request(`${base}/agent-bootstrap-tokens`, "POST", { name: `revocation-${report.scenarios.length}`, expiresAt: new Date(Date.now() + 600000).toISOString() });
      assert.equal(token.status, 201);
      run("sh", [installer, "--api-url", apiUrl, "--workspace-id", fixture.workspaceId, "--allow-insecure-local-http", "--no-trust-store"],
        { quiet: true, env: { ...process.env, TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: token.body.plaintextToken } });
    };
    // What an operator adds for this lab; revocation settings are left alone.
    const discover = (config) => ({ ...config, discovery: { directories: [`${lab}/certs`], intervalMs: 3000 } });
    // Returns the count once the previous agent is gone. The systemctl call blocks
    // these servers, so its last requests are only counted after a pause. Every
    // later request comes from the agent that runs with the new setting.
    const apply = async (setting, count = contacts) => {
      const next = configWithRevocationSetting(readConfig(), setting);
      service("stop");
      await new Promise((resolve) => setTimeout(resolve, 1000));
      const seen = count();
      editConfig(() => next);
      service("start");
      return seen;
    };
    const page = await openBrowser(fixture, (value) => { browser = value; });

    await scenario("new-installation-discovers-without-contact", async () => {
      await install();
      assert.deepEqual(readConfig().observedRevocation, { enabled: true, allowedOrigins: [] });
      editConfig((config) => { const next = discover(config); next.observedRevocation.trustAnchorFiles = [`${lab}/root.pem`]; return next; });
      restart();
      await expectStatuses("Discovery", every("origins_not_configured"));
      const agent = await origins();
      assert.deepEqual([agent.monitoring, agent.approvedOriginCount, agent.reportsAddresses], ["not_configured", 0, true]);
      assert.deepEqual(agent.origins.map(({ origin }) => origin).sort(), [published, stale, blocked, redirect, oversized, closed, ocspPort].map(at).sort());
      assert.ok(agent.origins.every(({ approval, certificateAuthorities }) => approval === "not_approved" && certificateAuthorities[0] === "Revocation Lab CA"));
      assert.equal(contacts(), 0, "An address was contacted before approval");
    });

    const approved = [published, stale, redirect, oversized, closed, ocspPort].map(at);
    await scenario("approval-separates-every-outcome", async () => {
      await apply(page
        ? await page.prepare("valid.lab.test", async (panel) => { for (const origin of approved) await panel.toggle(origin); })
        : planRevocationChange(await origins(), { enabled: true, selected: approved }).setting);
      await expectStatuses("Approved checks", Object.fromEntries(Object.entries(cases).map(([name, [, expected]]) => [name, expected])));
      assert.equal(blocked.requests.length, 0, "An unapproved address was contacted");
      assert.ok(!published.requests.some((url) => url.includes("redirect-target")), "A redirect was followed");
      assert.deepEqual(readConfig().observedRevocation.trustAnchorFiles, [`${lab}/root.pem`]);
      if (page) {
        await page.shows("valid.lab.test", "Revocation checked", null);
        await page.shows("revoked.lab.test", "Revoked", null);
        await page.shows("unreachable.lab.test", "Revocation unknown", "Server unreachable");
        await page.shows("blocked.lab.test", "Revocation unknown", "Address not approved");
      }
    });

    await scenario("reinstallation-keeps-approved-origins", async () => {
      const before = fs.readFileSync(configPath, "utf8");
      await install();
      assert.equal(fs.readFileSync(configPath, "utf8"), before);
      await eventually("Next scan", async () => { const seen = published.requests.length; await new Promise((resolve) => setTimeout(resolve, 5000)); return published.requests.length > seen; });
      await expectStatuses("Checks after reinstallation", { valid: "good", revoked: "revoked" });
    });

    await scenario("removal-stops-contact-and-keeps-the-revocation", async () => {
      const keep = approved.filter((origin) => origin !== at(published));
      const seen = await apply(page
        ? await page.prepare("valid.lab.test", (panel) => panel.toggle(at(published)))
        : planRevocationChange(await origins(), { enabled: true, selected: keep }).setting, () => published.requests.length);
      await expectStatuses("Removal", { valid: "origin_not_allowed", revoked: "origin_not_allowed", "ocsp-valid": "good" });
      assert.equal(published.requests.length, seen, "A removed address was contacted");
      const found = await statuses();
      assert.equal(found.valid.lastVerified.verdict, "good");
      assert.equal(found.revoked.lastVerified.verdict, "revoked");
      if (page) await page.shows("revoked.lab.test", "Last known revoked", "Address not approved");
    });

    await scenario("deactivation-stops-every-contact", async () => {
      const seen = await apply(page
        ? await page.prepare("ocsp-valid.lab.test", (panel) => panel.toggleMonitoring())
        : planRevocationChange(await origins(), { enabled: false, selected: approved.filter((origin) => origin !== at(published)) }).setting);
      await expectStatuses("Deactivation", every("monitoring_disabled"));
      const agent = await origins();
      assert.deepEqual([agent.monitoring, agent.approvedOriginCount], ["disabled", approved.length - 1]);
      assert.equal(contacts(), seen, "An address was contacted while monitoring was disabled");
    });

    await scenario("existing-configuration-stays-disabled-and-reports-addresses", async () => {
      editConfig(({ observedRevocation: _removed, ...config }) => config);
      const before = fs.readFileSync(configPath, "utf8"), seen = contacts(), since = Date.now();
      run("sh", [installer, "--uninstall"], { quiet: true });
      await install();
      assert.equal(fs.readFileSync(configPath, "utf8"), before, "The installer changed an existing configuration");
      await eventually("Report from the existing configuration", async () => {
        const agent = await origins();
        return (agent.monitoring === "disabled" && agent.approvedOriginCount === 0 && agent.origins.length === 7 && Date.parse(agent.reportedAt) > since) || agent;
      });
      assert.equal(contacts(), seen);
    });
    report.browser = Boolean(page);
    report.status = "passed";
  } finally {
    await browser?.close().catch(() => {});
    if (fs.existsSync(installRoot)) {
      if (report.status !== "passed") spawnSync("journalctl", ["-u", "tokentimer-agent.service", "-n", "40", "--no-pager"], { stdio: "inherit" });
      spawnSync("sh", [installer, "--uninstall"], { stdio: "ignore", timeout: 60000 });
      fs.rmSync(installRoot, { recursive: true, force: true });
      spawnSync("userdel", ["tokentimer-agent"], { stdio: "ignore" });
    }
    for (const child of children) child.kill();
    for (const { server } of servers) { server.closeAllConnections(); server.close(); }
    fs.rmSync(lab, { recursive: true, force: true });
    await fixture?.cleanup();
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    fs.writeFileSync(reportPath, `${JSON.stringify({ ...report, status: report.status || "failed" }, null, 2)}\n`);
  }
}

// The browser follows the operator: it opens a certificate, reads its addresses,
// changes the selection, and copies the block shown on screen.
async function openBrowser(fixture, register) {
  if (!process.env.CERTOPS_BROWSER_URL) return null;
  const browser = await require("playwright").chromium.launch({ headless: true, args: process.getuid() === 0 ? ["--no-sandbox"] : [] });
  register(browser);
  const page = await browser.newPage({ viewport: { width: 1360, height: 1000 } });
  page.setDefaultTimeout(30000);
  const ui = process.env.CERTOPS_BROWSER_URL;
  await page.goto(new URL("/login", ui).href);
  await page.getByLabel("Email", { exact: true }).fill(fixture.email);
  await page.getByLabel("Password", { exact: true }).fill(fixture.password);
  await page.getByRole("button", { name: "Sign In", exact: true }).click();
  await page.waitForURL((url) => !url.pathname.includes("login"));
  let shots = 0;
  const shot = async (name) => { if (process.env.CERTOPS_BROWSER_SCREENSHOTS) await page.screenshot({ path: path.join(process.env.CERTOPS_BROWSER_SCREENSHOTS, `${String(++shots).padStart(2, "0")}-${name}.png`) }); };
  async function open(name) {
    await page.goto(new URL(`/certops/certificates?workspace=${fixture.workspaceId}`, ui).href);
    await page.getByText(name, { exact: true }).first().click();
    const dialog = page.getByRole("dialog");
    await dialog.waitFor();
    return dialog;
  }
  return {
    async prepare(name, change) {
      const dialog = await open(name);
      await dialog.getByRole("button", { name: "Review addresses" }).click();
      const panel = dialog.getByTestId("revocation-origins");
      await panel.waitFor();
      assert.equal(await dialog.getByTestId("revocation-change").count(), 0, "A change was prepared without a choice");
      await panel.scrollIntoViewIfNeeded();
      await shot("addresses");
      await change({
        toggle: (origin) => panel.locator("label.chakra-checkbox", { hasText: origin }).click(),
        toggleMonitoring: () => panel.locator("label.chakra-switch").click(),
      });
      const block = dialog.getByTestId("revocation-change").getByRole("group", { name: /Setting to (apply|complete)/ });
      await block.scrollIntoViewIfNeeded();
      await shot("configuration");
      return block.innerText();
    },
    async shows(name, badge, reason) {
      const dialog = await open(name);
      await dialog.getByText(badge, { exact: true }).first().waitFor({ state: "attached" });
      if (reason) await dialog.getByText(reason, { exact: true }).waitFor();
      await shot(`status-${name.split(".")[0]}`);
    },
  };
}

module.exports = { configWithRevocationSetting, main };
if (require.main === module) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
