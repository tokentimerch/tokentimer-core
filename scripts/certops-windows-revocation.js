/**
 * Qualify revocation origin approval with an installed Windows agent.
 * This is the Windows counterpart of scripts/certops-linux-revocation.js. It runs on a
 * disposable GitHub-hosted Windows runner that also hosts the API, PostgreSQL and the
 * dashboard. It creates a local CA, controlled CRL/OCSP servers, imports the leaf
 * certificates into LocalMachine\My, installs the agent with the real installer as an
 * administrator, and follows discovery, approval, removal and deactivation through the
 * public API. With CERTOPS_BROWSER_URL set, Chromium reads the configuration block that
 * is applied. It must not run on a shared machine: it installs and removes the agent.
 *
 * Environment:
 *   CERTOPS_WINDOWS_REVOCATION_DISPOSABLE_HOST=1   required
 *   CERTOPS_WINDOWS_PACKAGE_KIND=generic|bundled   which extracted archive is installed
 *   CERTOPS_WINDOWS_PACKAGE_DIR=<extracted dir>    root of the extracted, signed package
 *   CERTOPS_WINDOWS_PUBLISHER_ID=<oid>             publisher ID (extended key usage) of the signer
 *   CERTOPS_WINDOWS_SIGNER_SHA256=<sha256>         exact certificate, for a temporary signature only.
 *                                                  Without it, every signature needs a time stamp.
 *
 * The package can carry a temporary signature or the publisher's: only these two values change.
 * "--signatures <dir>" checks the signatures of an extracted generic package and does nothing else.
 */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { pathToFileURL } = require("node:url");
const { createHash, X509Certificate } = require("node:crypto");
const { createApiFixture } = require("../tests/e2e/helpers/certops-api-fixture");
const { ownedSigningTargets } = require("./windows-signing-targets.cjs");

const root = path.resolve(__dirname, "..");
const packageKind = process.env.CERTOPS_WINDOWS_PACKAGE_KIND || "generic";
assert.ok(["generic", "bundled"].includes(packageKind), "CERTOPS_WINDOWS_PACKAGE_KIND must be generic or bundled");
const packageDir = process.env.CERTOPS_WINDOWS_PACKAGE_DIR;
const lab = path.join(process.env.RUNNER_TEMP || os.tmpdir(), "tt-revocation-lab").replaceAll("\\", "/");
const installRoot = packageKind === "bundled"
  ? path.join(process.env.ProgramFiles || "C:\\Program Files", "TokenTimerAgent")
  : path.join(process.env.ProgramData || "C:\\ProgramData", "TokenTimerAgent");
const configPath = path.join(installRoot, "state", "config.json");
const architecture = process.arch === "arm64" ? "arm64" : "amd64";
const helperName = `tokentimer-observed-revocation-windows-${architecture}.exe`;
const appDir = path.join(installRoot, "app");
const helperPath = path.join(appDir, "bin", helperName);
const serviceName = "TokenTimerAgent";
const pfxPassword = "lab-only-pfx-password";
const reportPath = path.join(root, `qualification-results/windows-revocation-${packageKind}.json`);
const report = { suite: "windows-revocation", package: packageKind, architecture, os: os.release(), scenarios: [], requests: {} };
const thumbprints = [];

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: 180000, windowsHide: true, ...options });
  // Installer output can describe a credential location; keep it out of errors.
  assert.equal(result.status, 0, `${path.basename(command)} ${String(args[0])} failed${options.quiet ? "" : `: ${String(result.stderr || result.stdout).slice(-600)}`}`);
  return result.stdout;
}
const openssl = (...args) => run("openssl", args, { cwd: lab });
// Windows PowerShell 5.1 must not load the PowerShell 7 module path that the runner
// step exports; its security cmdlets then fail to autoload.
function psEnv() {
  const env = { ...process.env };
  delete env.PSModulePath;
  return env;
}
function ps(command, options = {}) {
  return run("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], { env: psEnv(), ...options });
}

const digest = (file) => createHash("sha256").update(fs.readFileSync(file)).digest("hex");

function signatures(files) {
  const list = files.map((file) => `'${file.replaceAll("'", "''")}'`).join(",");
  return JSON.parse(ps(`$items = foreach ($file in @(${list})) { $s = Get-AuthenticodeSignature -LiteralPath $file; $c = $s.SignerCertificate; [pscustomobject]@{ status = [string]$s.Status; type = [string]$s.SignatureType; certificate = $(if ($c) { [Convert]::ToBase64String($c.RawData) }); stamped = [bool]$s.TimeStamperCertificate } }; ConvertTo-Json -Compress -InputObject @($items)`))
    .map(({ certificate, ...item }) => ({ ...item, certificate: certificate && new X509Certificate(Buffer.from(certificate, "base64")) }));
}
const signerSha256 = ({ certificate }) => certificate.fingerprint256.replaceAll(":", "").toLowerCase();

// The release signs the store connector when the package contains it.
const signedFiles = (directory) => ownedSigningTargets(null, fs.existsSync(path.join(directory, "src/windows-material/store-connector.ps1")));

// Every program and script that the release signs, both architectures included, must carry
// a valid signature of the expected publisher in this directory.
function requirePublisher(label, directory) {
  const publisherId = process.env.CERTOPS_WINDOWS_PUBLISHER_ID, expected = process.env.CERTOPS_WINDOWS_SIGNER_SHA256;
  assert.match(publisherId || "", /^[0-9]+(\.[0-9]+)+$/, "CERTOPS_WINDOWS_PUBLISHER_ID is required");
  const owned = signedFiles(directory);
  const found = signatures(owned.map((name) => path.join(directory, ...name.split("/"))));
  assert.equal(found.length, owned.length);
  found.forEach((item, index) => {
    assert.equal(item.status, "Valid", `${label}: the signature of ${owned[index]} is ${item.status}`);
    assert.equal(item.type, "Authenticode", `${label}: ${owned[index]} has no signature of its own`);
    assert.ok(item.certificate.keyUsage?.includes(publisherId), `${label}: ${owned[index]} has another publisher`);
    if (expected) assert.equal(signerSha256(item), expected, `${label}: ${owned[index]} has another signer`);
    else assert.ok(item.stamped, `${label}: the signature of ${owned[index]} has no time stamp`);
  });
  const signers = [...new Set(found.map(({ certificate }) => certificate.subject.replaceAll("\n", ", ")))];
  console.log(`SIGNED ${label}: ${found.length} files Valid, signed by ${signers.join(" and ")}, ${found.filter(({ stamped }) => stamped).length} time stamps`);
  return found[owned.findIndex((name) => name.endsWith(helperName))];
}

// What the installer put on disk is what the signed package contains, signatures included.
function requireInstalledPackage(label) {
  for (const name of signedFiles(packageDir)) assert.equal(digest(path.join(appDir, name)), digest(path.join(packageDir, name)), `${label}: ${name} differs from the signed package`);
  const signer = requirePublisher(label, appDir);
  console.log(`${label}: installed ${helperName} sha256 ${digest(helperPath)}, service ${serviceStatus()}`);
  if (packageKind === "bundled") {
    const runtime = path.join(appDir, "runtime", architecture, "node.exe");
    const [node] = signatures([runtime]);
    assert.deepEqual([node.status, digest(runtime)], ["Valid", digest(path.join(packageDir, "runtime", architecture, "node.exe"))]);
    assert.ok(!node.certificate.keyUsage?.includes(process.env.CERTOPS_WINDOWS_PUBLISHER_ID), "node.exe lost its original signature");
    console.log(`${label}: node.exe Valid, signed by ${node.certificate.subject.split("\n").filter((line) => /^(CN|O)=/.test(line)).join(", ")}, sha256 ${digest(runtime)}`);
  }
  return signer;
}

// Changes the "D" of the text "cannot be run in DOS mode", and a second call restores it.
// Windows never reads this text to run the program, so the change breaks the signature only.
// The file keeps its owner and ACL.
function flipByte() {
  const file = fs.openSync(helperPath, "r+");
  try {
    const head = Buffer.alloc(1024);
    fs.readSync(file, head, 0, head.length, 0);
    const offset = head.indexOf("OS mode") - 1;
    assert.ok(offset > 64, "The DOS text was not found");
    fs.writeSync(file, Buffer.from([head[offset] ^ 0x20]), 0, 1, offset);
  } finally { fs.closeSync(file); }
}

// null when Windows starts the program, otherwise the reason why it did not.
function startRefusal(file) {
  const result = spawnSync(file, ["--version"], { input: "{}", timeout: 30000, windowsHide: true });
  return result.error ? `${result.error.code} ${ps(`try { & '${file}' --version 2>$null | Out-Null; 'started' } catch { $_.Exception.Message }`).trim()}` : null;
}
const appControl = (action, ...args) => console.log(run("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path.join(__dirname, "certops-windows-app-control-trial.ps1"),
  "-Action", action, "-WorkDir", path.join(process.env.RUNNER_TEMP, "tt-app-control"), ...args], { env: psEnv() }).trim());
const blockedStarts = (since) => JSON.parse(ps(`ConvertTo-Json -Compress -InputObject @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077; StartTime = [datetime]::Parse('${since.toISOString()}') } -ErrorAction SilentlyContinue | Where-Object { $_.Message -like '*${helperName}*' } | ForEach-Object { $_.Message })`));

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

// Forwards to a loopback OpenSSL OCSP responder and counts every request, so that
// zero contact before approval also covers OCSP.
function proxy(backendPort) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url);
    const upstream = http.request({ host: "127.0.0.1", port: backendPort, path: req.url, method: req.method, headers: req.headers }, (response) => {
      res.writeHead(response.statusCode, response.headers);
      response.pipe(res);
    });
    upstream.on("error", () => res.destroy());
    req.pipe(upstream);
  });
  return new Promise((resolve) => server.listen(0, "0.0.0.0", () => resolve({ server, requests, port: server.address().port })));
}

async function freePort() {
  const { server, port } = await serve(() => {});
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function createCa() {
  fs.mkdirSync(path.join(lab, "certs"), { recursive: true });
  fs.mkdirSync(path.join(lab, "private"), { recursive: true });
  fs.mkdirSync(path.join(lab, "pfx"), { recursive: true });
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
  // The machine store keeps the leaf with its key, as an operator's own certificates would be kept.
  openssl("pkcs12", "-export", "-in", `certs/${name}.pem`, "-inkey", `${base}.key`, "-passout", `pass:${pfxPassword}`, "-out", `pfx/${name}.pfx`);
  const thumbprint = ps(`Import-PfxCertificate -FilePath '${lab}/pfx/${name}.pfx' -CertStoreLocation 'Cert:\\LocalMachine\\My' -Password (ConvertTo-SecureString -String '${pfxPassword}' -AsPlainText -Force) | ForEach-Object { $_.Thumbprint }`).trim();
  assert.match(thumbprint, /^[A-F0-9]{40}$/, "certificate import returned no thumbprint");
  thumbprints.push(thumbprint);
}

const readConfig = () => JSON.parse(fs.readFileSync(configPath, "utf8"));
const configAcl = () => ps(`(Get-Acl -LiteralPath '${configPath}').Sddl`).trim();
function editConfig(change) {
  // An operator edits the file in place: the file keeps its owner and ACL.
  fs.writeFileSync(configPath, `${JSON.stringify(change(readConfig()), null, 2)}\n`);
}
const serviceStatus = () => ps(`(Get-Service -Name '${serviceName}' -ErrorAction Stop).Status`).trim();
async function waitForStatus(status, timeoutMs = 90000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = serviceStatus();
    if (last === status) return;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`service did not reach ${status}; last status ${last}`);
}
async function stopAgent() {
  ps(`Stop-Service -Name '${serviceName}' -Force -ErrorAction Stop`);
  await waitForStatus("Stopped");
}
async function startAgent() {
  ps(`Start-Service -Name '${serviceName}' -ErrorAction Stop`);
  await waitForStatus("Running");
}
async function eventually(label, check, timeoutMs = 120000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await check().catch((error) => error.message);
    if (last === true) return;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`${label} did not happen: ${JSON.stringify(last)}`);
}

function findInstaller(dir) {
  const stack = [dir];
  while (stack.length) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.name.toLowerCase() === "install-agent.ps1") return full;
    }
  }
  throw new Error("install-agent.ps1 was not found in the extracted package");
}

function runInstaller(args, env = {}) {
  const installer = findInstaller(packageDir);
  return spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installer, ...args], {
    encoding: "utf8", timeout: 600000, windowsHide: true, env: { ...psEnv(), ...env },
  });
}

// The screen shows the setting as it is pasted after the first brace of the file.
const settingOf = (block) => JSON.parse(`{${block.trim().replace(/,$/, "")}}`).observedRevocation;

async function main() {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_WINDOWS_REVOCATION_DISPOSABLE_HOST, "1", "Only a disposable host may run this qualification");
  assert.ok(packageDir, "CERTOPS_WINDOWS_PACKAGE_DIR is required");
  assert.equal(spawnSync("net", ["session"], { windowsHide: true }).status, 0, "An elevated session is required");
  assert.ok(!fs.existsSync(installRoot) && !fs.existsSync(lab), "An agent or lab already exists on this host");
  console.log(`openssl: ${run("openssl", ["version"]).trim()}`);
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
    const ocspBackend = await freePort();
    const ocsp = await proxy(ocspBackend);
    servers.push(published, stale, blocked, redirect, oversized, ocsp);
    await new Promise((resolve) => closed.server.close(resolve));
    const at = ({ port }) => `http://${address}:${port}`;
    const crl = (server) => `crlDistributionPoints=URI:${at(server)}/ca.crl`;

    // name: [address extension, result once approved, revoked]
    const cases = {
      valid: [crl(published), "good"],
      revoked: [crl(published), "revoked", true],
      "ocsp-valid": [`authorityInfoAccess=OCSP;URI:${at(ocsp)}`, "good"],
      "ocsp-revoked": [`authorityInfoAccess=OCSP;URI:${at(ocsp)}`, "revoked", true],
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
    children.push(spawn("openssl", ["ocsp", "-index", "index.txt", "-port", String(ocspBackend), "-rsigner", "root.pem", "-rkey", "private/root.key", "-CA", "root.pem", "-nmin", "60", "-resp_no_certs"], { cwd: lab, stdio: "ignore", windowsHide: true }));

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
    const scenario = async (name, work) => {
      await work();
      report.scenarios.push({ name, status: "passed" });
      console.log("requests", JSON.stringify(Object.fromEntries(Object.entries({ published, stale, blocked, redirect, oversized, ocsp }).map(([key, { requests }]) => [key, requests.length]))));
      console.log(`QUAL ${JSON.stringify({ package: packageKind, scenario: name, status: "passed" })}`);
    };
    const tryInstall = async () => {
      const token = await fixture.request(`${base}/agent-bootstrap-tokens`, "POST", { name: `revocation-${report.scenarios.length}`, expiresAt: new Date(Date.now() + 600000).toISOString() });
      assert.equal(token.status, 201);
      return runInstaller(["--api-url", apiUrl, "--workspace-id", fixture.workspaceId, "--allow-insecure-local-http", "--no-trust-store"],
        { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: token.body.plaintextToken });
    };
    const install = async () => {
      const result = await tryInstall();
      // Installer output can describe a credential location; keep it out of errors.
      assert.equal(result.status, 0, `installer failed with exit ${result.status}: ${String(result.stderr).slice(-600)} ${String(result.stdout).slice(-600)}`);
    };
    // What an operator adds for this lab; revocation settings are left alone.
    const discover = (config) => ({ ...config, windowsDiscovery: { enabled: true, intervalMs: 3000, stores: ["My"] } });
    // Stop, wait for the last requests of the stopping agent, count, then start with the new setting.
    const apply = async (block, count = contacts) => {
      await stopAgent();
      await new Promise((resolve) => setTimeout(resolve, 2000));
      const seen = count();
      editConfig((config) => ({ ...config, observedRevocation: { ...config.observedRevocation, ...settingOf(block) } }));
      await startAgent();
      return seen;
    };
    // Only the helper contacts an address, so two more requests mean two more runs of the helper.
    const freshChecks = async (label) => {
      const seen = published.requests.length;
      await eventually(`${label}: new requests`, async () => published.requests.length >= seen + 2 || published.requests.length - seen);
      await expectStatuses(label, { valid: "good", revoked: "revoked" });
    };
    const page = await openBrowser(fixture, (value) => { browser = value; });

    requirePublisher("extracted package", packageDir);
    let signer;
    await scenario("new-installation-discovers-without-contact", async () => {
      await install();
      signer = requireInstalledPackage("after installation");
      assert.deepEqual(readConfig().observedRevocation, { enabled: true, allowedOrigins: [] });
      // The agent writes its identity into the same file when it registers; edit after that.
      await eventually("Registration", async () => { const { items } = await get("/agents"); return (items.length === 1 && Boolean(items[0].lastSeenAt)) || items.map(({ status, lastSeenAt }) => [status, lastSeenAt]); });
      await stopAgent();
      const aclBefore = configAcl();
      editConfig((config) => { const next = discover(config); next.observedRevocation.trustAnchorFiles = [`${lab}/root.pem`]; return next; });
      assert.equal(configAcl(), aclBefore, "The operator edit changed config.json ACL");
      assert.match(aclBefore, /^O:BAG:SYD:P(?:AI)?\(A;;FA;;;SY\)\(A;;FA;;;BA\)$/, "config.json is open to other accounts");
      await startAgent();
      await expectStatuses("Discovery", every("origins_not_configured"));
      const agent = await origins();
      assert.deepEqual([agent.monitoring, agent.approvedOriginCount, agent.reportsAddresses], ["not_configured", 0, true]);
      assert.deepEqual(agent.origins.map(({ origin }) => origin).sort(), [published, stale, blocked, redirect, oversized, closed, ocsp].map(at).sort());
      assert.ok(agent.origins.every(({ approval, certificateAuthorities }) => approval === "not_approved" && certificateAuthorities[0] === "Revocation Lab CA"));
      assert.equal(contacts(), 0, "An address was contacted before approval");
    });

    const approved = [published, stale, redirect, oversized, closed, ocsp].map(at);
    await scenario("approval-separates-every-outcome", async () => {
      await apply(page
        ? await page.prepare("valid.lab.test", async (panel) => { for (const origin of approved) await panel.toggle(origin); })
        : planRevocationChange(await origins(), { enabled: true, selected: approved }).setting);
      await expectStatuses("Approved checks", Object.fromEntries(Object.entries(cases).map(([name, [, expected]]) => [name, expected])));
      assert.equal(blocked.requests.length, 0, "An unapproved address was contacted");
      assert.ok(!published.requests.some((url) => url.includes("redirect-target")), "A redirect was followed");
      assert.ok(contacts() > 0, "An approved address was never contacted");
      assert.deepEqual(readConfig().observedRevocation.trustAnchorFiles, [`${lab}/root.pem`]);
      report.requests.afterApproval = { published: published.requests.length, ocsp: ocsp.requests.length, blocked: blocked.requests.length };
      if (page) {
        await page.shows("valid.lab.test", "Revocation checked", null);
        await page.shows("revoked.lab.test", "Revoked", null);
        await page.shows("unreachable.lab.test", "Revocation unknown", "Server unreachable");
        await page.shows("blocked.lab.test", "Revocation unknown", "Address not approved");
      }
    });

    // The operator runs the commands of the screen, with one fault in the file. Their paths are
    // those of the published package, which uses the Node.js of the host.
    if (packageKind === "generic") await scenario("file-fault-is-visible-and-repaired", async () => {
      const screen = await page.commands("blocked.lab.test", at(blocked));
      assert.ok(screen.text.includes(configPath), "The screen names another file");
      const operator = (command) => spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], { encoding: "utf8", timeout: 120000, windowsHide: true, env: psEnv() });
      const show = (label, command) => { const { status, stdout, stderr } = operator(command); console.log(`--- ${label} (exit ${status}): ${command}\n${stdout}${stderr}`); return stdout; };
      const before = fs.readFileSync(configPath, "utf8"), acl = configAcl(), backup = `${configPath}.bak`;
      show("copy", screen.copy);
      assert.equal(fs.readFileSync(backup, "utf8"), before);
      const backupAcl = ps(`(Get-Acl -LiteralPath '${backup}').Sddl`).trim();
      console.log(`ACL config ${acl} copy ${backupAcl}`);
      assert.doesNotMatch(backupAcl, /;;;(WD|BU|AU|IU)\)/, "The copy is open to other accounts");
      // The first comma of the file is forgotten.
      fs.writeFileSync(configPath, before.replace(",", ""));
      show("restart with a fault", screen.restart);
      const faulty = show("check with a fault", screen.check);
      assert.match(faulty, /Stopped/);
      assert.match(faulty, /fatal error.*failed to parse.*config\.json/);
      await new Promise((resolve) => setTimeout(resolve, 12000));
      assert.match(show("same fault, checked later", screen.check), /fatal error.*failed to parse/);
      fs.copyFileSync(configPath, `${lab}/faulty.json`);
      show("put the copy back", screen.restore);
      assert.equal(fs.readFileSync(configPath, "utf8"), before);
      assert.equal(configAcl(), acl, "Putting the copy back changed the ACL");
      const reportedAt = (await origins()).reportedAt;
      show("restart after the repair", screen.restart);
      const restarted = Date.now();
      await eventually("Report after the repair", async () => (await origins()).reportedAt !== reportedAt);
      console.log(`MEASURED restart to new report: ${((Date.now() - restarted) / 1000).toFixed(1)} s, ${Object.keys(cases).length} certificates`);
      assert.match(show("check after the repair", screen.check), /Running/);
      await freshChecks("Checks after the repair");
      fs.rmSync(backup);
    });

    await scenario("reinstallation-keeps-approved-origins", async () => {
      const before = fs.readFileSync(configPath, "utf8");
      await stopAgent();
      // The bundled package refuses an install while its application folder exists, so
      // the operator runs --uninstall first; the state directory is kept by design.
      if (packageKind === "bundled") {
        const removed = runInstaller(["--uninstall"]);
        assert.equal(removed.status, 0, `uninstall failed: ${String(removed.stdout).slice(-600)}`);
      }
      await install();
      requireInstalledPackage("after reinstallation");
      assert.equal(fs.readFileSync(configPath, "utf8"), before);
      await eventually("Next scan", async () => { const seen = published.requests.length; await new Promise((resolve) => setTimeout(resolve, 5000)); return published.requests.length > seen; });
      await expectStatuses("Checks after reinstallation", { valid: "good", revoked: "revoked" });
    });

    await scenario("missing-helper-is-explained-and-keeps-the-last-result", async () => {
      const helper = helperPath, aside = `${helper}.aside`;
      await stopAgent();
      fs.renameSync(helper, aside);
      await startAgent();
      await expectStatuses("Missing helper", { valid: "verification_failed", revoked: "verification_failed" });
      const found = await statuses();
      assert.equal(found.revoked.lastVerified.verdict, "revoked");
      assert.equal((await origins()).reportsAddresses, false);
      if (page) await page.shows("revoked.lab.test", "Last known revoked", "Check could not run");
      await stopAgent();
      fs.renameSync(aside, helper);
      await startAgent();
      await expectStatuses("Restored helper", { valid: "good", revoked: "revoked" });
    });

    // An observation, not a requirement: Windows starts a program with a broken signature unless
    // a policy forbids it, and the agent leaves that decision to Windows.
    await scenario("changed-program-loses-its-signature", async () => {
      await stopAgent();
      const original = digest(helperPath);
      flipByte();
      const [changed] = signatures([helperPath]);
      assert.equal(changed.status, "HashMismatch");
      assert.throws(() => requirePublisher("changed program", appDir), /is HashMismatch/);
      await startAgent();
      await freshChecks("Checks with the changed program");
      console.log("OBSERVED changed program: signature HashMismatch, the agent still runs it and reports its results");
      await stopAgent();
      // The bundled package refuses every installation while the application folder exists.
      if (packageKind === "generic") {
        const refused = await tryInstall();
        assert.notEqual(refused.status, 0, "The installer accepted a changed application");
        assert.match(`${refused.stdout}${refused.stderr}`, /protected installation fingerprint/);
        console.log("OBSERVED changed program: the installer refuses to upgrade this application");
      }
      flipByte();
      assert.equal(digest(helperPath), original);
      requireInstalledPackage("after the original program is back");
      await startAgent();
      await freshChecks("Checks with the original program");
    });

    await scenario("app-control-runs-only-the-signed-program", async () => {
      await stopAgent();
      // Valid signature, other publisher.
      const stranger = path.join(appDir, "bin", "tt-other-publisher.exe");
      fs.copyFileSync(process.execPath, stranger);
      assert.equal(signatures([stranger])[0].status, "Valid");
      assert.equal(startRefusal(stranger), null);
      const certificateFile = path.join(lab, "signer.cer");
      fs.writeFileSync(certificateFile, signer.certificate.raw);
      const since = new Date();
      appControl("enable", "-RestrictedFolder", path.join(appDir, "bin"), "-SignerCertificate", certificateFile);
      try {
        assert.equal(startRefusal(process.execPath), null, "The policy blocks programs outside the agent folder");
        const otherPublisher = startRefusal(stranger);
        assert.ok(otherPublisher, "The policy is not enforced: another publisher can start in the agent folder");
        console.log(`APP CONTROL other publisher: ${otherPublisher}`);
        assert.equal(startRefusal(helperPath), null, "The policy blocks the signed program");
        await startAgent();
        await freshChecks("Checks under App Control");
        assert.deepEqual(blockedStarts(since), []);
        console.log(`APP CONTROL signed program: started, results received, PowerShell runs in ${ps("$ExecutionContext.SessionState.LanguageMode").trim()}`);
        await stopAgent();
        flipByte();
        const changed = startRefusal(helperPath);
        assert.ok(changed, "The policy lets the changed program start");
        console.log(`APP CONTROL changed program: ${changed}`);
        await startAgent();
        await expectStatuses("Blocked program", { valid: "verification_failed", revoked: "verification_failed" });
        assert.equal((await statuses()).revoked.lastVerified.verdict, "revoked");
        if (page) await page.shows("revoked.lab.test", "Last known revoked", "Check could not run");
        const events = blockedStarts(since);
        assert.ok(events.length > 0, "Windows recorded no blocked program");
        console.log(`APP CONTROL Windows event 3077, ${events.length} times: ${events[0].replace(/\s+/g, " ").slice(0, 400)}`);
        await stopAgent();
        flipByte();
        assert.equal(startRefusal(helperPath), null);
        await startAgent();
        await freshChecks("Checks with the signed program back under App Control");
      } finally {
        appControl("disable");
      }
      assert.equal(startRefusal(stranger), null, "Something else than the policy blocked the program");
      fs.rmSync(stranger);
      requireInstalledPackage("after App Control");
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
      await stopAgent();
      editConfig(({ observedRevocation: _removed, ...config }) => config);
      const before = fs.readFileSync(configPath, "utf8"), seen = contacts(), since = Date.now();
      const removed = runInstaller(["--uninstall"]);
      assert.equal(removed.status, 0, `uninstall failed: ${String(removed.stdout).slice(-600)}`);
      await install();
      assert.equal(fs.readFileSync(configPath, "utf8"), before, "The installer changed an existing configuration");
      await eventually("Report from the existing configuration", async () => {
        const agent = await origins();
        return (agent.monitoring === "disabled" && agent.approvedOriginCount === 0 && agent.origins.length === 7 && Date.parse(agent.reportedAt) > since) || agent;
      });
      assert.equal(contacts(), seen);
      requireInstalledPackage("after the last installation");
    });
    report.browser = Boolean(page);
    report.status = "passed";
  } finally {
    await browser?.close().catch(() => {});
    if (report.status !== "passed") {
      for (const name of ["host.log", "agent.log"]) {
        const log = path.join(installRoot, "state", name);
        if (fs.existsSync(log)) console.log(`--- ${name}\n${fs.readFileSync(log, "utf8").split("\n").slice(-40).join("\n")}`);
      }
      console.log("requests", JSON.stringify(servers.map(({ requests }) => requests.length)));
    }
    try {
      if (fs.existsSync(installRoot)) {
        runInstaller(["--uninstall"]);
        fs.rmSync(installRoot, { recursive: true, force: true });
      }
    } catch (error) { console.error("uninstall cleanup failed"); report.cleanup = "uninstall-failed"; }
    for (const child of children) child.kill();
    for (const { server } of servers) { server.closeAllConnections(); server.close(); }
    for (const thumbprint of thumbprints) {
      try { ps(`Remove-Item -LiteralPath 'Cert:\\LocalMachine\\My\\${thumbprint}' -ErrorAction SilentlyContinue`); } catch { /* best effort */ }
    }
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
  const browser = await require("playwright").chromium.launch({ headless: true });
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
    // What the screen tells the operator to run, for a change that approves one more address.
    async commands(name, origin) {
      const dialog = await open(name);
      await dialog.getByRole("button", { name: "Review addresses" }).click();
      await dialog.getByTestId("revocation-origins").locator("label.chakra-checkbox", { hasText: origin }).click();
      const change = dialog.getByTestId("revocation-change");
      const read = async (label) => (await change.getByRole("group", { name: label }).innerText()).trim();
      await shot("commands");
      return { text: await change.innerText(), copy: await read(/^Copy the file/), restart: await read(/^Restart/), check: await read(/^Check the agent/), restore: await read(/put the copy back/) };
    },
    async shows(name, badge, reason) {
      const dialog = await open(name);
      await dialog.getByText(badge, { exact: true }).first().waitFor({ state: "attached" });
      if (reason) await dialog.getByText(reason, { exact: true }).waitFor();
      await shot(`status-${name.split(".")[0]}`);
    },
  };
}

module.exports = { main };
if (require.main === module && process.argv[2] === "--signatures") requirePublisher("package", path.resolve(process.argv[3]));
else if (require.main === module) main().catch((error) => {
  // Undici reports network failures only through their cause.
  console.error(error.message, error.cause ? `cause: ${error.cause.code || ""} ${error.cause.message || error.cause}` : "");
  const place = String(error.stack || "").split("\n").filter((line) => line.includes("certops-windows-revocation")).slice(0, 2).map((line) => line.trim()).join(" ");
  console.log(`::error::${`${error.message} ${place}`.slice(0, 1800).replaceAll("%", "%25").replaceAll("\r", "").replaceAll("\n", "%0A")}`);
  process.exitCode = 1;
});
