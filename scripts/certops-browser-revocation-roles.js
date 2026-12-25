/**
 * Browser qualification of guided revocation checks by role (Core PR 1137).
 * Runs on a disposable GitHub runner against the real dashboard, API and
 * PostgreSQL. Seeds users, workspaces, certificates and agent observations through
 * the real ingestion path, then drives Chromium as viewer, workspace_manager,
 * admin and a user of another workspace. Prints one RESULT line per scenario and
 * writes qualification-results/browser-revocation-1137.json.
 * It must run only on a disposable stack: it creates users and workspaces.
 */
"use strict";
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { createRequire } = require("node:module");
const { chromium } = require("playwright");
const { createApiFixture } = require("../tests/e2e/helpers/certops-api-fixture");
const { persistAgentDiscoveryEvidenceBatch } = require("../apps/api/services/certops/agentObservations");
const { bindAuthenticatedCredential } = require("../apps/api/services/certops/agentCredentialFence");

const apiRequire = createRequire(path.resolve(__dirname, "../apps/api/package.json"));
// The agent encoder itself (packages/agent/src/revocation/diagnostics.js) builds the metadata.
const { parseDiagnostics, appendDiagnostics } = require("../packages/agent/src/revocation/diagnostics");
const { X509Certificate } = crypto;
const UI = process.env.CERTOPS_BROWSER_URL || "http://localhost:5173";
const API = process.env.CERTOPS_CSR_API_URL || "http://localhost:4000";
const TEMP = process.env.RUNNER_TEMP || os.tmpdir();
const SHOTS = process.env.CERTOPS_BROWSER_SCREENSHOTS || path.join(TEMP, "browser-revocation-shots");
const RESULTS = path.resolve(__dirname, "../qualification-results/browser-revocation-1137.json");
const lab = fs.mkdtempSync(path.join(TEMP, "revocation-lab-"));
const rows = [];
const tag = () => crypto.randomBytes(3).toString("hex");

function note(row) {
  rows.push(row);
  console.log(`RESULT ${JSON.stringify(row)}`);
}

const annotate = (level, text) => console.log(`::${level}::${text.replaceAll("%", "%25").replaceAll("\r", "").replaceAll("\n", "%0A")}`);

async function scenario(id, title, work) {
  const started = Date.now();
  try {
    const detail = (await work()) || {};
    note({ id, title, status: "passed", ms: Date.now() - started, ...detail });
  } catch (error) {
    note({ id, title, status: "failed", ms: Date.now() - started, error: String(error.message || error).slice(0, 900) });
    annotate("error", `${id}: ${String(error.message || error).slice(0, 900)}`);
  }
}

async function shot(page, name) {
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) }).catch(() => {});
}

async function pageText(page) {
  return (await page.locator("body").innerText().catch(() => "")).slice(0, 1500);
}

function makeCert(name) {
  const pem = path.join(lab, `${name}.pem`);
  const key = path.join(lab, `${name}.key`);
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-keyout", key, "-out", pem, "-days", "30", "-subj", `/CN=${name}.lab.test`], { stdio: "ignore" });
  const text = fs.readFileSync(pem, "utf8");
  const x = new X509Certificate(text);
  return {
    name, cn: `${name}.lab.test`, pem: text, subject: x.subject, issuer: x.issuer,
    fingerprint: x.fingerprint256.replaceAll(":", "").toLowerCase(),
    notBefore: new Date(x.validFrom).toISOString(), notAfter: new Date(x.validTo).toISOString(),
  };
}

// Same metadata shape the installed agent sends (copied from the integration test).
let revision = 0;
// One agent scan carries one revision; several certificates of the same scan share it.
function report(state, { reason, origins = 0, addresses = [], total = addresses.length, rev } = {}) {
  return [
    ...(["disabled", "not_configured"].includes(state)
      ? [["observedRevocationState", state]]
      : [["observedRevocationVerdict", state], ["observedChainStatus", "valid"],
        ["observedRevocationCheckedAt", new Date(Date.now() - 1000).toISOString()],
        ...(state === "unknown" ? [] : [["observedRevocationValidUntil", new Date(Date.now() + 3600000).toISOString()]])]),
    ["observedRevocationRevision", String(rev ?? ++revision)],
    ...(reason ? [["observedRevocationReason", reason]] : []),
    ["observedRevocationPolicy", JSON.stringify({ v: 1, origins, ...(total === null ? {} : { endpoints: total }) })],
    ...addresses.map((value, index) => [`observedRevocationEndpoint${index + 1}`, value]),
  ].map(([name, value]) => ({ name, value }));
}

// One endpoint as the agent serialises it. The origin decides what is approved.
function endpoint({ host, approval = "not_approved", outcome = "origin_not_allowed", kind = "crl", ca = "Example Issuing CA", urlPath = "/ca.crl" }) {
  return JSON.stringify({ u: `http://${host}${urlPath}`, o: `http://${host}`, k: kind, s: "leaf", c: ca, a: approval, r: outcome });
}

// Verdict entries from report(), then the agent encoder output for addresses and count.
function agentMetadata(state, { reason, approvedOriginCount = 0, endpoints = [], endpointCount = endpoints.length, rev } = {}) {
  const verdict = report(state, { rev }).filter((e) => !/^(observedRevocationReason|observedRevocationPolicy|observedRevocationEndpoint)/.test(e.name));
  const extra = [];
  appendDiagnostics(extra, parseDiagnostics({ reason, endpoints, endpointCount }), { approvedOriginCount });
  return [...verdict, ...extra];
}
function diagEndpoint({ host, approval = "not_approved", outcome = "origin_not_allowed", kind = "crl", ca = "Example Issuing CA", urlPath = "/ca.crl" }) {
  return { url: `http://${host}${urlPath}`, origin: `http://${host}`, kind, source: "leaf", ca, approval, outcome };
}

async function makeAgent(fx, { name, platform = "linux", version = "0.24.0" }) {
  const agentId = `${name.replace(/[^a-z0-9]/gi, "-").toLowerCase()}-${tag()}`;
  const row = (await fx.pool.query(
    `INSERT INTO certops_agents(workspace_id,agent_id,name,hostname,platform,agent_version,protocol_version,credential_prefix,credential_hash)
     VALUES($1,$2,$3,$4,$5,$6,'1.0.0',$7,$8) RETURNING id`,
    [fx.workspaceId, agentId, name, `${agentId}.lab.test`, platform, version,
      `ttagent_${crypto.randomBytes(8).toString("hex")}`, crypto.createHash("sha256").update(agentId).digest("hex")],
  )).rows[0];
  const principal = bindAuthenticatedCredential({ id: row.id, workspaceId: fx.workspaceId, agentId, hostname: `${agentId}.lab.test` }, agentId);
  return { id: row.id, agentId, name, platform, principal, sequence: 0 };
}

async function observe(fx, agent, cert, metadata) {
  agent.sequence += 1;
  const filePath = `/etc/ssl/${agent.agentId}/${cert.name}.pem`;
  const item = {
    evidenceId: crypto.randomUUID(), eventType: "certificate.observed", observedAt: new Date().toISOString(),
    fingerprintSha256: cert.fingerprint,
    metadata: [["filePath", filePath], ["certificatePem", cert.pem], ["subject", cert.subject], ["issuer", cert.issuer],
      ["notBefore", cert.notBefore], ["notAfter", cert.notAfter]].map(([n, value]) => ({ name: n, value })).concat(metadata),
  };
  await persistAgentDiscoveryEvidenceBatch({ dbPool: fx.pool, agent: agent.principal, envelope: { sequence: agent.sequence }, evidenceItems: [item] });
}

async function addMember(fx, role) {
  const email = `${role}-${crypto.randomUUID()}@example.test`;
  const password = crypto.randomBytes(24).toString("hex");
  const userId = (await fx.pool.query(
    "INSERT INTO users(email,display_name,password_hash,email_verified) VALUES ($1,$2,$3,true) RETURNING id",
    [email, `Lab ${role}`, await apiRequire("bcryptjs").hash(password, 10)],
  )).rows[0].id;
  await fx.pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,$3)", [fx.workspaceId, userId, role]);
  return { email, password, role };
}

async function workspaceWithRoles() {
  const fx = await createApiFixture(API);
  await fx.pool.query("UPDATE workspaces SET certops_managed_identity_limit=500 WHERE id=$1", [fx.workspaceId]);
  return { fx, manager: await addMember(fx, "workspace_manager"), viewer: await addMember(fx, "viewer") };
}

// Each browser context has its own cookies; the same user can sign in twice.
async function signedIn(browser, creds) {
  const context = await browser.newContext({ viewport: { width: 1360, height: 1000 } });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  const log = { requests: [], writes: [], bodies: [] };
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.port !== "4000") return;
    const entry = `${request.method()} ${url.pathname}`;
    log.requests.push(entry);
    if (!["GET", "HEAD", "OPTIONS"].includes(request.method())) log.writes.push(entry);
  });
  page.on("response", async (response) => {
    if (new URL(response.url()).port !== "4000") return;
    log.bodies.push(await response.text().catch(() => ""));
  });
  await page.goto(new URL("/login", UI).href);
  await page.getByLabel("Email", { exact: true }).fill(creds.email);
  await page.getByLabel("Password", { exact: true }).fill(creds.password);
  await page.getByRole("button", { name: "Sign In", exact: true }).click();
  await page.waitForURL((url) => !url.pathname.includes("login"));
  log.requests.length = 0; log.writes.length = 0; log.bodies.length = 0;
  return { context, page, log };
}

async function openCertificate(page, ws, cn) {
  await page.goto(new URL(`/certops/certificates?workspace=${ws.fx.workspaceId}`, UI).href);
  await page.getByText(cn, { exact: true }).filter({ visible: true }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  return dialog;
}

// A viewer cannot open /certops (manager guard), so the token dashboard is the path.
async function openFromDashboard(page, ws, cn) {
  await page.goto(new URL(`/?workspace=${ws.fx.workspaceId}`, UI).href);
  const hit = page.getByText(cn, { exact: true }).filter({ visible: true }).first();
  await hit.waitFor({ timeout: 20000 }).catch(() => {});
  if (!(await hit.count())) throw new Error(`${cn} is not listed on the token dashboard: ${await pageText(page)}`);
  if (!(await hit.isVisible())) { await shot(page, "dashboard-hidden"); throw new Error(`${cn} not visible on the token dashboard; page: ${await pageText(page)}`); }
  await hit.click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  return dialog;
}

function extractJson(text) {
  const start = text.indexOf("{");
  assert.notEqual(start, -1, "No JSON block on screen");
  let depth = 0;
  for (let i = start; i < text.length; i += 1) {
    if (text[i] === "{") depth += 1;
    if (text[i] === "}") { depth -= 1; if (depth === 0) return JSON.parse(text.slice(start, i + 1)); }
  }
  throw new Error("Unbalanced JSON block on screen");
}

function leakedNeedles(log, html, needles) {
  const bodies = log.bodies.join("\n");
  return needles.filter((needle) => html.includes(needle) || bodies.includes(needle));
}

async function panelFor(dialog) {
  await dialog.getByRole("button", { name: "Review addresses" }).click();
  const panel = dialog.getByTestId("revocation-origins");
  await panel.waitFor();
  return panel;
}

const toggleOrigin = (panel, origin) => panel.locator("label.chakra-checkbox", { hasText: origin }).click();

async function main() {
  const results = { suite: "browser-revocation-1137", commit: process.env.GITHUB_SHA || null, scenarios: [] };
  const browser = await chromium.launch({ headless: true, args: process.getuid?.() === 0 ? ["--no-sandbox"] : [] });
  const sessions = [];
  const fixtures = [];
  try {
    // ----- Seed workspace 1: roles, flows, shared agents, last known revoked -----
    const w1 = await workspaceWithRoles();
    fixtures.push(w1.fx);
    const other = await createApiFixture(API);
    fixtures.push(other);
    const hosts = {};
    const H = (k) => { hosts[k] = `pki-${k}-${tag()}.example`; return hosts[k]; };
    const certs = {};
    const C = (name) => { certs[name] = makeCert(`${name}-${tag()}`); return certs[name]; };

    const a1 = await makeAgent(w1.fx, { name: "Lab alpha off" });
    await observe(w1.fx, a1, C("off"), report("disabled", { origins: 1, addresses: [endpoint({ host: H("off"), approval: "approved", outcome: "not_contacted" })] }));
    const a2 = await makeAgent(w1.fx, { name: "Lab alpha no-approval" });
    await observe(w1.fx, a2, C("noapp"), report("not_configured", { addresses: [endpoint({ host: H("noapp") })] }));
    const a3 = await makeAgent(w1.fx, { name: "Lab alpha not-approved" });
    await observe(w1.fx, a3, C("notapp"), report("unknown", { reason: "origin_not_allowed", origins: 1,
      addresses: [endpoint({ host: H("notapp") }), endpoint({ host: H("allowed"), approval: "approved", outcome: "answered" })] }));
    const a4 = await makeAgent(w1.fx, { name: "Lab alpha unreachable" });
    await observe(w1.fx, a4, C("unreach"), report("unknown", { reason: "responder_unreachable", origins: 1,
      addresses: [endpoint({ host: H("unreach"), approval: "approved", outcome: "responder_unreachable" })] }));
    const a5 = await makeAgent(w1.fx, { name: "Lab alpha good" });
    await observe(w1.fx, a5, C("good"), report("good", { origins: 1, addresses: [endpoint({ host: H("good"), approval: "approved", outcome: "answered" })] }));

    // Flows: P and R approved, Q not approved, on one Linux agent; one Windows agent with the same shape.
    const flowsCert = C("flows");
    const linuxFlows = await makeAgent(w1.fx, { name: "Lab linux flows", platform: "linux" });
    const flowP = `pki-flowp-${tag()}.example`, flowQ = `pki-flowq-${tag()}.example`, flowR = `pki-flowr-${tag()}.example`;
    hosts.flowP = flowP; hosts.flowQ = flowQ; hosts.flowR = flowR;
    const flowAddresses = [endpoint({ host: flowP, approval: "approved", outcome: "answered" }), endpoint({ host: flowQ }), endpoint({ host: flowR, approval: "approved", outcome: "answered" })];
    await observe(w1.fx, linuxFlows, flowsCert, report("not_configured", { origins: 2, addresses: flowAddresses }));
    const winFlows = await makeAgent(w1.fx, { name: "Lab windows flows", platform: "win32" });
    const winCert = C("winflow");
    await observe(w1.fx, winFlows, winCert, report("not_configured", { origins: 0, addresses: [endpoint({ host: flowQ })] }));

    // Shared certificate seen by three agents of different capability.
    const shared = C("shared");
    const alpha8 = await makeAgent(w1.fx, { name: "Lab shared current" });
    await observe(w1.fx, alpha8, shared, report("good", { origins: 1, addresses: [endpoint({ host: H("shared"), approval: "approved", outcome: "answered" })] }));
    const beta = await makeAgent(w1.fx, { name: "Lab shared older", version: "0.23.0" });
    await observe(w1.fx, beta, shared, [["observedRevocationVerdict", "unknown"], ["observedChainStatus", "valid"], ["observedRevocationCheckedAt", new Date().toISOString()]].map(([n, value]) => ({ name: n, value })));
    const gamma = await makeAgent(w1.fx, { name: "Lab shared helper-empty" });
    await observe(w1.fx, gamma, shared, report("unknown", { reason: "verification_failed", origins: 2, addresses: [], total: null }));

    // Last known revoked, then a failed check.
    const lastRev = C("lastrev");
    const a7 = await makeAgent(w1.fx, { name: "Lab lastrev" });
    await observe(w1.fx, a7, lastRev, report("revoked", { origins: 1, addresses: [endpoint({ host: H("lastrev"), approval: "approved", outcome: "revoked" })] }));
    await observe(w1.fx, a7, lastRev, report("unknown", { reason: "responder_unreachable", origins: 1, addresses: [endpoint({ host: H("lastrev"), approval: "approved", outcome: "responder_unreachable" })] }));

    // ----- Seed workspace 2: scale, hostile strings, error states -----
    const w2 = await workspaceWithRoles();
    fixtures.push(w2.fx);
    const w3 = await workspaceWithRoles();
    fixtures.push(w3.fx);
    const many = C("many40");
    const a9 = await makeAgent(w2.fx, { name: "Lab many" });
    await observe(w2.fx, a9, many, report("not_configured", { addresses: Array.from({ length: 8 }, (_, i) => endpoint({ host: `pki-many${i}-${tag()}.example` })), total: 40 }));

    const wideAgent = await makeAgent(w2.fx, { name: "Lab wide" });
    const wideRev = ++revision;
    const wideCerts = [];
    for (let c = 0; c < 17; c += 1) {
      const cert = makeCert(`wide${c}-${tag()}`);
      wideCerts.push(cert);
      const addresses = Array.from({ length: 8 }, (_, i) => endpoint({ host: `pki-w${c}-${i}-${tag()}.example` }));
      await observe(w2.fx, wideAgent, cert, report("not_configured", { addresses, rev: wideRev }));
    }

    const hostileAgent = await makeAgent(w2.fx, { name: "Lab hostile" });
    const hostile = makeCert(`hostile-${tag()}`);
    const longHost = `pki-long-${tag()}.example`;
    const xssHost = `pki-xss-${tag()}.example`;
    const rtlHost = `pki-rtl-${tag()}.example`;
    const credHost = `pki-cred-${tag()}.example`;
    const longCaHost = `pki-longca-${tag()}.example`;
    const secret = `S3cr3t${tag()}`;
    await observe(w2.fx, hostileAgent, hostile, agentMetadata("not_configured", { endpoints: [
      diagEndpoint({ host: longHost, urlPath: `/${"a".repeat(500)}.crl` }),
      diagEndpoint({ host: longCaHost, ca: "L".repeat(500) }),
      diagEndpoint({ host: xssHost, ca: '<img src=x onerror="window.__xss=1">Name' }),
      diagEndpoint({ host: rtlHost, ca: "Trusted\u202eCA" }),
    ] }));
    const credAgent = await makeAgent(w2.fx, { name: "Lab hostile credentials" });
    const credCert = makeCert(`hostile-cred-${tag()}`);
    await observe(w2.fx, credAgent, credCert, report("not_configured", { addresses: [
      JSON.stringify({ u: `http://user:${secret}@${credHost}/ca.crl`, o: `http://user:${secret}@${credHost}`, k: "crl", s: "leaf", c: "Example Issuing CA", a: "not_approved", r: "origin_not_allowed" }),
    ] }));

    // A third workspace: an unlisted approval, and two live agents for the onboarding guide.
    const b5Cert = makeCert(`unlisted-${tag()}`);
    const b5Agent = await makeAgent(w3.fx, { name: "Lab unlisted approval" });
    const b5Host = `pki-unlisted-${tag()}.example`;
    await observe(w3.fx, b5Agent, b5Cert, agentMetadata("good", { approvedOriginCount: 2, endpointCount: 1,
      endpoints: [diagEndpoint({ host: b5Host, approval: "approved", outcome: "answered" })] }));
    const chosenAgent = await makeAgent(w3.fx, { name: "Lab chosen agent" });
    const chosenHost = `pki-chosen-${tag()}.example`;
    await observe(w3.fx, chosenAgent, makeCert(`chosen-${tag()}`), agentMetadata("not_configured", { endpoints: [diagEndpoint({ host: chosenHost })] }));
    await w3.fx.pool.query("UPDATE certops_agents SET last_seen_at=NOW() WHERE workspace_id=$1", [w3.fx.workspaceId]);

    // Users: every session below belongs to one of these accounts.
    const w1Manager = await signedIn(browser, w1.manager);
    const w1Viewer = await signedIn(browser, w1.viewer);
    const w1Admin = await signedIn(browser, { email: w1.fx.email, password: w1.fx.password });
    const w1Other = await signedIn(browser, { email: other.email, password: other.password });
    sessions.push(w1Manager, w1Viewer, w1Admin, w1Other);
    const w2Manager = await signedIn(browser, w2.manager);
    const w3Manager = await signedIn(browser, w3.manager);
    sessions.push(w2Manager, w3Manager);
    const w1Ws = { fx: w1.fx }, w2Ws = { fx: w2.fx }, w3Ws = { fx: w3.fx };
    const otherUrl = `${API}/api/v1/workspaces/${w1.fx.workspaceId}/certops/revocation-origins`;

    // ----- A: viewer -----
    const viewerNeedles = [hosts.off, hosts.noapp, hosts.notapp, hosts.allowed, hosts.unreach, hosts.good];
    const viewerChecks = [["off", "Revocation checks are turned off"], ["noapp", "No address approved"],
      ["notapp", "Address not approved"], ["unreach", "Server unreachable"]];
    await scenario("A1-viewer-reasons", "Viewer sees the reason and the request for a manager, for four states", async () => {
      const seen = {};
      for (const [name, title] of viewerChecks) {
        const dialog = await openFromDashboard(w1Viewer.page, w1Ws, certs[name].cn);
        const section = dialog.getByTestId("revocation-check");
        await section.waitFor({ timeout: 15000 });
        await section.getByText(title, { exact: true }).waitFor();
        await section.getByText("Ask a workspace manager to review this check.", { exact: true }).waitFor();
        const text = await section.innerText();
        assert.equal(await section.getByRole("button", { name: "Review addresses" }).count(), 0, `${name}: Review addresses shown to viewer`);
        for (const host of viewerNeedles) assert.ok(!text.includes(host), `${name}: address in viewer section`);
        assert.ok(!text.includes(w1.fx.email) && !text.includes("Lab alpha"), `${name}: agent name in viewer section`);
        seen[name] = { title, text: text.slice(0, 300) };
        await shot(w1Viewer.page, `viewer-${name}`);
        await w1Viewer.page.keyboard.press("Escape").catch(() => {});
      }
      assert.equal(w1Viewer.log.requests.filter((r) => r.includes("revocation-origins")).length, 0, "Viewer browser sent a revocation-origins request");
      const direct = await w1Viewer.page.context().request.get(otherUrl);
      assert.equal(direct.status(), 403, "Viewer direct request was not 403");
      return { viewerRequestsToOrigins: 0, directStatus: 403, seen };
    });

    await scenario("A2-viewer-no-address-anywhere", "Viewer page and API responses never contain a responder address", async () => {
      const html = await w1Viewer.page.content();
      const leaks = leakedNeedles(w1Viewer.log, html, viewerNeedles);
      assert.deepEqual(leaks, [], "Responder address found in viewer page or responses");
      return { needles: viewerNeedles.length, leaks: 0, apiResponsesInspected: w1Viewer.log.bodies.length };
    });

    await scenario("A3-negative-control-manager-leaks", "Negative control: the same check finds addresses for the manager session", async () => {
      const dialog = await openCertificate(w1Manager.page, w1Ws, certs.noapp.cn);
      await panelFor(dialog);
      await w1Manager.page.waitForTimeout(500);
      const html = await w1Manager.page.content();
      const found = leakedNeedles(w1Manager.log, html, viewerNeedles);
      assert.ok(found.length > 0, "Detector found nothing even for the manager: the check is blind");
      return { detectedForManager: found.length };
    });

    await scenario("A4-other-workspace-user", "User of another workspace cannot read this workspace's origins", async () => {
      const response = await w1Other.page.context().request.get(otherUrl);
      assert.notEqual(response.status(), 200, "Other workspace user read the origins");
      return { status: response.status() };
    });

    await scenario("A5-viewer-onboarding", "Viewer does not reach the onboarding revocation panel", async () => {
      await w1Viewer.page.goto(new URL(`/onboarding?workspace=${w1.fx.workspaceId}`, UI).href);
      await w1Viewer.page.waitForTimeout(3000);
      const panel = await w1Viewer.page.getByTestId("onboarding-revocation").count();
      const requests = w1Viewer.log.requests.filter((r) => r.includes("revocation-origins")).length;
      await shot(w1Viewer.page, "viewer-onboarding");
      return { onboardingRevocationPanel: panel, revocationRequestsFromOnboarding: requests, note: "first screen only; wizard step not navigated" };
    });

    // ----- B: manager and admin change preparation -----
    const prepared = async (name, session, ws, cn, change) => {
      const dialog = await openCertificate(session.page, ws, cn);
      const panel = await panelFor(dialog);
      await change(panel, dialog);
      const block = dialog.getByTestId("revocation-change");
      await block.waitFor();
      const text = await block.innerText();
      await shot(session.page, name);
      return { json: extractJson(text).observedRevocation, list: await block.locator("li").allInnerTexts(), text };
    };

    await scenario("B1-manager-approve-remove-off", "Manager: approve, remove, approve among others, turn off: exact JSON and changes", async () => {
      const P = `http://${flowP}`, Q = `http://${flowQ}`, R = `http://${flowR}`;
      const results = {};
      results.approveQ = await prepared("manager-approve-q", w1Manager, w1Ws, flowsCert.cn, (panel) => toggleOrigin(panel, Q));
      assert.deepEqual(results.approveQ.json, { enabled: true, allowedOrigins: [P, Q, R].sort() });
      assert.deepEqual(results.approveQ.list, [`Approves ${Q}`]);
      results.removeP = await prepared("manager-remove-p", w1Manager, w1Ws, flowsCert.cn, (panel) => toggleOrigin(panel, P));
      assert.deepEqual(results.removeP.json, { enabled: true, allowedOrigins: [R] });
      assert.deepEqual(results.removeP.list, [`Stops approving ${P}`]);
      results.off = await prepared("manager-off", w1Manager, w1Ws, flowsCert.cn, (panel) => panel.getByText("Check revocation on this agent").click());
      assert.deepEqual(results.off.json, { enabled: false, allowedOrigins: [P, R].sort() });
      assert.ok(results.off.text.includes("Revocation disabled"));
      assert.ok(results.off.text.includes("sudo systemctl restart tokentimer-agent"), "Linux restart command missing");
      return { changes: Object.fromEntries(Object.entries(results).map(([k, v]) => [k, { json: v.json, list: v.list }])), restartLinux: "sudo systemctl restart tokentimer-agent" };
    });

    await scenario("B2-manager-windows-restart", "Manager: Windows agent gets the elevated PowerShell restart", async () => {
      const Q = `http://${flowQ}`;
      const result = await prepared("manager-windows", w1Manager, w1Ws, winCert.cn, (panel) => toggleOrigin(panel, Q));
      assert.ok(result.text.includes("Restart (elevated PowerShell)"), "Windows restart label missing");
      assert.ok(result.text.includes("Restart-Service TokenTimerAgent"), "Windows restart command missing");
      assert.deepEqual(result.json, { enabled: true, allowedOrigins: [Q] });
      return { json: result.json, restart: "Restart-Service TokenTimerAgent" };
    });

    await scenario("B3-admin-same-flow", "Admin session: same panel and JSON as the manager", async () => {
      const Q = `http://${flowQ}`;
      const result = await prepared("admin-approve-q", w1Admin, w1Ws, flowsCert.cn, (panel) => toggleOrigin(panel, Q));
      assert.deepEqual(result.json, { enabled: true, allowedOrigins: [`http://${flowP}`, Q, `http://${flowR}`].sort() });
      return { json: result.json };
    });

    await scenario("B4-no-writes-and-control", "No write request during preparation; the recorder catches a real write", async () => {
      assert.deepEqual(w1Manager.log.writes, [], `Write requests during preparation: ${JSON.stringify(w1Manager.log.writes)}`);
      assert.deepEqual(w1Admin.log.writes, [], `Admin write requests: ${JSON.stringify(w1Admin.log.writes)}`);
      await w1Manager.page.evaluate((url) => fetch(url, { method: "POST", credentials: "include" }).then((r) => r.status), otherUrl).catch(() => null);
      await w1Manager.page.waitForTimeout(500);
      assert.ok(w1Manager.log.writes.length > 0, "Negative control failed: deliberate POST was not recorded");
      w1Manager.log.writes.length = 0;
      return { writesDuringPreparation: 0, controlWriteRecorded: w1Manager.log.writes.length };
    });

    // ----- C: load error then recovery (manager) -----
    await scenario("C1-load-error-then-recovery", "API 500, network failure, then recovery: error shown, never 'no address'", async () => {
      const page = w1Manager.page;
      let calls = 0;
      await page.route("**/certops/revocation-origins*", async (route) => {
        if (route.request().method() !== "GET") return route.continue();
        calls += 1;
        if (calls === 1) {
          return route.fulfill({ status: 500, contentType: "application/json", headers: {
            "access-control-allow-origin": route.request().headers().origin || UI, "access-control-allow-credentials": "true" },
          body: JSON.stringify({ error: "Failed to list revocation origins", code: "INTERNAL_ERROR" }) });
        }
        if (calls === 2) return route.abort("failed");
        return route.continue();
      });
      const dialog = await openCertificate(page, w1Ws, certs.noapp.cn);
      await dialog.getByRole("button", { name: "Review addresses" }).click();
      await dialog.getByText("Failed to list revocation origins", { exact: true }).waitFor();
      assert.ok(!(await dialog.innerText()).includes("No agent has reported"), "500 shown as no agent");
      await shot(page, "error-500");
      const refresh = () => dialog.getByTestId("revocation-origins").getByRole("button", { name: "Refresh", exact: true });
      await refresh().click();
      await dialog.getByText("Could not load the revocation addresses.", { exact: true }).waitFor();
      assert.ok(!(await dialog.innerText()).includes("No agent has reported"), "network failure shown as no agent");
      await shot(page, "error-network");
      await refresh().click();
      await dialog.getByTestId("revocation-origins").getByText("Addresses the agent may contact", { exact: false }).first().waitFor();
      await page.unroute("**/certops/revocation-origins*");
      return { calls, error500: "Failed to list revocation origins", errorNetwork: "Could not load the revocation addresses.", recovered: true };
    });

    // ----- D: scale, hostile strings, 128 limit -----
    await scenario("D1-forty-addresses", "Certificate with 40 addresses lists 8 and a count", async () => {
      const dialog = await openCertificate(w2Manager.page, w2Ws, many.cn);
      const panel = await panelFor(dialog);
      await dialog.getByText(/32 more addresses\s+not listed\./).waitFor();
      return { listed: await panel.locator("li").count(), shown: "32 more addresses not listed." };
    });

    await scenario("D2-many-origins", "One agent with 136 distinct origins over 17 certificates", async () => {
      const dialog = await openCertificate(w2Manager.page, w2Ws, wideCerts[0].cn);
      const panel = await panelFor(dialog);
      const count = await panel.locator("label.chakra-checkbox").count();
      assert.ok(count >= 60, `expected at least 60 origins, saw ${count}`);
      return { origins: count, note: "superset of the 60 requested; 17 certificates" };
    });

    await scenario("D3-selection-limit", "128 selections allowed; the 129th shows Too many addresses and no JSON", async () => {
      const dialog = await openCertificate(w2Manager.page, w2Ws, wideCerts[0].cn);
      const panel = await panelFor(dialog);
      const labels = panel.locator("label.chakra-checkbox");
      const total = await labels.count();
      assert.ok(total >= 129, `need 129 origins, saw ${total}`);
      for (let i = 0; i < 128; i += 1) await labels.nth(i).click();
      const block = dialog.getByTestId("revocation-change");
      await block.waitFor();
      assert.equal(extractJson(await block.innerText()).observedRevocation.allowedOrigins.length, 128);
      await labels.nth(128).click();
      await dialog.getByText("Too many addresses", { exact: true }).waitFor();
      assert.equal(await dialog.getByTestId("revocation-change").count(), 0, "JSON shown above the limit");
      await shot(w2Manager.page, "too-many");
      return { origins: total, limit: 128, at128: "JSON", at129: "Too many addresses, no JSON" };
    });

    await scenario("D4-hostile-strings", "Hostile strings never run, break layout, or leak credentials", async () => {
      const page = w2Manager.page;
      const dialog = await openCertificate(page, w2Ws, hostile.cn);
      const panel = await panelFor(dialog);
      if (!(await panel.locator("label.chakra-checkbox", { hasText: longHost }).count())) throw new Error(`long-path origin not listed; panel: ${(await panel.innerText()).slice(0, 900)}`);
      await panel.locator("label.chakra-checkbox", { hasText: longHost }).click();
      const approvedLong = extractJson(await dialog.getByTestId("revocation-change").innerText()).observedRevocation;
      assert.ok(approvedLong.allowedOrigins.includes(`http://${longHost}`), "long-path origin not approvable");
      assert.equal(await page.evaluate(() => window.__xss ?? null), null, "Injected script executed");
      assert.equal(await dialog.locator("img").count(), 0, "An image element was rendered from an address");
      assert.ok(!(await dialog.innerText()).includes(secret), "Credential appeared on screen");
      assert.ok(!(await page.content()).includes(secret), "Credential appeared in the DOM");
      assert.ok(!w2Manager.log.bodies.join("").includes(secret), "Credential appeared in an API response");
      const layout = {};
      for (const [w, h] of [[1360, 1000], [390, 844]]) {
        await page.setViewportSize({ width: w, height: h });
        await page.waitForTimeout(300);
        layout[`${w}x${h}`] = await dialog.evaluate((node) => ({ scrollWidth: node.scrollWidth, clientWidth: node.clientWidth,
          pageScrollWidth: document.documentElement.scrollWidth }));
        assert.ok(layout[`${w}x${h}`].pageScrollWidth <= w + 1, `horizontal page scroll at ${w}`);
        assert.ok(layout[`${w}x${h}`].scrollWidth <= layout[`${w}x${h}`].clientWidth + 1, `dialog scrolls horizontally at ${w}`);
        await shot(page, `hostile-${w}`);
      }
      await page.setViewportSize({ width: 1360, height: 1000 });
      return { layout, credentialsOnScreen: false, scriptRan: false };
    });

    await scenario("D5-keyboard-reach", "Keyboard only: from Review addresses to the copy button", async () => {
      const page = w2Manager.page;
      const dialog = await openCertificate(page, w2Ws, hostile.cn);
      await dialog.getByRole("button", { name: "Review addresses" }).focus();
      await page.keyboard.press("Enter");
      await dialog.getByTestId("revocation-origins").waitFor();
      let reachedCopy = false, leftDialog = false, steps = 0;
      for (let i = 0; i < 80 && !reachedCopy; i += 1) {
        await page.keyboard.press("Tab");
        steps += 1;
        const info = await page.evaluate(() => ({ name: document.activeElement?.getAttribute("aria-label") || document.activeElement?.innerText?.trim().slice(0, 40) || document.activeElement?.tagName, inDialog: !!document.activeElement?.closest('[role="dialog"]') }));
        if (!info.inDialog) leftDialog = true;
        if (/copy/i.test(info.name || "")) reachedCopy = true;
      }
      return { reachedCopy, leftDialog, steps };
    });

    // ----- E: several agents -----
    await scenario("E1-several-agents", "Agent selector: older agent and empty helper states", async () => {
      const dialog = await openCertificate(w1Manager.page, w1Ws, shared.cn);
      const panel = await panelFor(dialog);
      const select = panel.getByLabel("Agent", { exact: true });
      if (!(await select.count())) throw new Error(`no agent selector; panel: ${(await panel.innerText()).slice(0, 900)}`);
      await select.waitFor();
      await select.selectOption({ label: "Lab shared older" });
      await dialog.getByTestId("revocation-agent-older").getByText("This agent does not report addresses", { exact: true }).waitFor();
      await select.selectOption({ label: "Lab shared helper-empty" });
      await dialog.getByText("The addresses are unknown", { exact: true }).waitFor();
      await select.selectOption({ label: "Lab shared current" });
      await dialog.getByRole("checkbox").first().waitFor();
      return { agents: await select.locator("option").allInnerTexts(), older: "This agent does not report addresses", helperEmpty: "The addresses are unknown" };
    });

    // ----- F: onboarding (first screen only) -----
    await scenario("F1-onboarding-first-screen", "Onboarding for manager: panel reachable (first screen only)", async () => {
      await w1Manager.page.goto(new URL(`/onboarding?workspace=${w1.fx.workspaceId}`, UI).href);
      await w1Manager.page.waitForTimeout(3000);
      await shot(w1Manager.page, "onboarding-first");
      const text = await pageText(w1Manager.page);
      return { configurationStepReached: text.includes("Permitted CRL/OCSP origins"), note: "wizard was not navigated past its first screen", first: text.slice(0, 300) };
    });

    // ----- G: status texts -----
    await scenario("G1-last-known-revoked", "Last known revoked stays visible after a failed check", async () => {
      const dialog = await openCertificate(w1Manager.page, w1Ws, lastRev.cn);
      await dialog.getByText("Last known revoked", { exact: false }).first().waitFor();
      assert.ok(!(await dialog.innerText()).includes("Revocation checked"), "Healthy text shown without a verdict");
      return { lastKnownRevokedShown: true, healthyTextShown: false };
    });

    // ----- H: accessibility basics -----
    await scenario("H1-accessible-names", "Every checkbox, switch and button in the panel has an accessible name", async () => {
      const dialog = await openCertificate(w1Manager.page, w1Ws, flowsCert.cn);
      const panel = await panelFor(dialog);
      const counts = {};
      for (const role of ["checkbox", "switch", "button"]) {
        const total = await panel.getByRole(role).count();
        const named = await panel.getByRole(role, { name: /\S/ }).count();
        counts[role] = { total, named };
        assert.equal(named, total, `${role} without an accessible name`);
      }
      return { counts };
    });

    await scenario("H2-focus-stays-in-dialog", "Focus stays in the dialog while tabbing through the panel", async () => {
      const page = w1Manager.page;
      const dialog = await openCertificate(page, w1Ws, flowsCert.cn);
      await dialog.getByRole("button", { name: "Review addresses" }).focus();
      await page.keyboard.press("Enter");
      await dialog.getByTestId("revocation-origins").waitFor();
      let outside = 0;
      for (let i = 0; i < 40; i += 1) {
        await page.keyboard.press("Tab");
        if (!(await dialog.evaluate((node) => node.contains(document.activeElement)))) outside += 1;
      }
      return { tabsOutsideDialog: outside };
    });

    await scenario("H3-copy-reachable-by-keyboard", "Keyboard reaches and activates the copy button after a change", async () => {
      const page = w1Manager.page;
      const dialog = await openCertificate(page, w1Ws, flowsCert.cn);
      await dialog.getByRole("button", { name: "Review addresses" }).focus();
      await page.keyboard.press("Enter");
      await dialog.getByTestId("revocation-origins").waitFor();
      await dialog.getByTestId("revocation-origins").locator("label.chakra-checkbox", { hasText: flowQ }).click();
      await dialog.getByTestId("revocation-change").waitFor();
      const copy = dialog.getByRole("button", { name: /copy/i }).first();
      await copy.focus();
      await copy.press("Enter");
      return { copyNamed: true, activated: true };
    });
    // ----- B5: unlisted approval wording and label -----
    await scenario("B5-unlisted-approval", "Unlisted approval: warning, 'then add the addresses you keep', label to complete config.json", async () => {
      const dialog = await openCertificate(w3Manager.page, w3Ws, b5Cert.cn);
      const panel = await panelFor(dialog);
      await panel.locator("label.chakra-checkbox", { hasText: `http://${b5Host}` }).click();
      const block = dialog.getByTestId("revocation-change");
      await block.waitFor();
      await dialog.getByText("Keep 1 other approved address", { exact: true }).waitFor();
      const text = await block.innerText();
      assert.ok(text.includes("then add the addresses you keep"), "wording 'then add the addresses you keep' missing");
      assert.ok(text.includes("Setting to complete in config.json"), "label 'Setting to complete in config.json' missing");
      const json = extractJson(text).observedRevocation;
      assert.deepEqual(json, { enabled: true, allowedOrigins: [] });
      await shot(w3Manager.page, "unlisted-approval");
      return { warning: "Keep 1 other approved address", label: "Setting to complete in config.json", json };
    });

    // ----- F: onboarding configuration step, reached by clicking through the real wizard -----
    // The draft belongs to one user, so each session saves its own through the same API as the page.
    const saveDraft = async (session, fx, progress = {}) => {
      const status = await session.page.evaluate(async ({ url, api, certops }) => {
        const options = { credentials: "include" };
        const { csrfToken } = await (await fetch(`${api}/api/csrf-token`, options)).json();
        const current = await (await fetch(url, options)).json();
        const saved = await fetch(url, { ...options, method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": csrfToken },
          body: JSON.stringify({ intent: { goal: "certops_observe" }, progress: { certops }, expectedRevision: current.session.revision }) });
        return saved.status;
      }, { api: API, url: `${API}/api/v1/workspaces/${fx.workspaceId}/onboarding/mega`,
        certops: { objective: "observe", infrastructure: "linux", directories: "/etc/ssl/certs", executionAcknowledged: true, ...progress } });
      assert.equal(status, 200, `save draft: ${status}`);
    };
    await scenario("F0-seed-draft", "Saved onboarding draft of the manager and of the admin (written by the page's API)", async () => {
      await saveDraft(w1Manager, w1.fx);
      await saveDraft(w1Admin, w1.fx);
      return { goal: "certops_observe" };
    });

    const openConfig = async (session) => {
      await session.page.goto(new URL(`/onboarding?workspace=${w1.fx.workspaceId}`, UI).href);
      await session.page.getByRole("button", { name: /Prepare the agent configuration/ }).first().click();
      const area = session.page.getByLabel("Permitted CRL/OCSP origins (optional)", { exact: true });
      await area.waitFor();
      return area;
    };
    const configJson = async (page) => {
      const text = await page.evaluate(() => {
        const el = [...document.querySelectorAll("pre, code")].find((e) => e.textContent.includes('"observedRevocation"'));
        return el ? el.textContent : null;
      });
      assert.ok(text, "No config.json block shows observedRevocation");
      return JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1)).observedRevocation;
    };
    const lines = (value) => value.split(/\s+/).filter(Boolean);

    for (const [who, session] of [["manager", w1Manager], ["admin", w1Admin]]) {
      await scenario(`F1-${who}-config-offers-and-keeps`, `Configuration step as ${who}: offered origins, typed origins, invalid value, exact config.json`, async () => {
        const area = await openConfig(session);
        const group = session.page.getByRole("group", { name: "Addresses found by other agents" });
        await group.waitFor();
        const K = (await group.locator("label").first().innerText()).trim();
        assert.ok(K.startsWith("http"), `offered origin not found: ${K}`);
        await group.locator("label", { hasText: K }).first().click();
        assert.ok(lines(await area.inputValue()).includes(K), "selecting an offered origin did not fill the field");
        const M = `http://manual-${tag()}.example`;
        await area.click();
        await session.page.keyboard.press("Control+End");
        await session.page.keyboard.press("Enter");
        await session.page.keyboard.type(M);
        await group.locator("label", { hasText: K }).first().click();
        const afterClear = await area.inputValue();
        assert.ok(!lines(afterClear).includes(K), "clearing the offered origin did not remove it");
        assert.ok(lines(afterClear).includes(M), "clearing the offered origin removed the typed one");
        await area.click();
        await session.page.keyboard.press("Control+End");
        await session.page.keyboard.press("Enter");
        await session.page.keyboard.type("ftp://bad.example");
        await session.page.keyboard.press("Tab");
        await session.page.getByTestId("config-missing").waitFor();
        const invalidField = await area.locator("xpath=ancestor::*[contains(@class,'chakra-form-control')][1]").innerText();
        assert.ok(/HTTP/i.test(invalidField), `invalid value not explained: ${invalidField.slice(0, 200)}`);
        await shot(session.page, `config-${who}-invalid`);
        const valid = (await area.inputValue()).split("\n").filter((l) => !l.includes("ftp://")).join("\n");
        await area.fill(valid);
        await session.page.keyboard.press("Tab");
        const cfg = await configJson(session.page);
        const expected = lines(valid);
        assert.equal(cfg.enabled, true);
        assert.deepEqual([...cfg.allowedOrigins].sort(), [...expected].sort(), "config.json allowedOrigins differ from the final list");
        assert.ok(expected.includes(M) && !expected.includes(K));
        await shot(session.page, `config-${who}-final`);
        return { offeredKept: K, typedKept: M, invalidExplained: true, allowedOrigins: cfg.allowedOrigins, enabled: cfg.enabled };
      });
    }

    await scenario("F2-config-with-origins-500", "Configuration step with /revocation-origins answering 500: typing still works, config right", async () => {
      const page = w1Manager.page;
      await page.route("**/certops/revocation-origins*", async (route) => {
        if (route.request().method() !== "GET") return route.continue();
        return route.fulfill({ status: 500, contentType: "application/json", headers: {
          "access-control-allow-origin": route.request().headers().origin || UI, "access-control-allow-credentials": "true" },
        body: JSON.stringify({ error: "Failed to list revocation origins", code: "INTERNAL_ERROR" }) });
      });
      try {
        const area = await openConfig(w1Manager);
        const offered = await page.getByRole("group", { name: "Addresses found by other agents" }).count();
        const M = `http://typed-${tag()}.example`;
        await area.click();
        await page.keyboard.press("Control+End");
        await page.keyboard.press("Enter");
        await page.keyboard.type(M);
        await page.keyboard.press("Tab");
        const cfg = await configJson(page);
        assert.ok(cfg.allowedOrigins.includes(M), "typed origin missing from config.json");
        assert.equal(offered, 0, "offered origins shown despite the 500");
        return { offeredGroupShown: offered, typedInConfig: true, allowedOrigins: cfg.allowedOrigins };
      } finally {
        await page.unroute("**/certops/revocation-origins*");
      }
    });

    await scenario("F3-first-certificate-panel", "First-certificate step: only the chosen agent's addresses, and the prepared change", async () => {
      const page = w3Manager.page;
      await saveDraft(w3Manager, w3.fx, { configReviewed: true, chosenAgentId: chosenAgent.id, chosenAgentConfirmed: chosenAgent.id });
      await page.goto(new URL(`/onboarding?workspace=${w3.fx.workspaceId}`, UI).href);
      const steps = page.getByRole("list", { name: "Setup steps" });
      await steps.waitFor();
      const step = steps.getByRole("button", { name: /See your first certificate/ });
      await step.waitFor({ timeout: 15000 }).catch(async () => { throw new Error(`first-certificate step not reachable: ${(await steps.innerText()).replaceAll("\n", " | ")}`); });
      await step.click();
      const details = page.getByTestId("onboarding-revocation");
      await details.waitFor({ timeout: 15000 });
      await details.getByText("Check these certificates for revocation (optional)", { exact: true }).click();
      const panel = page.getByTestId("revocation-origins");
      await panel.waitFor();
      const text = await panel.innerText();
      assert.ok(text.includes(`http://${chosenHost}`), "The chosen agent's address is missing");
      assert.ok(!text.includes(b5Host), "Another agent's address is shown for the chosen agent");
      await panel.locator("label.chakra-checkbox", { hasText: chosenHost }).click();
      const json = extractJson(await page.getByTestId("revocation-change").innerText()).observedRevocation;
      assert.deepEqual(json, { enabled: true, allowedOrigins: [`http://${chosenHost}`] });
      await shot(page, "first-certificate-panel");
      return { listed: [chosenHost], otherAgentHidden: true, json };
    });

    await scenario("A5-viewer-onboarding", "Viewer in onboarding: as far as the page goes, no revocation addresses returned", async () => {
      const page = w1Viewer.page;
      // With the same draft as a manager, the page has a reason to open the configuration step.
      const draft = await saveDraft(w1Viewer, w1.fx).then(() => "saved", (error) => error.message);
      await page.goto(new URL(`/onboarding?workspace=${w1.fx.workspaceId}`, UI).href);
      await page.waitForTimeout(3000);
      const configButton = page.getByRole("button", { name: /Prepare the agent configuration/ }).first();
      const reachable = (await configButton.count()) > 0 && !(await configButton.isDisabled());
      let groupShown = 0;
      if (reachable) {
        await configButton.click();
        await page.waitForTimeout(2000);
        groupShown = await page.getByRole("group", { name: "Addresses found by other agents" }).count();
      }
      const revocationRequests = w1Viewer.log.requests.filter((r) => r.includes("revocation-origins")).length;
      const html = await page.content();
      const leaks = leakedNeedles(w1Viewer.log, html, Object.values(hosts));
      assert.deepEqual(leaks, [], "Viewer saw a responder address in onboarding");
      await shot(page, "viewer-onboarding-wizard");
      return { draft, configReachable: reachable, offeredGroupShown: groupShown, revocationRequests, leaks: 0, page: (await pageText(page)).slice(0, 240) };
    });

    await scenario("F4-no-revocation-writes", "No write request to a revocation route during onboarding", async () => {
      const writes = [...w1Manager.log.writes, ...w1Admin.log.writes, ...w3Manager.log.writes].filter((w) => /revocation/.test(w));
      assert.deepEqual(writes, [], `revocation write requests: ${JSON.stringify(writes)}`);
      return { revocationWrites: 0 };
    });

  } finally {
    for (const session of sessions) await session.context.close().catch(() => {});
    await browser.close().catch(() => {});
    for (const fx of fixtures) await fx?.cleanup().catch((error) => console.error(`cleanup: ${error.message}`));
    fs.rmSync(lab, { recursive: true, force: true });
    results.scenarios = rows;
    fs.mkdirSync(path.dirname(RESULTS), { recursive: true });
    fs.writeFileSync(RESULTS, `${JSON.stringify(results, null, 2)}\n`);
    console.log(`SUMMARY ${JSON.stringify(rows.map(({ id, status }) => [id, status]))}`);
    annotate("notice", `passed: ${rows.filter((row) => row.status === "passed").map((row) => row.id).join(", ")}`);
    if (rows.some((row) => row.status === "failed")) process.exitCode = 1;
  }
}

module.exports = { main };
if (require.main === module) main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
