"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { randomUUID } = require("node:crypto");
const express = require("../../apps/api/node_modules/express");
const request = require("supertest");
const family = require("../../apps/api/services/credentials/automationTokenFamily");
const { parseCreation } = require("../../apps/api/services/automationTokens");
const {
  SCAN_ROUTES, IMPORT_ROUTES, automationBearer, isAutomationTokenCsrfExemptRequest, guardAutomationTokenRoutes,
} = require("../../apps/api/middleware/automation-token-boundary");
const {
  allowAutomationToken, createAutomationLimiter, requireAutomationImportScan,
  enforceAutomationImportProvenance,
} = require("../../apps/api/middleware/automation-token-auth");
const { requireIntegrationQuota } = require("../../apps/api/services/rbac");
const { getApiLimiter } = require("../../apps/api/middleware/rateLimit");
const { scrubLogString } = require("../../apps/api/utils/logger");

test("automation bearer parsing accepts HTTP whitespace and checks the credential family", () => {
  const token = family.generate();
  const parse = (authorization) => automationBearer({ headers: { authorization } });
  assert.equal(parse(` \tbEaReR\t  ${token} \t`), token);
  assert.equal(parse(`Bearer ${token.toUpperCase()}`), token.toUpperCase());
  assert.equal(parse(`Bearer${token}`), null);
  assert.equal(parse(`Basic ${token}`), null);
  assert.equal(parse("Bearer other-token"), null);
  assert.equal(parse("Bearer \t"), null);
  assert.equal(parse([`Bearer ${token}`]), null);
});

test("only the exact cookie-free automation POST routes qualify for CSRF exemption", () => {
  const req = { method: "POST", baseUrl: "/api", headers: { authorization: `Bearer ${family.generate()}` } };
  for (const path of [...Object.values(SCAN_ROUTES), ...Object.values(IMPORT_ROUTES)]) {
    const mounted = path.slice(4);
    assert.equal(isAutomationTokenCsrfExemptRequest(mounted, req), true, path);
    assert.equal(isAutomationTokenCsrfExemptRequest(`${mounted}/`, req), false, path);
    assert.equal(isAutomationTokenCsrfExemptRequest(mounted.toUpperCase(), req), false, path);
    assert.equal(isAutomationTokenCsrfExemptRequest(mounted, { ...req, method: "GET" }), false);
    for (const extra of [{ headers: { ...req.headers, cookie: "" } }, { cookies: { sessionId: "fixture" } }, { signedCookies: { sessionId: "fixture" } }]) {
      assert.equal(isAutomationTokenCsrfExemptRequest(mounted, { ...req, ...extra }), false);
    }
    assert.equal(isAutomationTokenCsrfExemptRequest(mounted, { ...req, headers: {} }), false);
  }
  assert.equal(isAutomationTokenCsrfExemptRequest("/v1/integrations/vault/mounts", req), false);
  assert.equal(isAutomationTokenCsrfExemptRequest("/v1/integrations/vault/scan", { ...req, baseUrl: "/auth" }), false);
});

test("each provider scan retains the API limiter and integration quota after token authentication", () => {
  const router = require("../../apps/api/routes/integrations");
  const expected = [...Object.values(SCAN_ROUTES), ...Object.values(IMPORT_ROUTES)].sort();
  const actual = router.stack.filter((layer) => layer.route?.stack[1]?.handle.name === "authenticateIntegrationAutomation");
  assert.deepEqual(actual.map((layer) => layer.route.path).sort(), expected);
  for (const { route } of actual) {
    assert.equal(route.methods.post, true);
    assert.equal(route.stack[0].handle, getApiLimiter());
    if (Object.values(SCAN_ROUTES).includes(route.path)) {
      assert.ok(route.stack.findIndex((layer) => layer.handle === requireIntegrationQuota) > 1);
    }
  }
});

test("rate limit is per token across requests, including denied scopes and workspaces", async () => {
  const first = family.generate();
  const second = family.generate();
  const workspace = randomUUID();
  const limiter = createAutomationLimiter({ limit: 3 });
  const authenticate = async (raw) => raw === first || raw === second
    ? { id: family.parse(raw).idHex, scopes: raw === first ? ["scan"] : ["import"], workspace_id: workspace }
    : null;
  const app = express();
  app.use(express.json(), guardAutomationTokenRoutes);
  app.post(SCAN_ROUTES.vault, allowAutomationToken("scan", { limiter, authenticate }), (req, res) =>
    res.json({ role: req.authz.workspaceRole, internal: Boolean(req.isWorkerCall), user: req.user ?? null }));
  app.post(IMPORT_ROUTES.vault, allowAutomationToken("import", { limiter, authenticate }), (_req, res) => res.sendStatus(201));
  const bearer = (token = first) => `Bearer ${token}`;
  await request(app).post(SCAN_ROUTES.vault).set("Authorization", bearer()).set("Cookie", "sessionId=fixture").expect(401);
  await request(app).post(SCAN_ROUTES.vault).set("Authorization", bearer("ttauto_malformed")).expect(401);
  await request(app).post(`${SCAN_ROUTES.vault}?workspace_id=${randomUUID()}`).set("Authorization", bearer())
    .send({ workspace_id: workspace }).expect(403);
  await request(app).post(IMPORT_ROUTES.vault).set("Authorization", bearer()).expect(403);
  await request(app).post(SCAN_ROUTES.vault).set("Authorization", bearer())
    .expect(200, { role: "workspace_manager", internal: false, user: null });
  await request(app).post(SCAN_ROUTES.vault).set("Authorization", bearer()).expect(429);
  await request(app).post(IMPORT_ROUTES.vault).set("Authorization", bearer(second)).expect(201);
  await request(app).get("/api/session").set("Authorization", bearer()).expect(401);
});

test("automation imports reject items that are not part of the referenced scan", () => {
  const res = { statusCode: null, body: null, status(code) { this.statusCode = code; return this; }, json(payload) { this.body = payload; } };
  const req = { automationToken: { id: "fixture" } };
  assert.equal(enforceAutomationImportProvenance(req, res, {
    itemCount: 2,
    isBound: (index) => index === 0,
  }), false);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "AUTOMATION_IMPORT_ITEM_MISMATCH");
  assert.equal(enforceAutomationImportProvenance({ user: {} }, res, { itemCount: 1, isBound: () => false }), true);
});

test("token imports need one workspace-bound scan and cleanup is separately scoped", async () => {
  const workspace = randomUUID();
  const scan = randomUUID();
  const db = { query: async (_sql, params) => {
    assert.equal(params[1], workspace);
    assert.equal(params[2], "vault");
    return { rows: params[0] === scan ? [{ id: scan }] : [] };
  } };
  const app = express();
  app.use(express.json(), (req, _res, next) => {
    req.automationToken = { scopes: ["import"] };
    req.workspace = { id: workspace };
    next();
  });
  app.post(IMPORT_ROUTES.vault, requireAutomationImportScan("vault", db), (_req, res) => res.sendStatus(201));
  await request(app).post(IMPORT_ROUTES.vault).send({ scan_id: scan }).expect(201);
  await request(app).post(IMPORT_ROUTES.vault).send({ scan_id: scan, cleanup: { enabled: true } }).expect(403);
  await request(app).post(IMPORT_ROUTES.vault).send({ scan_id: randomUUID() }).expect(403);
  await request(app).post(IMPORT_ROUTES.vault).send({}).expect(400);
});

test("creation defaults to 90 days and tracking, and log scrubbing preserves only the public prefix", () => {
  assert.deepEqual(parseCreation({ name: "Vault cron", scopes: ["scan"] }),
    { name: "Vault cron", scopes: ["scan"], days: 90, track: true });
  assert.equal(parseCreation({ name: "Vault cron", scopes: ["scan"], expires_in_days: 366 }), null);
  assert.equal(parseCreation({ name: "Vault cron", scopes: [] }), null);
  assert.equal(parseCreation({ name: "🔑🔑", scopes: ["scan"] }), null);
  assert.equal(parseCreation({ name: "🔑".repeat(100), scopes: ["scan"] }).name, "🔑".repeat(100));
  assert.equal(parseCreation({ name: "🔑".repeat(101), scopes: ["scan"] }), null);
  const raw = family.generate();
  const { lookupPrefix } = family.parse(raw);
  assert.equal(parseCreation({ name: raw, scopes: ["scan"] }), null);
  assert.equal(scrubLogString(`Failed ${raw}; prefix ${lookupPrefix}`), `Failed [REDACTED]; prefix ${lookupPrefix}`);
});

test("cleanup is only accepted together with import", () => {
  assert.equal(parseCreation({ name: "Vault cron", scopes: ["cleanup"] }), null);
  assert.equal(parseCreation({ name: "Vault cron", scopes: ["scan", "cleanup"] }), null);
  assert.deepEqual(parseCreation({ name: "Vault cron", scopes: ["import", "cleanup"] }).scopes, ["import", "cleanup"]);
});

test("audit redaction preserves escaped text and scrubs nested keys and values", async () => {
  const raw = family.generate();
  const escaped = `\t${raw.slice(1)}`;
  const metadata = { name: escaped, nested: [{ [raw]: `note ${raw}` }], count: 3, enabled: true };
  let stored;
  await require("../../apps/api/services/audit").writeAudit({
    action: "TOKEN_IMPORTED", metadata,
    client: { async query(_sql, params) { stored = params[6]; } },
  });
  assert.deepEqual(stored, {
    name: escaped, nested: [{ "[REDACTED]": "note [REDACTED]" }], count: 3, enabled: true,
  });
  assert.equal(metadata.nested[0][raw], `note ${raw}`);
});
