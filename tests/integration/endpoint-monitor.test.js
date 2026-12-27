/**
 * Endpoint (SSL) Monitor Integration Tests
 *
 * Tests for:
 * - CRUD operations on domain_monitors via workspace endpoints
 * - Manual health-check trigger
 * - Token listing enriched with monitor health data
 * - check_interval DB constraint validation
 */

const { expect, request, TestEnvironment, TestUtils } = require("./setup");
const { logger } = require("./logger");
const { startLocalHttpsServer } = require("./helpers/local-https-server");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";

// ---------------------------------------------------------------------------
// 1. Endpoint Monitor CRUD
// ---------------------------------------------------------------------------
describe("Endpoint Monitor CRUD", function () {
  this.timeout(60000);

  let testUser;
  let session;
  let workspaceId;
  let domainId;
  let endpoint;

  before(async () => {
    await TestEnvironment.setup();
    testUser = await TestUtils.createVerifiedTestUser();
    session = await TestUtils.loginTestUser(testUser.email, "SecureTest123!@#");
    const wsList = await request(BASE)
      .get("/api/v1/workspaces?limit=50&offset=0")
      .set("Cookie", session.cookie);
    workspaceId = wsList?.body?.items?.[0]?.id;
    endpoint = await startLocalHttpsServer({
      listenHost: process.env.TT_TEST_HTTPS_BIND_HOST || "127.0.0.1",
      advertisedHost: process.env.TT_TEST_HTTPS_HOST || "127.0.0.1",
    });
  });

  after(async () => {
    try {
      await TestUtils.cleanupTestUser(testUser.email, session.cookie);
    } finally {
      if (endpoint) await endpoint.close();
    }
  });

  // --- POST create ---

  it("POST /domains - should create an endpoint monitor", async () => {
    const monitoredUrl = `${endpoint.url}/ready?probe=canary#section`;
    const res = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .send({ url: monitoredUrl })
      .expect(201);

    expect(res.body).to.have.property("id");
    expect(res.body).to.have.property("url");
    expect(res.body.url).to.equal(monitoredUrl);
    expect(res.body).to.have.property("health_check_enabled");
    expect(res.body).to.have.property("check_interval");

    // Store for subsequent tests
    domainId = res.body.id;
  });

  it("POST /domains - should reject without url (400)", async () => {
    const res = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .send({})
      .expect(400);

    expect(res.body).to.have.property("error");
    expect(res.body.error).to.include("url");
  });

  it("POST /domains - should reject without auth (401)", async () => {
    await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .send({ url: "https://example.com" })
      .expect(401);
  });

  // --- GET list ---

  it("GET /domains - should return the created monitor", async () => {
    const res = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .expect(200);

    expect(res.body).to.have.property("items").that.is.an("array");
    expect(res.body.items.length).to.be.at.least(1);

    const monitor = res.body.items.find((m) => m.id === domainId);
    expect(monitor).to.exist;
    expect(monitor).to.have.property("url");
    expect(monitor).to.have.property("check_interval");
    expect(monitor).to.have.property("health_check_enabled");
  });

  // --- PUT update ---

  it("PUT /domains/:domainId - should update check_interval to 5min", async () => {
    const res = await request(BASE)
      .put(`/api/v1/workspaces/${workspaceId}/domains/${domainId}`)
      .set("Cookie", session.cookie)
      .send({ check_interval: "5min" })
      .expect(200);

    expect(res.body).to.have.property("id", domainId);
    expect(res.body).to.have.property("check_interval", "5min");
  });

  // --- POST manual health check ---

  for (const [label, scheduled, failures, code, enabled] of [
    ["the initial check", null, 0, 503, true],
    ["the start of an outage", "healthy", 0, 503, true],
    ["a recovery", "unhealthy", 2, 200, true],
    ["a disabled schedule", "healthy", 0, 503, false],
  ]) {
    it(`returns and audits a manual result without changing scheduled state during ${label}`, async () => {
      endpoint.server.removeAllListeners("request");
      endpoint.server.on("request", (_req, res) => {
        res.writeHead(code);
        res.end(code === 200 ? "ok" : "unavailable");
      });
      const columns = `last_health_check_at, last_health_status, last_health_status_code,
        last_health_error, last_health_response_ms, previous_health_status,
        consecutive_failures, health_check_enabled, updated_at`;
      const before = await TestUtils.execQuery(
        `UPDATE domain_monitors
            SET last_health_status = $2, consecutive_failures = $3,
                health_check_enabled = $4,
                last_health_check_at = CASE WHEN $2::text IS NULL THEN NULL ELSE NOW() - INTERVAL '1 hour' END
          WHERE id = $1 RETURNING ${columns}`,
        [domainId, scheduled, failures, enabled],
      );
      const res = await request(BASE)
        .post(`/api/v1/workspaces/${workspaceId}/domains/${domainId}/check`)
        .set("Cookie", session.cookie)
        .expect(200);
      const status = code === 200 ? "healthy" : "unhealthy";
      expect(res.body).to.include({
        status,
        statusCode: code,
        error: code === 200 ? null : "HTTP 503",
      });
      expect(res.body.responseMs).to.be.a("number");
      expect(Number.isFinite(Date.parse(res.body.checkedAt))).to.equal(true);
      const after = await TestUtils.execQuery(
        `SELECT ${columns} FROM domain_monitors WHERE id = $1`,
        [domainId],
      );
      expect(after.rows[0]).to.deep.equal(before.rows[0]);
      const audit = await TestUtils.execQuery(
        `SELECT metadata FROM audit_events
          WHERE workspace_id = $1 AND metadata->>'monitor_id' = $2
            AND action = 'DOMAIN_MONITOR_HEALTH_CHECK'
          ORDER BY id DESC LIMIT 1`,
        [workspaceId, domainId],
      );
      expect(audit.rows[0].metadata).to.include({
        status,
        statusCode: code,
        responseMs: res.body.responseMs,
      });
    });
  }

  // --- DELETE ---

  it("DELETE /domains/:domainId - should delete the monitor", async () => {
    const res = await request(BASE)
      .delete(`/api/v1/workspaces/${workspaceId}/domains/${domainId}`)
      .set("Cookie", session.cookie)
      .expect(200);

    expect(res.body).to.have.property("success", true);

    const audit = await TestUtils.execQuery(
      `SELECT action, metadata FROM audit_events
        WHERE workspace_id = $1 AND metadata->>'monitor_id' = $2
          AND action IN ('DOMAIN_MONITOR_CREATED', 'DOMAIN_MONITOR_UPDATED',
                         'DOMAIN_MONITOR_HEALTH_CHECK', 'DOMAIN_MONITOR_DELETED')`,
      [workspaceId, domainId],
    );
    expect([...new Set(audit.rows.map((row) => row.action))]).to.have.members([
      "DOMAIN_MONITOR_CREATED",
      "DOMAIN_MONITOR_UPDATED",
      "DOMAIN_MONITOR_HEALTH_CHECK",
      "DOMAIN_MONITOR_DELETED",
    ]);
    for (const row of audit.rows) {
      expect(row.metadata.url).to.equal(new URL(endpoint.url).origin);
    }
  });

  it("GET /domains - list should be empty after delete", async () => {
    const res = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .expect(200);

    const remaining = res.body.items.filter((m) => m.id === domainId);
    expect(remaining).to.have.length(0);
  });
});

// ---------------------------------------------------------------------------
// 1b. URL dedup - POST must reuse an existing monitor for the same URL
// ---------------------------------------------------------------------------
describe("Endpoint Monitor - URL dedup", function () {
  this.timeout(60000);

  let testUser;
  let session;
  let workspaceId;
  let domainId;

  before(async () => {
    await TestEnvironment.setup();
    testUser = await TestUtils.createVerifiedTestUser();
    session = await TestUtils.loginTestUser(testUser.email, "SecureTest123!@#");
    const wsList = await request(BASE)
      .get("/api/v1/workspaces?limit=50&offset=0")
      .set("Cookie", session.cookie);
    workspaceId = wsList?.body?.items?.[0]?.id;
  });

  after(async () => {
    if (domainId) {
      await TestUtils.execQuery("DELETE FROM domain_monitors WHERE id = $1", [
        domainId,
      ]);
    }
    await TestUtils.cleanupTestUser(testUser.email, session.cookie);
  });

  it("POST /domains twice with the same URL should not create a second monitor row", async () => {
    const url = "https://example.com/dedup-test";

    const first = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .send({ url })
      .expect(201);
    domainId = first.body.id;

    const second = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .send({ url })
      .expect(200);

    // Same underlying row, not a new one.
    expect(second.body.id).to.equal(first.body.id);

    const countRes = await TestUtils.execQuery(
      "SELECT COUNT(*)::int AS c FROM domain_monitors WHERE workspace_id = $1 AND url = $2",
      [workspaceId, url],
    );
    expect(countRes.rows[0].c).to.equal(1);
  });

  it("should not create a duplicate managed_certificates row for the reused monitor", async () => {
    const certRes = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS c FROM managed_certificates
       WHERE workspace_id = $1 AND source = 'endpoint_monitor' AND source_ref = $2`,
      [workspaceId, String(domainId)],
    );
    expect(certRes.rows[0].c).to.be.at.most(1);
  });
});

// ---------------------------------------------------------------------------
// 2. Token listing with health data
// ---------------------------------------------------------------------------
describe("Token listing with endpoint-monitor health data", function () {
  this.timeout(60000);

  let testUser;
  let session;
  let workspaceId;
  let tokenId;
  let monitorId;

  before(async () => {
    await TestEnvironment.setup();
    testUser = await TestUtils.createVerifiedTestUser();
    session = await TestUtils.loginTestUser(testUser.email, "SecureTest123!@#");
    const wsList = await request(BASE)
      .get("/api/v1/workspaces?limit=50&offset=0")
      .set("Cookie", session.cookie);
    workspaceId = wsList?.body?.items?.[0]?.id;

    // Create a token directly in the DB
    const tokenRes = await TestUtils.execQuery(
      `INSERT INTO tokens (user_id, workspace_id, created_by, name, expiration, type, category)
       VALUES ($1, $2, $1, 'Monitor Test Token', '2099-01-01', 'api_key', 'key_secret')
       RETURNING id`,
      [testUser.id, workspaceId],
    );
    tokenId = tokenRes.rows[0].id;

    // Create a domain_monitors row linked to the token with health data
    const monitorRes = await TestUtils.execQuery(
      `INSERT INTO domain_monitors
         (workspace_id, url, health_check_enabled, check_interval,
          last_health_status, last_health_response_ms, token_id, created_by)
       VALUES ($1, 'https://example.com', TRUE, 'hourly', 'healthy', 42, $2, $3)
       RETURNING id`,
      [workspaceId, tokenId, testUser.id],
    );
    monitorId = monitorRes.rows[0].id;
  });

  after(async () => {
    // Cleanup created rows
    if (monitorId) {
      await TestUtils.execQuery("DELETE FROM domain_monitors WHERE id = $1", [
        monitorId,
      ]);
    }
    if (tokenId) {
      await TestUtils.execQuery("DELETE FROM tokens WHERE id = $1", [tokenId]);
    }
    await TestUtils.cleanupTestUser(testUser.email, session.cookie);
  });

  it("GET /api/tokens should include monitor health fields for linked token", async () => {
    const res = await request(BASE)
      .get(`/api/tokens?workspace_id=${workspaceId}`)
      .set("Cookie", session.cookie);

    if (res.status !== 200) {
      logger.info("Token listing failed with status:", res.status);
      logger.info("Response body:", JSON.stringify(res.body));
      logger.info("Workspace ID used:", workspaceId);
      logger.info("Test user ID:", testUser.id);
    }
    expect(res.status).to.equal(200);

    // Find our specific token
    const items = res.body.items || res.body;
    const token = (Array.isArray(items) ? items : []).find(
      (t) => t.id === tokenId,
    );
    expect(token).to.exist;
    expect(token).to.have.property("monitor_health_status", "healthy");
    expect(token).to.have.property("monitor_response_ms");
    expect(Number(token.monitor_response_ms)).to.equal(42);
    expect(token).to.have.property("monitor_url", "https://example.com");
  });

  it("Tokens without a monitor should have null health fields", async () => {
    // Create an unlinked token
    const unlRes = await TestUtils.execQuery(
      `INSERT INTO tokens (user_id, workspace_id, created_by, name, expiration, type, category)
       VALUES ($1, $2, $1, 'No Monitor Token', '2099-01-01', 'api_key', 'key_secret')
       RETURNING id`,
      [testUser.id, workspaceId],
    );
    const unlinkedId = unlRes.rows[0].id;

    try {
      const res = await request(BASE)
        .get(`/api/tokens?workspace_id=${workspaceId}`)
        .set("Cookie", session.cookie)
        .expect(200);

      const items = res.body.items || res.body;
      const token = (Array.isArray(items) ? items : []).find(
        (t) => t.id === unlinkedId,
      );
      expect(token).to.exist;
      expect(token.monitor_health_status).to.be.null;
      expect(token.monitor_response_ms).to.be.null;
      expect(token.monitor_url).to.be.null;
    } finally {
      await TestUtils.execQuery("DELETE FROM tokens WHERE id = $1", [
        unlinkedId,
      ]);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Check interval validation
// ---------------------------------------------------------------------------
describe("Endpoint Monitor - check_interval validation", function () {
  this.timeout(60000);

  let testUser;
  let session;
  let workspaceId;

  before(async () => {
    await TestEnvironment.setup();
    testUser = await TestUtils.createVerifiedTestUser();
    session = await TestUtils.loginTestUser(testUser.email, "SecureTest123!@#");
    const wsList = await request(BASE)
      .get("/api/v1/workspaces?limit=50&offset=0")
      .set("Cookie", session.cookie);
    workspaceId = wsList?.body?.items?.[0]?.id;
  });

  after(async () => {
    await TestUtils.cleanupTestUser(testUser.email, session.cookie);
  });

  const validIntervals = ["1min", "5min", "30min", "hourly", "daily"];

  validIntervals.forEach((interval) => {
    it(`should accept check_interval '${interval}'`, async () => {
      const createRes = await request(BASE)
        .post(`/api/v1/workspaces/${workspaceId}/domains`)
        .set("Cookie", session.cookie)
        .send({ url: "https://example.com", check_interval: interval })
        .expect(201);

      const id = createRes.body.id;
      expect(createRes.body).to.have.property("check_interval", interval);

      // Cleanup
      await request(BASE)
        .delete(`/api/v1/workspaces/${workspaceId}/domains/${id}`)
        .set("Cookie", session.cookie)
        .expect(200);
    });
  });

  it("should reject an invalid check_interval", async () => {
    const res = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domains`)
      .set("Cookie", session.cookie)
      .send({ url: "https://example.com", check_interval: "every_2_seconds" });

    // The DB constraint should cause a 500 or specific validation error
    expect(res.status).to.be.oneOf([400, 500]);
    expect(res.body).to.have.property("error");
  });
});
