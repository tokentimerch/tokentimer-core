const crypto = require("crypto");
const { once } = require("node:events");
const { createServer } = require("node:http");
const { TestUtils, expect } = require("./setup");

function encryptCredentials(plaintext, secret) {
  const key = crypto.createHash("sha256").update(secret).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  let encrypted = cipher.update(plaintext, "utf8", "hex");
  encrypted += cipher.final("hex");
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${encrypted}`;
}

describe("Auto-sync worker integration", function () {
  this.timeout(90000);

  let testUser;
  let workspaceId;
  const workerSecret = "integration-worker-secret";

  before(async () => {
    testUser = await TestUtils.createVerifiedTestUser();
    const ws = await TestUtils.execQuery(
      "SELECT id FROM workspaces WHERE created_by = $1 LIMIT 1",
      [testUser.id],
    );
    workspaceId = ws.rows[0].id;
  });

  after(async () => {
    if (workspaceId) {
      await TestUtils.execQuery(
        "DELETE FROM auto_sync_configs WHERE workspace_id = $1",
        [workspaceId],
      );
    }
  });

  it("applies the deployment scan limit ahead of saved GitHub and GitLab limits", async () => {
    const creds = encryptCredentials(JSON.stringify({ token: "fixture" }), workerSecret);
    const limits = {};
    const server = createServer(async (req, res) => {
      const provider = req.url.match(/^\/api\/v1\/integrations\/(github|gitlab)\/scan\?/)?.[1];
      if (!provider) {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ scan_complete: true }));
      }
      let body = "";
      for await (const chunk of req) body += chunk;
      limits[provider] = JSON.parse(body).maxItems;
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ items: [], scan_id: crypto.randomUUID() }));
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");

    try {
      await TestUtils.execQuery(
        `INSERT INTO auto_sync_configs
           (workspace_id, provider, credentials_encrypted, scan_params,
            frequency, schedule_time, schedule_tz, enabled, next_sync_at, created_by)
         VALUES
           ($1, 'github', $2, '{"maxItems":625}', 'daily', '09:00', 'UTC', TRUE, NOW(), $3),
           ($1, 'gitlab', $2, '{}', 'daily', '09:00', 'UTC', TRUE, NOW(), $3)`,
        [workspaceId, creds, testUser.id],
      );

      for (const [configuredMaxItems, expected] of [
        ["", { github: 625, gitlab: 2000 }],
        ["500", { github: 500, gitlab: 500 }],
        ["2001", { github: 625, gitlab: 2000 }],
      ]) {
        delete limits.github;
        delete limits.gitlab;
        await TestUtils.execQuery(
          "UPDATE auto_sync_configs SET next_sync_at = NOW() WHERE workspace_id = $1",
          [workspaceId],
        );
        await TestUtils.runNode("node", ["src/auto-sync-worker.js"], "apps/worker", {
          API_URL: `http://127.0.0.1:${server.address().port}`,
          SESSION_SECRET: workerSecret,
          AUTO_SYNC_MAX_ITEMS: configuredMaxItems,
          NO_PROXY: "127.0.0.1",
        });
        expect(limits).to.deep.equal(expected);
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
      await TestUtils.execQuery("DELETE FROM auto_sync_configs WHERE workspace_id = $1", [workspaceId]);
    }
  });

  it("skips disabled and schedule-miss configs", async () => {
    const creds = encryptCredentials(
      JSON.stringify({ token: "x", baseUrl: "https://api.github.com" }),
      workerSecret,
    );

    await TestUtils.execQuery(
      `INSERT INTO auto_sync_configs
         (workspace_id, provider, credentials_encrypted, frequency, schedule_time, schedule_tz, enabled, next_sync_at, created_by)
       VALUES
         ($1, 'github', $2, 'daily', '09:00', 'UTC', FALSE, NOW() - INTERVAL '1 hour', $3),
         ($1, 'gitlab', $2, 'daily', '09:00', 'UTC', TRUE, NOW() + INTERVAL '6 hours', $3)`,
      [workspaceId, creds, testUser.id],
    );

    await TestUtils.runNode(
      "node",
      ["src/auto-sync-worker.js"],
      "apps/worker",
      {
        ...process.env,
        SESSION_SECRET: workerSecret,
        API_URL: process.env.TEST_API_URL || "http://localhost:4000",
      },
    );

    const result = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS processed
       FROM auto_sync_configs
       WHERE workspace_id = $1 AND last_sync_at IS NOT NULL`,
      [workspaceId],
    );
    expect(result.rows[0].processed).to.equal(0);
  });

  it("rejects enterprise-only providers without running a scan", async () => {
    await TestUtils.execQuery(
      "DELETE FROM auto_sync_configs WHERE workspace_id = $1",
      [workspaceId],
    );
    const creds = encryptCredentials(
      JSON.stringify({
        accessKeyId: "AKIATEST",
        secretAccessKey: "secret",
      }),
      workerSecret,
    );

    const inserted = await TestUtils.execQuery(
      `INSERT INTO auto_sync_configs
         (workspace_id, provider, credentials_encrypted, frequency, schedule_time, schedule_tz, enabled, next_sync_at, created_by)
       VALUES
         ($1, 'aws', $2, 'daily', '00:01', 'UTC', TRUE, NOW() - INTERVAL '5 minutes', $3)
       RETURNING id`,
      [workspaceId, creds, testUser.id],
    );
    const configId = inserted.rows[0].id;

    await TestUtils.runNode(
      "node",
      ["src/auto-sync-worker.js"],
      "apps/worker",
      {
        ...process.env,
        SESSION_SECRET: workerSecret,
        API_URL: process.env.TEST_API_URL || "http://localhost:4000",
        TT_MODE: "enterprise",
        AUTO_SYNC_PROVIDERS: "aws,github,gitlab",
      },
    );

    const row = await TestUtils.execQuery(
      `SELECT last_sync_status, last_sync_error
       FROM auto_sync_configs WHERE id = $1`,
      [configId],
    );
    expect(row.rows[0].last_sync_status).to.equal("failed");
    expect(row.rows[0].last_sync_error).to.match(
      /not available in this edition/i,
    );
  });

  it("handles provider failure and keeps idempotency across repeated runs", async () => {
    await TestUtils.execQuery(
      "DELETE FROM auto_sync_configs WHERE workspace_id = $1",
      [workspaceId],
    );
    const creds = encryptCredentials(
      JSON.stringify({
        token: "invalid-token",
        baseUrl: "https://api.github.com",
      }),
      workerSecret,
    );

    const inserted = await TestUtils.execQuery(
      `INSERT INTO auto_sync_configs
         (workspace_id, provider, credentials_encrypted, scan_params, connection_key,
          frequency, schedule_time, schedule_tz, enabled, next_sync_at, created_by)
       VALUES
         ($1, 'github', $2, $4::jsonb, 'Production GitHub',
          'daily', '00:01', 'UTC', TRUE, NOW() - INTERVAL '5 minutes', $3)
       RETURNING id`,
      [
        workspaceId,
        creds,
        testUser.id,
        JSON.stringify({ baseUrl: "https://github.company.com" }),
      ],
    );
    const configId = inserted.rows[0].id;

    await TestUtils.runNode(
      "node",
      ["src/auto-sync-worker.js"],
      "apps/worker",
      {
        ...process.env,
        SESSION_SECRET: workerSecret,
        API_URL: process.env.TEST_API_URL || "http://localhost:4000",
      },
    );

    const first = await TestUtils.execQuery(
      `SELECT last_sync_status, last_sync_error, last_sync_at, next_sync_at
       FROM auto_sync_configs WHERE id = $1`,
      [configId],
    );
    expect(first.rows[0].last_sync_status).to.equal("failed");
    expect(
      String(first.rows[0].last_sync_error || "").length,
    ).to.be.greaterThan(0);
    const firstSyncAt = String(first.rows[0].last_sync_at);
    const incident = await TestUtils.execQuery(
      `SELECT metadata FROM operational_notifications
        WHERE workspace_id = $1 AND dedupe_key = $2 AND resolved_at IS NULL`,
      [workspaceId, `auto_sync_failed:${configId}`],
    );
    expect(incident.rows).to.have.length(1);
    expect(incident.rows[0].metadata).to.include({
      provider: "github",
      auto_sync_config_id: configId,
      workspace_id: workspaceId,
      connection_key: "Production GitHub",
      location: "https://github.company.com",
    });

    await TestUtils.runNode(
      "node",
      ["src/auto-sync-worker.js"],
      "apps/worker",
      {
        ...process.env,
        SESSION_SECRET: workerSecret,
        API_URL: process.env.TEST_API_URL || "http://localhost:4000",
      },
    );

    const second = await TestUtils.execQuery(
      `SELECT last_sync_at, next_sync_at
       FROM auto_sync_configs WHERE id = $1`,
      [configId],
    );
    expect(String(second.rows[0].last_sync_at)).to.equal(firstSyncAt);
    expect(new Date(second.rows[0].next_sync_at).getTime()).to.be.greaterThan(
      Date.now() - 60000,
    );
  });
});
