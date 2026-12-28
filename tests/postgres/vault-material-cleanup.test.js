"use strict";

// Dedicated migrated PostgreSQL only. Fixtures create users/workspaces/configs;
// inventory tokens and scan provenance go through the production HTTP routes.
// Only the external Vault HTTP boundary and authenticated test identity are
// substituted. No private material is generated, returned, or read by fixtures.
const {
  before,
  after,
  beforeEach,
  afterEach,
  describe,
  it,
  mock,
} = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { readFileSync } = require("node:fs");
const path = require("node:path");
assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /^pr329_cleanup.*_test$/);
assert.equal(process.env.NODE_ENV, "test");
const request = require("supertest");
const express = require("../../apps/api/node_modules/express");
const { pool } = require("../../apps/api/db/database");
const { getScan } = require("../../apps/api/services/integrationScans");
const {
  cleanupObsoleteTokens,
} = require("../../apps/api/services/importCleanup");

const version = "22222222-2222-4222-8222-222222222222";
const protectedPath = `bundles/${version}`;
const publicPath = `${protectedPath}-public`;
const address = "https://vault.cleanup.fixture.invalid";
const hits = [];
let keys, materialPresent, lastRotatedAt, updatedTime, userId, workspaceId, app, runs, workerPool;
let vaultContent;

async function inventory() {
  return (
    await pool.query(
      "SELECT id,source_object_id,source_dimensions FROM tokens WHERE workspace_id=$1",
      [workspaceId],
    )
  ).rows;
}
async function scan(
  pathPrefix = "",
  run = null,
  workspace = workspaceId,
  include = { kv: true, pki: false },
  { categories, filterRules } = {},
) {
  const response = await request(app)
    .post("/api/v1/integrations/vault/scan")
    .set(run ? { Authorization: "Bearer vault-cleanup-test-worker" } : {})
    .send({
      workspace_id: workspace,
      address,
      token: "synthetic-vault-token",
      include,
      pathPrefix,
      categories,
      filterRules,
      ...(run ? { auto_sync_run: runs.runContext(run) } : {}),
    });
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.ok(
    response.body.scan_id,
    "The production route must persist its scanner result",
  );
  return response.body;
}
async function importScan(
  result,
  { cleanup = false, run = null, workspace = workspaceId } = {},
) {
  const response = await request(app)
    .post("/api/v1/integrations/vault/import")
    .set(run ? { Authorization: "Bearer vault-cleanup-test-worker" } : {})
    .send({
      workspace_id: workspace,
      items: result.items,
      scan_id: result.scan_id,
      ...(cleanup
        ? {
            cleanup: {
              enabled: true,
              provider: "vault",
              scanId: result.scan_id,
            },
          }
        : {}),
      ...(run
        ? {
            auto_sync_run: runs.runContext(run),
            auto_sync_scan_ids: [result.scan_id],
          }
        : {}),
    });
  assert.equal(response.status, 201, JSON.stringify(response.body));
  assert.equal(response.body.error_count, 0, JSON.stringify(response.body));
  return response.body;
}
async function claim(configId) {
  // Claim only this fixture when retained evidence contains older due configs.
  await pool.query(
    "UPDATE auto_sync_configs SET next_sync_at='1970-01-01' WHERE id=$1",
    [configId],
  );
  const claimed = await runs.claimDueAutoSyncRuns(1);
  assert.equal(claimed.length, 1);
  assert.equal(claimed[0].id, configId);
  return claimed[0];
}
async function finish(run) {
  return runs.withCurrentRun(run, (client) =>
    runs.finishAutoSyncRun(client, run, { status: "success" }),
  );
}

describe(
  "Vault excluded material scan cleanup (real PostgreSQL and HTTP routes)",
  { concurrency: false },
  () => {
    before(async () => {
      ({ pool: workerPool } = await import("../../apps/worker/src/db.js"));
      runs = await import("../../apps/worker/src/shared/autoSyncRuns.js");
      assert.equal(
        (await pool.query("SELECT 1 FROM migrations WHERE version=76 AND name='certops_distribution_transfer'"))
          .rowCount,
        1,
      );
      process.env.WORKER_API_KEY = "vault-cleanup-test-worker";
      userId = (
        await pool.query(
          `INSERT INTO users(email,display_name,email_verified,password_hash)
      VALUES($1,'Vault cleanup test',TRUE,'synthetic-fixture') RETURNING id`,
          [`vault-cleanup-${crypto.randomUUID()}@example.test`],
        )
      ).rows[0].id;
      app = express();
      app.use(express.json());
      app.use((req, _res, next) => {
        req.user = req.get("Authorization")
          ? null
          : { id: userId, email_verified: true };
        req.isAuthenticated = () => Boolean(req.user);
        next();
      });
      app.use(require("../../apps/api/routes/integrations"));
      mock.method(globalThis, "fetch", async (url, options) => {
        assert.equal(new URL(url).origin, address);
        const pathname = new URL(url).pathname;
        hits.push({ pathname, method: options.method });
        assert.ok(
          !pathname.includes(protectedPath + "/") &&
            !pathname.endsWith(protectedPath),
          "No GET or LIST may target a protected material object",
        );
        let body;
        if (pathname === "/v1/sys/mounts")
          body = {
            data: { "secret/": { type: "kv", options: { version: "2" } } },
          };
        else if (pathname === "/v1/secret/metadata/")
          body = { data: { keys: ["bundles/"] } };
        else if (pathname === "/v1/secret/metadata/bundles/")
          body = {
            data: {
              keys: [
                ...keys.map((key) => key.slice("bundles/".length)),
                ...(materialPresent ? [version, version + "/"] : []),
              ],
            },
          };
        else if (
          options.method === "GET" &&
          pathname.startsWith("/v1/secret/metadata/") &&
          keys.includes(pathname.slice("/v1/secret/metadata/".length))
        ) {
          body = {
            data: {
              current_version: 1,
              versions: { 1: { destroyed: false, deletion_time: "", created_time: "2025-02-01T00:00:00Z" } },
              updated_time: updatedTime,
              custom_metadata: { last_rotated_at: lastRotatedAt },
            },
          };
        } else if (
          pathname.startsWith("/v1/secret/data/") &&
          keys.includes(decodeURIComponent(pathname.slice("/v1/secret/data/".length)))
        ) {
          body = {
            data: {
              data: typeof vaultContent === "function" ? vaultContent(pathname) : vaultContent,
              metadata: { version: 1 },
            },
          };
        }
        return new Response(JSON.stringify(body || {}), {
          status: body ? 200 : 404,
          headers: { "Content-Type": "application/json" },
        });
      });
    });
    beforeEach(async () => {
      vaultContent = { expires_at: "2099-01-01" };
      keys = [publicPath, "bundles/legacy-public"];
      materialPresent = false;
      lastRotatedAt = null;
      updatedTime = "2025-02-01T00:00:00Z";
      hits.length = 0;
      workspaceId = crypto.randomUUID();
      await pool.query(
        "INSERT INTO workspaces(id,name,created_by) VALUES($1,'Isolated Vault cleanup',$2)",
        [workspaceId, userId],
      );
      await pool.query(
        "INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'admin')",
        [workspaceId, userId],
      );
    });
    afterEach(async () => {
      await pool.query(
        "UPDATE auto_sync_configs SET enabled=FALSE WHERE workspace_id=$1",
        [workspaceId],
      );
    });
    after(async () => {
      mock.restoreAll();
      await workerPool?.end();
      await pool.end();
      // Keep the dedicated database as reproducible evidence; never shared data.
    });

    it("keeps the deadline on a metadata-only edit and shows it when switching to manual mode", async () => {
      keys = [publicPath];
      const include = {
        kv: false,
        pki: false,
        kvMetadata: {
          mode: "rotation",
          rules: [{ prefix: "secret/bundles", months: 3, dateSource: "updated_time" }],
        },
      };
      const first = await scan("", null, workspaceId, include);
      assert.equal(first.items[0].expiration, "2025-05-01");
      const { created: [token] } = await importScan(first);
      updatedTime = "2025-04-12T10:00:00Z";
      const rescan = await scan("", null, workspaceId, include);
      assert.equal(rescan.items[0].expiration, "2025-05-01");
      await importScan(rescan);
      const manual = await scan("", null, workspaceId, { ...include, kvMetadata: { mode: "manual" } });
      assert.equal(manual.items[0].kvRetainedDeadline.date, "2025-05-01");
      await importScan(manual);
      const result = await pool.query("SELECT expiration::text FROM tokens WHERE id=$1", [token.id]);
      assert.equal(result.rows[0].expiration, "2025-05-01");
      assert.ok(hits.every((hit) => !hit.pathname.includes("/data/")));
    });

    it("preserves operator details on reimport and accepts explicitly supplied values", async () => {
      keys = [publicPath];
      const include = { kv: false, pki: false, kvMetadata: { mode: "manual" } };
      const { created: [token] } = await importScan(await scan("", null, workspaceId, include));
      const details = ["operator description", "ops team", "billing", 12, "https://example.test/r"];
      await pool.query(
        "UPDATE tokens SET description=$2,contacts=$3,used_by=$4,cost=$5,renewal_url=$6 WHERE id=$1",
        [token.id, ...details],
      );
      const stored = async () => (await pool.query({
        text: "SELECT description, contacts, used_by, cost::int, renewal_url FROM tokens WHERE id=$1",
        values: [token.id],
        rowMode: "array",
      })).rows[0];
      await importScan(await scan("", null, workspaceId, include));
      assert.deepEqual(await stored(), details);
      const rescan = await scan("", null, workspaceId, include);
      Object.assign(rescan.items[0], { cost: 0, description: "new description", contacts: "" });
      await importScan(rescan);
      assert.deepEqual(await stored(), ["new description", details[1], details[2], 0, details[4]]);
    });

    it("reports the incomplete rule without suggesting an address change", async () => {
      const response = await request(app)
        .post("/api/v1/integrations/vault/scan")
        .send({
          workspace_id: workspaceId, address, token: "synthetic-vault-token",
          include: { kv: false, pki: false, kvMetadata: { mode: "rotation", rules: [{ prefix: "secret" }] } },
        });
      assert.equal(response.status, 400);
      assert.match(response.body.error, /Rotation rule 1 needs a whole duration/);
      assert.doesNotMatch(response.body.error, /address|\.\./i);
    });

    it("keeps a manually entered expiry across metadata and content imports", async () => {
      const Token = require("../../apps/api/db/models/Token");
      const include = { kv: false, pki: false, kvMetadata: { mode: "manual" } };
      const preview = await scan("", null, workspaceId, include);
      assert.deepEqual(preview.kvMetadata, { mode: "manual" });
      assert.equal(preview.items.length, 2);
      assert.ok(hits.every((hit) => !hit.pathname.includes("/data/")));
      const firstImport = await importScan(preview, { cleanup: true });
      assert.equal(firstImport.deleted_count, 0);
      const token = firstImport.created[0];
      assert.equal(token.expiresAt, null);
      assert.equal(token.source_dimensions.kvDeadline, "needed");

      await Token.update(token.id, { expiration: "2032-01-31" }, { manualExpirationSnapshot: null });
      const dated = await scan("", null, workspaceId, include);
      const known = dated.items.find(item => item.sourceObjectId === token.source_object_id);
      assert.deepEqual(known.kvRetainedDeadline, { date: "2032-01-31", reason: "manual" });
      await importScan(dated, { cleanup: true });
      await importScan(await scan("", null, workspaceId, include), { cleanup: true });
      await importScan(await scan());
      const result = await pool.query("SELECT expiration::text, source_dimensions FROM tokens WHERE id=$1", [token.id]);
      assert.equal(result.rows[0].expiration, "2032-01-31");
      assert.equal(result.rows[0].source_dimensions.kvDeadline, "manual");
      assert.equal((await inventory()).length, 2);
    });

    for (const reverse of [false, true]) {
      it("keeps a manual certificate when two Vault objects share its name and location, reverse=" + reverse, async () => {
        const fixture = name => readFileSync(
          path.join(__dirname, "../../packages/agent/src/verify/fixtures", name), "utf8",
        );
        const shared = fixture("future.crt.pem");
        keys = ["bundles/app", "bundles/app#edge"];
        vaultContent = pathname => pathname.endsWith("/app")
          ? { edge: shared, root: fixture("leaf.crt.pem") } : { certificate: shared };
        const matching = scan => scan.items.filter(item => item.location === "vault:secret/bundles/app#edge");
        const [sample] = matching(await scan());
        const { rows: [manual] } = await pool.query(
          `INSERT INTO tokens (workspace_id,user_id,created_by,name,type,category,expiration,location,description)
           VALUES ($1,$2,$2,$3,$4,$5,'2035-01-01',$6,'operator note') RETURNING *`,
          [workspaceId, userId, sample.name, sample.type, sample.category, sample.location],
        );
        const current = await scan();
        const items = matching(current);
        assert.deepEqual(items.map(item => item.name), [sample.name, sample.name]);
        assert.deepEqual(items.map(item => item.alreadyTracked), [false, false]);
        const saved = await importScan({ ...current, items: reverse ? items.reverse() : items });
        assert.equal(saved.created_count, 2);
        assert.equal(saved.updated_count, 0);
        const { rows } = await pool.query("SELECT * FROM tokens WHERE id=$1", [manual.id]);
        assert.deepEqual(rows, [manual]);
      });
    }

    it("keeps a literal Vault path and certificate field separate across imports, replays and cleanup", async () => {
      const fixture = (name) => readFileSync(
        path.join(__dirname, "../../packages/agent/src/verify/fixtures", name), "utf8",
      );
      const literalPath = "bundles/app#edge";
      keys = [literalPath];
      const literal = await importScan(await scan());
      const id = literal.created[0].id;
      // Simulate an existing record whose old ID was also a certificate field.
      await pool.query("UPDATE tokens SET source_object_id=$1, description='operator note' WHERE id=$2",
        ["secret/" + literalPath, id]);
      vaultContent = pathname => pathname.endsWith("/app")
        ? { edge: fixture("future.crt.pem"), root: fixture("leaf.crt.pem") }
        : { expires_at: "2035-01-01" };
      keys = ["bundles/app", literalPath];
      const result = await scan();
      assert.equal(new Set(result.items.map(item => item.sourceObjectId)).size, 3);
      const aliased = result.items.find(item => item.path === literalPath);
      assert.equal(aliased.location, "vault:secret/" + literalPath);
      assert.equal(aliased.alreadyTracked, true);
      assert.equal(result.items.find(item => item.secret_key === "edge").alreadyTracked, false);
      for (const endpoint of ["vault/import", "import"]) {
        for (const [scanId, item] of [
          [result.scan_id, { ...aliased, sourceObjectId: undefined }],
          [result.scan_id, { ...aliased, sourceObjectId: "secret/bundles/app#edge" }],
          [undefined, aliased],
        ]) {
          await request(app).post("/api/v1/integrations/" + endpoint)
            .send({ workspace_id: workspaceId, scan_id: scanId, items: [item] })
            .expect(409);
        }
      }
      assert.deepEqual((await inventory()).map(row => row.id), [id]);
      const first = await importScan(result, { cleanup: true });
      assert.equal(first.created_count, 2);
      assert.equal(first.updated_count, 1);
      assert.equal(first.deleted_count, 0);
      const next = await scan();
      assert.ok(next.items.every(item => item.alreadyTracked === true));
      next.items.reverse();
      assert.equal((await importScan(next)).updated_count, 3);
      const rows = await inventory();
      assert.equal(rows.length, 3);
      assert.equal(rows.find(row => row.id === id).source_object_id, "secret/bundles/app%23edge");
      const saved = await pool.query("SELECT expiration::text, description FROM tokens WHERE id=$1", [id]);
      assert.deepEqual(saved.rows[0], { expiration: "2035-01-01", description: "operator note" });
      const old = await scan();
      await pool.query(
        "UPDATE integration_scan_items SET source_dimensions=source_dimensions - 'kvField' WHERE scan_id=$1",
        [old.scan_id],
      );
      await request(app).post("/api/v1/integrations/vault/import")
        .send({ workspace_id: workspaceId, scan_id: old.scan_id, items: old.items })
        .expect(409);
      const cleanup = await cleanupObsoleteTokens({
        workspaceId, actorUserId: userId,
        cleanup: { enabled: true, provider: "vault", scanId: old.scan_id },
      });
      assert.equal(cleanup.status, "skipped_unavailable");
      keys = [literalPath];
      const final = await importScan(await scan(), { cleanup: true });
      assert.equal(final.deleted_count, 2);
      assert.deepEqual((await inventory()).map(row => row.id), [id]);
    });

    it("rejects an older certificate preview without changing the current certificate or its reminder", async () => {
      keys = [publicPath];
      const fixture = (name) => readFileSync(
        path.join(__dirname, "../../packages/agent/src/verify/fixtures", name), "utf8",
      );
      vaultContent = { certificate: fixture("future.crt.pem") };
      const stale = await scan();
      vaultContent = { certificate: fixture("leaf.crt.pem") };
      const recent = await scan();
      assert.equal(recent.items[0].category, "cert");
      assert.ok(stale.items[0].expiration > recent.items[0].expiration);
      const { created: [token] } = await importScan(recent);
      const stored = async () => (await pool.query("SELECT * FROM tokens WHERE id=$1", [token.id])).rows[0];
      const before = await stored();
      const { rows: [reminder] } = await pool.query(
        `INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
         VALUES ($1, $2, $3, 7, $4::date - 7, '["email"]'::jsonb, 'pending') RETURNING *`,
        [userId, token.id, "token_expiry:" + token.id + ":7", recent.items[0].expiration],
      );
      const { body } = await request(app)
        .post("/api/v1/integrations/vault/import")
        .send({
          workspace_id: workspaceId, items: stale.items, scan_id: stale.scan_id,
          cleanup: { enabled: true, provider: "vault", scanId: stale.scan_id },
        })
        .expect(201);
      assert.equal(body.error_count, 1);
      assert.match(body.errors[0].error, /newer scan.*scan again/i);
      assert.equal(body.updated_count, 0);
      assert.equal(body.cleanup_status, "skipped_import_errors");
      assert.deepEqual(await stored(), before);
      assert.deepEqual((await pool.query("SELECT * FROM alert_queue WHERE token_id=$1", [token.id])).rows, [reminder]);
      assert.equal((await importScan(recent)).updated_count, 1);
    });

    it("preserves the observed Vault deadline and pending reminder when reimporting a stale preview", async () => {
      keys = [publicPath];
      const include = {
        kv: false,
        pki: false,
        kvMetadata: {
          mode: "rotation",
          rules: [{ prefix: "secret/bundles", months: 3, dateSource: "custom_metadata.last_rotated_at" }],
        },
      };

      lastRotatedAt = "2025-02-01";
      const stale = await scan("", null, workspaceId, include);
      assert.equal(stale.items[0].expiration, "2025-05-01");

      lastRotatedAt = "2025-03-02";
      const recent = await scan("", null, workspaceId, include);
      assert.equal(recent.items[0].expiration, "2025-06-02");
      const { created: [token] } = await importScan(recent);
      assert.equal(token.expiresAt, "2025-06-02");

      const { rows: [reminder] } = await pool.query(
        `INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
         VALUES ($1, $2, $3, 7, '2025-05-26', '["email"]'::jsonb, 'pending')
         RETURNING *`,
        [userId, token.id, "token_expiry:" + token.id + ":7"],
      );
      assert.equal(reminder.status, "pending");

      const replay = await importScan(stale);
      assert.equal(replay.created_count, 0);
      const { rows: [stored] } = await pool.query(
        "SELECT expiration::text, source_dimensions FROM tokens WHERE id=$1", [token.id],
      );
      assert.equal(stored.expiration, "2025-06-02");
      assert.equal(stored.source_dimensions.kvRotation.referenceDate, "2025-03-02");
      const { rows: reminders } = await pool.query("SELECT * FROM alert_queue WHERE token_id=$1", [token.id]);
      assert.deepEqual(reminders, [reminder]);

      // A fresh observation can legitimately correct the provider's date backwards.
      lastRotatedAt = "2025-02-15";
      const correction = await importScan(await scan("", null, workspaceId, include));
      assert.equal(correction.updated[0].id, token.id);
      assert.equal(correction.updated[0].expiresAt, "2025-05-15");
      const { rows: [archived] } = await pool.query("SELECT alert_key FROM alert_queue WHERE id=$1", [reminder.id]);
      assert.match(archived.alert_key, /:previous_expiration:/);
    });

    it("manual cleanup cannot delete a legitimate public sibling after an explicitly excluded scan", async () => {
      const original = await scan();
      assert.equal(original.summary[0].complete, true);
      await importScan(original);
      const token = (await inventory()).find(
        (item) => item.source_object_id === "secret/" + publicPath,
      );
      assert.ok(
        token,
        "Import must create a provenance-bound public inventory token",
      );
      const start = hits.length;
      const excluded = await scan(protectedPath);
      const persisted = await getScan({
        scanId: excluded.scan_id,
        workspaceId,
        provider: "vault",
      });
      const cleaned = await importScan(excluded, { cleanup: true });
      const retained = (await inventory()).some((item) => item.id === token.id);
      console.log(
        JSON.stringify({
          scenario: "manual protected-prefix cleanup",
          reportedComplete: excluded.summary[0].complete,
          persistedComplete: persisted.cleanup_scope.subScopes[0].complete,
          deleted: cleaned.deleted_count,
          tokenRetained: retained,
        }),
      );
      assert.ok(
        hits.slice(start).every((hit) => hit.pathname === "/v1/sys/mounts"),
      );
      assert.equal(
        retained,
        true,
        "An uninspected protected prefix must not delete a public UUID-suffix sibling",
      );
      assert.equal(cleaned.deleted_count, 0);
      assert.equal(excluded.summary[0].complete, false);
      assert.equal(persisted.cleanup_scope.subScopes[0].complete, false);
      assert.equal(
        persisted.cleanup_scope.subScopes[0].reason,
        "protected_material_paths",
      );
    });

    it("mixed scans retain obsolete public inventory, while a complete public scan can still clean it up once", async () => {
      await importScan(await scan());
      keys = ["bundles/legacy-public"];
      materialPresent = true;
      const mixed = await scan();
      assert.equal(mixed.items.length, 1);
      assert.equal(mixed.summary[0].complete, false);
      assert.equal(
        (await importScan(mixed, { cleanup: true })).deleted_count,
        0,
      );
      assert.equal((await inventory()).length, 2);
      materialPresent = false;
      const complete = await scan("", null, workspaceId, undefined, {
        categories: ["cert", "key_secret"],
      });
      assert.equal(complete.summary[0].complete, true);
      assert.equal(complete.summary[0].vaultCleanupVerified, undefined);
      const persisted = await getScan({ scanId: complete.scan_id, workspaceId, provider: "vault" });
      assert.equal(persisted.cleanup_scope.subScopes[0].vaultCleanupVerified, true);
      assert.equal(persisted.cleanup_scope.subScopes[0].vaultCleanupExcludedByFilter, undefined);
      const cleaned = await importScan(complete, { cleanup: true });
      assert.equal(cleaned.cleanup_status, "completed");
      assert.equal(cleaned.deleted_count, 1);
      assert.equal((await inventory()).length, 1);
      assert.equal(
        (await importScan(complete, { cleanup: true })).deleted_count,
        0,
        "Scan IDs remain single-use",
      );
    });

    for (const { description, options } of [
      { description: "reduced category selection", options: { categories: ["cert"] } },
      {
        description: "object rule with all categories selected",
        options: {
          categories: ["cert", "key_secret"],
          filterRules: [{ action: "include", matchType: "exact", field: "name", value: "unused fixture name" }],
        },
      },
    ]) {
      it(`retains inventory after a Vault scan with ${description}`, async () => {
        await importScan(await scan());
        const before = await inventory();
        assert.equal(before.length, 2);
        const filtered = await scan("", null, workspaceId, undefined, options);
        assert.deepEqual(filtered.items, []);
        assert.equal(filtered.summary[0].complete, true);
        assert.equal(filtered.summary[0].vaultCleanupExcludedByFilter, undefined);
        const persisted = await getScan({ scanId: filtered.scan_id, workspaceId, provider: "vault" });
        assert.equal(persisted.cleanup_scope.subScopes[0].vaultCleanupExcludedByFilter, true);
        const attempted = await importScan(filtered, { cleanup: true });
        assert.equal(attempted.cleanup_status, "skipped_unavailable");
        assert.equal(attempted.deleted_count, 0);
        assert.deepEqual(await inventory(), before);
      });
    }

    it("a scan ID from another workspace cannot authorize destructive cleanup", async () => {
      await importScan(await scan());
      keys = [];
      const empty = await scan();
      const other = crypto.randomUUID();
      await pool.query(
        "INSERT INTO workspaces(id,name,created_by) VALUES($1,'Other isolated workspace',$2)",
        [other, userId],
      );
      assert.deepEqual(
        (
          await cleanupObsoleteTokens({
            workspaceId: other,
            actorUserId: userId,
            cleanup: {
              enabled: true,
              provider: "vault",
              scanId: empty.scan_id,
            },
          })
        ).deleted,
        [],
      );
      assert.equal((await inventory()).length, 2);
      assert.equal(
        (await importScan(empty, { cleanup: true })).deleted_count,
        2,
      );
    });

    async function createSyncConfig() {
      await pool.query(
        "UPDATE auto_sync_feature_state SET multi_config_enabled=TRUE WHERE id=TRUE",
      );
      const config = (
        await pool.query(
          `INSERT INTO auto_sync_configs(workspace_id,provider,credentials_encrypted,connection_key,created_by,next_sync_at)
      VALUES($1,'vault','synthetic-fixture','Vault cleanup run',$2,NOW()) RETURNING id`,
          [workspaceId, userId],
        )
      ).rows[0];
      return config;
    }

    it("keeps operator contacts and version dates during scheduled reimports", async () => {
      keys = [publicPath];
      const config = await createSyncConfig();
      const include = {
        kv: false,
        pki: false,
        kvMetadata: {
          mode: "rotation",
          rules: [{ prefix: "secret/bundles", months: 3, dateSource: "updated_time" }],
        },
      };
      async function sync() {
        const run = await claim(config.id);
        const preview = await scan("", run, workspaceId, include);
        await importScan(preview, { run });
        await finish(run);
      }
      await sync();
      await pool.query("UPDATE tokens SET contacts='on call' WHERE workspace_id=$1", [workspaceId]);
      updatedTime = "2025-03-01T00:00:00Z";
      await sync();
      const { rows } = await pool.query(
        "SELECT contacts, expiration::text FROM tokens WHERE workspace_id=$1", [workspaceId],
      );
      assert.deepEqual(rows, [{ contacts: "on call", expiration: "2025-05-01" }]);
    });

    it("fenced auto-sync retains associations for excluded scopes and cleans up only a complete public scope", async () => {
      const config = await createSyncConfig();
      let run = await claim(config.id);
      const original = await scan("", run);
      await importScan(original, { run });
      assert.equal((await inventory()).length, 2);
      await finish(run);
      run = await claim(config.id);
      const excluded = await scan(protectedPath, run);
      const result = await importScan(excluded, { cleanup: true, run });
      console.log(
        JSON.stringify({
          scenario: "fenced auto-sync protected-prefix cleanup",
          scanComplete: result.scan_complete,
          cleanupComplete: result.cleanup_complete,
          deleted: result.deleted_count,
          remaining: (await inventory()).length,
        }),
      );
      assert.equal(result.scan_complete, false);
      assert.equal(result.cleanup_complete, false);
      assert.equal(result.deleted_count, 0);
      assert.equal(result.detached_count, 0);
      assert.equal((await inventory()).length, 2);
      await finish(run);
      run = await claim(config.id);
      keys = [];
      const empty = await scan("", run);
      const removed = await importScan(empty, { cleanup: true, run });
      assert.equal(removed.scan_complete, true);
      assert.equal(removed.cleanup_complete, true);
      assert.equal(removed.deleted_count, 2);
      assert.equal((await inventory()).length, 0);
      await finish(run);
      // A finished run cannot replay a previously valid scan/import context.
      const replay = await request(app)
        .post("/api/v1/integrations/vault/import")
        .set("Authorization", "Bearer vault-cleanup-test-worker")
        .send({
          workspace_id: workspaceId,
          items: [],
          scan_id: empty.scan_id,
          auto_sync_run: runs.runContext(run),
        });
      assert.equal(replay.status, 409);
      assert.equal(replay.body.code, "AUTO_SYNC_RUN_STALE");
    });
  },
);
