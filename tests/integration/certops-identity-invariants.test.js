"use strict";

// Real PostgreSQL tests. This suite owns a uniquely named disposable database;
// no mocks or timing guesses are used for the transaction/trigger assertions.
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { fork } = require("node:child_process");
const path = require("node:path");
const { Pool, Client } = require("pg");
const {
  migrations,
  applyMigrationSql,
} = require("../../apps/api/migrations/migrate");
const {
  listCertificateIdentities,
  retireCertificateIdentity,
  restoreCertificateIdentity,
  stopManagingSource,
  readdManagingSource,
  replaceManagingSource,
} = require("../../apps/api/services/certops/certificateIdentity");
const {
  countActiveManagedCertificatesWithClient,
  countQuotaConsumingNewFingerprints,
  upsertManagedCertificateByMonitorSource,
  ensureManagedCertificateToken,
  listManagedCertificates,
} = require("../../apps/api/services/certops/inventory");
const { _test: discovery } = require("../../apps/api/services/certops/agentObservations");

const A = "a".repeat(64),
  B = "b".repeat(64),
  C = "c".repeat(64);
const dbConfig = {
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || "tokentimer",
  password: process.env.DB_PASSWORD || "password",
};
const dbName = `certops_identity_${process.pid}_${Date.now()}`;
const time = (seconds = 0) => new Date(Date.now() - 60000 + seconds * 1000);

describe("CertOps identity invariants on PostgreSQL", function () {
  this.timeout(90000);
  let db, userId, worker;
  const fixture = {};
  async function workspace(limit = null) {
    return (
      await db.query(
        `INSERT INTO workspaces(id, name, plan, created_by, certops_managed_identity_limit)
      VALUES(gen_random_uuid(), 'Identity test', 'oss', $1, $2) RETURNING id`,
        [userId, limit],
      )
    ).rows[0].id;
  }
  async function source(
    ws,
    fp,
    {
      name = "certificate",
      source = "agent_filesystem",
      sourceRef = randomUUID(),
      tokenId = null,
      observedAt = time(),
      status = "discovered",
      notAfter = "2027-01-01",
    } = {},
  ) {
    return (
      await db.query(
        `INSERT INTO managed_certificates(workspace_id, source, source_ref, fingerprint_sha256,
      name, common_name, token_id, identity_observed_at, status, not_after)
      VALUES($1,$2,$3,$4,$5,$5,$6,$7,$8,$9) RETURNING *`,
        [
          ws,
          source,
          sourceRef,
          fp,
          name,
          tokenId,
          observedAt,
          status,
          notAfter,
        ],
      )
    ).rows[0];
  }
  async function period(mc) {
    return (
      await db.query(
        "SELECT * FROM certops_management_periods WHERE managed_certificate_id=$1 ORDER BY started_at DESC,id DESC LIMIT 1",
        [mc.id],
      )
    ).rows[0];
  }
  async function identity(ws, fp) {
    return (
      await db.query(
        "SELECT * FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2",
        [ws, fp],
      )
    ).rows[0];
  }
  async function readdObservedSource(ws, mc) {
    const old = await period(mc);
    assert(old.ended_at, "observation alone must leave management stopped");
    await readdManagingSource({ workspaceId: ws, managedCertificateId: mc.id,
      renewalProfileId: null, automationEnabled: false, client: db });
    assert.notEqual((await period(mc)).id, old.id, "re-add creates fresh admitted history");
  }
  async function endpoint(ws) {
    return (
      await db.query(
        `INSERT INTO domain_monitors(workspace_id,created_by,url) VALUES($1,$2,$3) RETURNING *`,
        [ws, userId, `https://${randomUUID()}.example.test`],
      )
    ).rows[0];
  }
  async function token(ws) {
    return (
      await db.query(
        `INSERT INTO tokens(workspace_id,user_id,name,type,expiration)
      VALUES($1,$2,'Identity token','ssl_cert','2027-01-01') RETURNING id`,
        [ws, userId],
      )
    ).rows[0].id;
  }
  async function job(ws, mc, status = "pending", operation = "renew") {
    return (
      await db.query(
        `INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status)
      VALUES($1,'managed_certificate',$2,$3,$4) RETURNING *`,
        [ws, mc.id, operation, status],
      )
    ).rows[0];
  }
  async function observation(ws, mc, fp, observedAt, options = {}) {
    const targetId =
      options.targetId ||
      (
        await db.query(
          `INSERT INTO certificate_targets(workspace_id,name,target_type)
      VALUES($1,'Observed host','host') RETURNING id`,
          [ws],
        )
      ).rows[0].id;
    return (
      await db.query(
        `INSERT INTO certificate_instances(workspace_id,managed_certificate_id,source,source_ref,
      target_id,domain_monitor_id,observed_fingerprint_sha256,observed_at,location_kind,deployment_reference)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
        [
          ws,
          mc.id,
          options.source || "agent_filesystem",
          options.sourceRef || mc.source_ref,
          targetId,
          options.domainMonitorId || null,
          fp,
          observedAt,
          options.locationKind || "filesystem",
          options.locationRef || "file:///cert.pem",
        ],
      )
    ).rows[0];
  }
  async function blockedBy(client, blocker) {
    const pid = (await client.query("SELECT pg_backend_pid() pid")).rows[0].pid;
    const blockerPid = (await blocker.query("SELECT pg_backend_pid() pid"))
      .rows[0].pid;
    return { pid, blockerPid };
  }
  async function waitForBlock(pids) {
    for (let n = 0; n < 500; n++) {
      const r = await db.query(
        "SELECT $2::int = ANY(pg_blocking_pids($1::int)) blocked",
        [pids.pid, pids.blockerPid],
      );
      if (r.rows[0].blocked) return;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.fail("Expected PostgreSQL lock dependency did not occur");
  }
  async function clients(fn) {
    const one = await db.connect(),
      two = await db.connect();
    try {
      await fn(one, two);
    } finally {
      await one.query("ROLLBACK");
      await two.query("ROLLBACK");
      one.release();
      two.release();
    }
  }
  before(async () => {
    const admin = new Client({
      ...dbConfig,
      database: process.env.DB_NAME || "tokentimer",
    });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${dbName}`);
    await admin.end();
    db = new Pool({ ...dbConfig, database: dbName, max: 8 });
    for (const migration of migrations.filter((m) => m.version <= 61))
      await db.query(migration.sql);
    userId = (
      await db.query(`INSERT INTO users(email,email_original,display_name,password_hash,auth_method)
      VALUES('identity@example.test','identity@example.test','Identity Test','x','local') RETURNING id`)
    ).rows[0].id;
    fixture.ws = (
      await db.query(
        `INSERT INTO workspaces(id,name,plan,created_by)
      VALUES(gen_random_uuid(),'Pre-v62','oss',$1) RETURNING id`,
        [userId],
      )
    ).rows[0].id;
    fixture.rotated = (
      await db.query(
        `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,
      status,common_name,created_at,updated_at) VALUES($1,'endpoint_monitor',$2,$3,'revoked','Current B',NOW()-INTERVAL '2 days',NOW()-INTERVAL '1 day') RETURNING *`,
        [fixture.ws, randomUUID(), B],
      )
    ).rows[0];
    await db.query(
      `INSERT INTO audit_events(action,workspace_id,metadata) VALUES('CERTOPS_CERTIFICATE_RETIRED',$1,$2::jsonb)`,
      [
        fixture.ws,
        JSON.stringify({
          managedCertificateId: fixture.rotated.id,
          fingerprintSha256: A,
          status: "revoked",
          reason: "Retired A",
        }),
      ],
    );
    fixture.target = (
      await db.query(
        `INSERT INTO certificate_targets(workspace_id,name,target_type)
      VALUES($1,'Historic host','host') RETURNING id`,
        [fixture.ws],
      )
    ).rows[0].id;
    await db.query(
      `INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,source,observed_fingerprint_sha256,observed_at)
      VALUES($1,$2,$3,'endpoint_monitor',$4,NOW()-INTERVAL '2 days')`,
      [fixture.ws, fixture.rotated.id, fixture.target, A],
    );
    fixture.job = (
      await db.query(
        `INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,created_at)
      VALUES($1,'managed_certificate',$2,'renew',NOW()-INTERVAL '1 day') RETURNING id`,
        [fixture.ws, fixture.rotated.id],
      )
    ).rows[0];
    fixture.whitespace = (
      await db.query(
        `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,common_name)
      VALUES($1,'agent_filesystem','whitespace',$2,'Canonical name') RETURNING *`,
        [fixture.ws, ` ${C.toUpperCase().match(/../g).join(":")} `],
      )
    ).rows[0];
    fixture.orphan = (
      await db.query(
        `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,public_metadata)
      VALUES($1,'domain_checker','orphan.example.test',$2,$3::jsonb) RETURNING *`,
        [fixture.ws, A, JSON.stringify({ domainMonitorId: randomUUID() })],
      )
    ).rows[0];
    fixture.ambiguous = (
      await db.query(
        `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,status)
      VALUES($1,'agent_filesystem','ambiguous',$2,'decommissioned') RETURNING *`,
        [fixture.ws, "d".repeat(64)],
      )
    ).rows[0];
    fixture.erasedAuditMetadata = {
      fingerprintSha256: "f5".repeat(32),
      status: "revoked",
      reason: "Erased workspace audit",
    };
    fixture.erasedAudit = (
      await db.query(
        "INSERT INTO audit_events(action, metadata) VALUES('CERTOPS_CERTIFICATE_RETIRED',$1::jsonb) RETURNING id",
        [JSON.stringify(fixture.erasedAuditMetadata)],
      )
    ).rows[0].id;
    for (const migration of migrations.filter((m) => m.version >= 62)) {
      const c = await db.connect();
      await c.query("BEGIN");
      try {
        if (migration.version === 72) {
          fixture.auditBefore = (await c.query(`INSERT INTO audit_events(action,workspace_id,metadata,occurred_at)
            SELECT action,$1,'{"enrollmentId":"historic-enrollment","requestId":0}'::jsonb,'2026-10-01T12:00:00Z'
            FROM unnest(ARRAY['certops.issuer.created','certops.issuer.preflight_dispatched','certops.issuer.key_confirmed',
              'certops.enrollment.created','certops.enrollment.reconcile_proposed','certops.enrollment.cancelled',
              'certops.enrollment.abandoned','certops.agent_log.rejected']) action RETURNING *`, [fixture.ws])).rows;
        }
        if (migration.version === 73) {
          fixture.legacyAlertToken = (await c.query("INSERT INTO tokens(workspace_id,user_id,name,type,expiration) VALUES($1,$2,'Historical alert token','ssl_cert','2027-01-01') RETURNING id", [fixture.ws,userId])).rows[0].id;
          fixture.pendingAlertBeforeContext = (await c.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,0,CURRENT_DATE,'[\"email\"]','pending') RETURNING id", [userId,fixture.legacyAlertToken,`cert_renewal_failed:${fixture.job.id}`])).rows[0].id;
          fixture.sentAlertBeforeContext = (await c.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,0,CURRENT_DATE,'[\"email\"]','sent') RETURNING id", [userId,fixture.legacyAlertToken,`cert_renewal_failed:${fixture.job.id}:sent-history`])).rows[0].id;
          fixture.receiptBeforeContext = (await c.query("INSERT INTO alert_delivery_log(alert_queue_id,user_id,token_id,workspace_id,channel,status,metadata) VALUES($1,$2,$3,$4,'email','success','{\"historicalReceipt\":true}') RETURNING *", [fixture.sentAlertBeforeContext,userId,fixture.legacyAlertToken,fixture.ws])).rows[0];
        }
        if (migration.version === 62) {
          await assert.rejects(c.query(migration.sql), { code: "23502" });
          await c.query("ROLLBACK");
          await c.query("BEGIN");
        }
        await applyMigrationSql(c, migration);
        await c.query("COMMIT");
        if (migration.postCommitSql) await c.query(migration.postCommitSql);
      } catch (e) {
        await c.query("ROLLBACK");
        throw e;
      } finally {
        c.release();
      }
    }
    worker = await import("../../apps/worker/src/endpoint-check-worker.js");
  });
  after(async () => {
    if (db) await db.end();
    const admin = new Client({
      ...dbConfig,
      database: process.env.DB_NAME || "tokentimer",
    });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${dbName}`);
    await admin.end();
  });
  async function trackingAdoptionFixture() {
    const ws = await workspace();
    const mc = await source(ws, A, { name: "adoption.example.test" });
    const initial = (await db.query("SELECT id FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL", [ws, mc.id])).rows[0];
    assert.ok(initial);
    await stopManagingSource({ workspaceId: ws, periodId: initial.id, client: db });
    const tracking = await readdManagingSource({ workspaceId: ws, managedCertificateId: mc.id, renewalProfileId: null, automationEnabled: false, client: db });
    await db.query("UPDATE managed_certificates SET subject_alt_names=$2 WHERE id=$1", [mc.id, ["adoption.example.test"]]);
    const claim = randomUUID(), outboxClaim = randomUUID();
    const payload = { target: { type: "domain", reference: "adoption.example.test" }, sans: ["adoption.example.test"], certPath: "/tmp/adoption.pem", commandRef: "certbot", caEndpoint: "https://ca.example.test/directory", acmeKind: "certbot", dnsProvider: "example", dnsZone: "example.test" };
    const finished = (await db.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,claim_id,payload) VALUES($1,'managed_certificate',$2,'renew','succeeded',$3,$4::jsonb) RETURNING id", [ws, mc.id, claim, JSON.stringify(payload)])).rows[0];
    await db.query("INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata) VALUES($1,$2,'validation.passed',$3,$4::jsonb)", [ws, finished.id, claim, JSON.stringify({ step: "verify" })]);
    const intentPayload = { jobId: finished.id, certificateId: mc.id };
    const intent = (await db.query("INSERT INTO certops_outbox(workspace_id,event_type,dedupe_key,payload,claim_id) VALUES($1,'profile_derivation_requested',$2,$3::jsonb,$4) RETURNING *", [ws, finished.id, JSON.stringify(intentPayload), outboxClaim])).rows[0];
    const certopsWorker = await import("../../apps/worker/src/certops-worker.js");
    const run = () => certopsWorker.handleProfileDerivationIntent({ dbPool: db, row: intent, claimId: outboxClaim, payload: intentPayload });
    return { ws, mc, tracking, intent, run };
  }

  async function assertTrackingAdoption(f) {
    const saved = (await db.query("SELECT mc.profile_id, p.id AS period_id, p.automation_enabled, p.renewal_profile_id FROM managed_certificates mc JOIN certops_management_periods p ON p.workspace_id=mc.workspace_id AND p.managed_certificate_id=mc.id AND p.ended_at IS NULL WHERE mc.workspace_id=$1 AND mc.id=$2", [f.ws, f.mc.id])).rows[0];
    assert.ok(saved.profile_id);
    assert.equal(saved.period_id, f.tracking.periodId);
    assert.equal(saved.automation_enabled, false);
    assert.equal(saved.renewal_profile_id, null);
  }

  it("preserves tracking mode when the outbox links an adopted renewal profile", async () => {
    const f = await trackingAdoptionFixture();
    assert.equal((await f.run()).terminalStatus, "succeeded");
    await assertTrackingAdoption(f);
  });

  for (const locked of ["certificate", "period"]) {
    it(`defers a contended ${locked} lock without changing tracking mode`, async () => {
      const f = await trackingAdoptionFixture();
      const blocker = await db.connect();
      try {
        await blocker.query("BEGIN");
        if (locked === "certificate") await blocker.query("SELECT id FROM managed_certificates WHERE id=$1 FOR UPDATE", [f.mc.id]);
        else await blocker.query("SELECT id FROM certops_management_periods WHERE id=$1 FOR UPDATE", [f.tracking.periodId]);
        const outcome = await f.run();
        assert.equal(outcome.deferred, true);
        assert.equal(outcome.reason, "management_lock_busy");
        assert.equal((await db.query("SELECT status FROM certops_outbox WHERE id=$1", [f.intent.id])).rows[0].status, "pending");
        assert.equal((await db.query("SELECT profile_id FROM managed_certificates WHERE id=$1", [f.mc.id])).rows[0].profile_id, null);
      } finally {
        await blocker.query("ROLLBACK");
        blocker.release();
      }
      assert.equal((await f.run()).terminalStatus, "succeeded");
      await assertTrackingAdoption(f);
    });
  }

  it("defers to a concurrent replace-management choice", async () => {
    const f = await trackingAdoptionFixture();
    const selected = (await db.query("INSERT INTO certificate_profiles(workspace_id,name) VALUES($1,$2) RETURNING id", [f.ws, "Explicit replacement"])).rows[0].id;
    const blocker = await db.connect();
    let replacement;
    try {
      await blocker.query("BEGIN");
      await blocker.query("SELECT id FROM certops_management_periods WHERE id=$1 FOR UPDATE", [f.tracking.periodId]);
      const outcome = await f.run();
      assert.equal(outcome.deferred, true);
      assert.equal(outcome.reason, "management_lock_busy");
      replacement = await replaceManagingSource({ workspaceId: f.ws, managedCertificateId: f.mc.id, periodId: f.tracking.periodId, renewalProfileId: selected, automationEnabled: true, client: blocker });
      await blocker.query("COMMIT");
    } finally {
      await blocker.query("ROLLBACK");
      blocker.release();
    }
    const retry = await f.run();
    assert.equal(retry.terminalStatus, "skipped");
    assert.equal(retry.reason, "already_linked");
    const current = (await db.query("SELECT mc.profile_id,p.id,p.automation_enabled,p.renewal_profile_id FROM managed_certificates mc JOIN certops_management_periods p ON p.workspace_id=mc.workspace_id AND p.managed_certificate_id=mc.id AND p.ended_at IS NULL WHERE mc.id=$1", [f.mc.id])).rows[0];
    assert.equal(current.id, replacement.readded.periodId);
    assert.equal(current.profile_id, selected);
    assert.equal(current.renewal_profile_id, selected);
    assert.equal(current.automation_enabled, true);
  });

  it("normalizes legacy audit reads without changing immutable metadata or timestamps", async () => {
    const { auditActionSql } = require("../../apps/api/services/audit");
    const ids = fixture.auditBefore.map(row => row.id);
    const after = (await db.query(`SELECT ae.*, ${auditActionSql("ae.action")} AS action FROM audit_events ae WHERE id=ANY($1::bigint[]) ORDER BY id`, [ids])).rows;
    for (const row of fixture.auditBefore) {
      const normalized = after.find(item => item.id === row.id);
      assert.deepEqual(normalized, { ...row, action: row.action.toUpperCase().replaceAll('.', '_') });
    }
    assert.deepEqual((await db.query("SELECT * FROM audit_events WHERE id=ANY($1::bigint[]) ORDER BY id", [ids])).rows, fixture.auditBefore);
    for (const row of after) {
      const filtered = await db.query(`SELECT id FROM audit_events ae WHERE workspace_id=$1 AND ${auditActionSql("ae.action")}=$2`, [fixture.ws,row.action]);
      assert.equal(filtered.rows[0].id, row.id);
    }
  });

  it("returns real AD CS metadata in every audit feed and JSON/CSV export", async () => {
    const { fork } = require("node:child_process");
    const path = require("node:path");
    const request = require("supertest");
    const {
      createIssuer,
      confirmIssuerKey,
      createEnrollment,
      abandonEnrollment,
    } = require("../../apps/api/services/certops/certificateEnrollments");
    const ws = await workspace();
    await db.query(
      `INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'admin')
      ON CONFLICT(workspace_id,user_id) DO UPDATE SET role='admin'`,
      [ws, userId],
    );
    const outsider = (
      await db.query(
        `INSERT INTO users(email,email_original,display_name,password_hash,auth_method)
      VALUES($1::text,$1::text,'Outside audit','unused','local') RETURNING id`,
        [`audit-outsider-${randomUUID()}@example.test`],
      )
    ).rows[0].id;
    const issuer = await createIssuer({
      client: db,
      workspaceId: ws,
      kind: "adcs",
      name: "Audit CA",
      actorUserId: userId,
    });
    await db.query(
      `UPDATE certificate_issuers SET last_preflight=$2::jsonb WHERE id=$1`,
      [
        issuer.id,
        JSON.stringify({
          caConfig: "ca.example.test\\Audit CA",
          template: "WebServer",
          templateCheck: { verdict: "safe" },
          caCheck: { verdict: "safe" },
          caCertificates: [{ keySha256: A }],
        }),
      ],
    );
    await confirmIssuerKey({
      client: db,
      workspaceId: ws,
      issuerId: issuer.id,
      caKeySha256: A,
      actorUserId: userId,
    });
    const mc = await source(ws, A);
    await db.query(
      "UPDATE managed_certificates SET key_mode='agent-local' WHERE id=$1",
      [mc.id],
    );
    const agent = (
      await db.query(
        `INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
      VALUES($1,$2,'Audit agent','0.1.0','1.0.0','ttagent_1234567812345678',$3,'active') RETURNING id`,
        [ws, randomUUID(), B],
      )
    ).rows[0].id;
    const enrollment = await createEnrollment({
      client: db,
      workspaceId: ws,
      issuerId: issuer.id,
      certificateId: mc.id,
      agentId: agent,
      target: {
        type: "windows-iis",
        reference: "iis-01/webhosting",
        store: "WebHosting",
        binding: { site: "Shop", port: 443, sniHost: "app.example.test" },
      },
      authorizedDnsNames: ["app.example.test"],
      keyAlgorithm: "rsa",
      keySize: 2048,
      actorUserId: userId,
      mode: "dry_run",
      env: { CERTOPS_ENABLED: "true" },
    });
    await db.query(
      "UPDATE certificate_enrollments SET state='submission_uncertain' WHERE id=$1",
      [enrollment.enrollmentId],
    );
    await abandonEnrollment({
      client: db,
      workspaceId: ws,
      enrollmentId: enrollment.enrollmentId,
      actorUserId: userId,
    });
    const expected = [
      ["CERTOPS_ISSUER_CREATED", { issuerId: issuer.id, issuerName: "Audit CA", kind: "adcs" }],
      [
        "CERTOPS_ISSUER_KEY_CONFIRMED",
        { issuerId: issuer.id, issuerName: "Audit CA", version: 1, caKeySha256: A,
          caConfig: "ca.example.test\\Audit CA", template: "WebServer" },
      ],
      [
        "CERTOPS_ENROLLMENT_CREATED",
        {
          enrollmentId: enrollment.enrollmentId,
          issuerId: issuer.id,
          jobId: enrollment.jobId,
        },
      ],
      [
        "CERTOPS_ENROLLMENT_ABANDONED",
        { enrollmentId: enrollment.enrollmentId },
      ],
    ];
    for (const [action, metadata] of expected) {
      const stored = (
        await db.query(
          "SELECT metadata FROM audit_events WHERE workspace_id=$1 AND action=$2",
          [ws, action],
        )
      ).rows;
      assert.equal(stored.length, 1, action);
      assert.deepEqual(stored[0].metadata, metadata, action);
    }
    const child = fork(
      path.join(__dirname, "helpers/audit-http-server.js"),
      [],
      {
        stdio: ["ignore", "ignore", "pipe", "ipc"],
        env: {
          ...process.env,
          NODE_ENV: "test",
          DB_NAME: dbName,
          TT_AUDIT_TEST_ACTORS: JSON.stringify({
            owner: { id: userId, is_admin: false, auth_method: "local" },
            outsider: { id: outsider, is_admin: false, auth_method: "local" },
          }),
        },
      },
    );
    let childError = "";
    child.stderr.on("data", (data) => {
      childError += data.toString();
    });
    try {
      const port = await new Promise((resolve, reject) => {
        const timeout = setTimeout(
          () =>
            reject(new Error("Audit fixture startup timed out: " + childError)),
          15000,
        );
        child.once("message", (message) => {
          clearTimeout(timeout);
          resolve(message.port);
        });
        child.once("exit", (code) => {
          clearTimeout(timeout);
          reject(new Error("Audit fixture exited " + code + ": " + childError));
        });
      });
      const api = request(`http://127.0.0.1:${port}`);
      for (const [action, metadata] of expected) {
        for (const [url, query, wrapped] of [
          ["/api/audit-events", { action }, false],
          ["/api/audit-events", { scope: "organization", action }, false],
          [`/api/v1/workspaces/${ws}/audit-events`, { action }, false],
          ["/api/v1/audit", { workspace_id: ws, event_type: action }, true],
        ]) {
          const response = await api.get(url).query(query).expect(200);
          const items = wrapped ? response.body.items : response.body;
          assert.equal(items.length, 1, url + " " + action);
          assert.equal(items[0].action, action);
          assert.deepEqual(items[0].metadata, metadata, url + " " + action);
        }
        for (const scope of ["user", "workspace", "organization"]) {
          const query = { scope, workspace_id: ws, action };
          const json = await api
            .get("/api/account/export-audit")
            .query({ ...query, format: "json" })
            .expect(200);
          assert.equal(json.body.events.length, 1);
          assert.deepEqual(json.body.events[0].metadata, metadata);
          const csv = await api
            .get("/api/account/export-audit")
            .query({ ...query, format: "csv" })
            .expect(200);
          const [header, auditRow] = csv.text.split("\n");
          assert(header.endsWith(",metadata,actor_user_id,subject_user_id"));
          assert(auditRow.includes(action));
          const columns = auditRow.match(/,"((?:[^"]|"")*)","(\d+)","(\d+)"$/);
          assert(columns, "CSV must retain quoted metadata and both user IDs");
          assert.deepEqual(JSON.parse(columns[1].replaceAll('""', '"')), metadata);
          assert.equal(columns[2], String(userId), "CSV actor ID");
          assert.equal(columns[3], String(userId), "CSV subject ID");
        }
      }
      // Historical dotted actions remain immutable, but their public action,
      // filtering and metadata must behave exactly like newly emitted events.
      for (const [legacy, canonical] of [
        ["certops.issuer.key_confirmed", "CERTOPS_ISSUER_KEY_CONFIRMED"],
        ["certops.enrollment.created", "CERTOPS_ENROLLMENT_CREATED"],
        ["certops.enrollment.abandoned", "CERTOPS_ENROLLMENT_ABANDONED"],
      ]) {
        const metadata = expected.find(([action]) => action === canonical)[1];
        const id = (
          await db.query(
            `INSERT INTO audit_events(actor_user_id,subject_user_id,workspace_id,action,metadata)
          VALUES($1,$1,$2,$3,$4::jsonb) RETURNING id`,
            [userId, ws, legacy, JSON.stringify(metadata)],
          )
        ).rows[0].id;
        for (const action of [legacy, canonical]) {
          const feed = await api
            .get(`/api/v1/workspaces/${ws}/audit-events`)
            .query({ action })
            .expect(200);
          assert.equal(feed.body.length, 2);
          for (const event of feed.body) {
            assert.equal(event.action, canonical);
            assert.deepEqual(event.metadata, metadata);
          }
          const exported = await api
            .get("/api/account/export-audit")
            .query({
              scope: "workspace",
              workspace_id: ws,
              action,
              format: "json",
            })
            .expect(200);
          assert.equal(exported.body.events.length, 2);
          for (const event of exported.body.events) {
            assert.equal(event.action, canonical);
            assert.deepEqual(event.metadata, metadata);
          }
        }
        const search = await api
          .get(`/api/v1/workspaces/${ws}/audit-events`)
          .query({ query: canonical })
          .expect(200);
        assert.equal(search.body.length, 2);
        assert.equal(
          (await db.query("SELECT action FROM audit_events WHERE id=$1", [id]))
            .rows[0].action,
          legacy,
        );
      }
      const machineMetadata = {
        jobId: enrollment.jobId,
        claimId: randomUUID(),
        code: "CERTOPS_AGENT_LOG_PRIVATE_MATERIAL",
      };
      await require("../../apps/api/services/audit").writeAudit({
        client: db,
        workspaceId: ws,
        action: "certops.agent_log.rejected",
        metadata: machineMetadata,
      });
      for (const url of [
        `/api/v1/workspaces/${ws}/audit-events`,
        "/api/audit-events?scope=organization",
      ]) {
        const feed = await api
          .get(url)
          .query({ action: "CERTOPS_AGENT_LOG_REJECTED" })
          .expect(200);
        assert.equal(feed.body.length, 1);
        assert.deepEqual(feed.body[0].metadata, machineMetadata);
      }
      await api
        .get(`/api/v1/workspaces/${ws}/audit-events`)
        .set("X-Audit-Test-Actor", "outsider")
        .expect(403);
      await api
        .get("/api/account/export-audit")
        .query({ scope: "workspace", workspace_id: ws })
        .set("X-Audit-Test-Actor", "outsider")
        .expect(403);
    } finally {
      if (child.exitCode === null) {
        child.send("close");
        await new Promise((resolve) => child.once("exit", resolve));
      }
    }
  });

  it("upgrades representative pre-v62 history without guessing lifecycle or historical job identity", async () => {
    assert.equal((await identity(fixture.ws, A)).lifecycle_status, "revoked");
    assert.equal((await identity(fixture.ws, B)).lifecycle_status, "active");
    assert.equal((await identity(fixture.ws, C)).common_name, "Canonical name");
    assert((await period(fixture.orphan)).ended_at);
    assert((await period(fixture.rotated)).ended_at);
    assert.equal(
      (
        await db.query(
          "SELECT certificate_identity_id FROM certificate_jobs WHERE id=$1",
          [fixture.job.id],
        )
      ).rows[0].certificate_identity_id,
      null,
    );
    assert.equal(
      (await identity(fixture.ws, "d".repeat(64))).lifecycle_status,
      "active",
    );
    assert(
      (
        await db.query(
          "SELECT 1 FROM certops_identity_backfill_issues WHERE managed_certificate_id=$1",
          [fixture.ambiguous.id],
        )
      ).rowCount,
    );
    assert.equal(
      (
        await db.query(
          "SELECT current_identity_id FROM certops_management_periods WHERE managed_certificate_id=$1",
          [fixture.whitespace.id],
        )
      ).rows[0].current_identity_id,
      (await identity(fixture.ws, C)).id,
    );
  });
  it("v62 compatibility preserves erased-workspace audit metadata and rolls preparation back on failure", async () => {
    const readAudit = () =>
      db.query("SELECT workspace_id,metadata FROM audit_events WHERE id=$1", [
        fixture.erasedAudit,
      ]);
    assert.deepEqual((await readAudit()).rows[0], {
      workspace_id: null,
      metadata: fixture.erasedAuditMetadata,
    });
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certops_certificate_identities WHERE fingerprint_sha256=$1",
          [fixture.erasedAuditMetadata.fingerprintSha256],
        )
      ).rows[0].n,
      0,
    );
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await assert.rejects(
        applyMigrationSql(client, { version: 62, sql: "SELECT 1/0" }),
        { code: "22012" },
      );
      await client.query("ROLLBACK");
      assert.deepEqual(
        (await readAudit()).rows[0].metadata,
        fixture.erasedAuditMetadata,
      );
      assert.equal(
        (
          await client.query(
            "SELECT to_regclass('pg_temp.audit_events') AS shadow",
          )
        ).rows[0].shadow,
        null,
      );
      await assert.rejects(
        client.query(
          "UPDATE audit_events SET metadata='{}'::jsonb WHERE id=$1",
          [fixture.erasedAudit],
        ),
        /audit_events are immutable/,
      );
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  });
  it("raw v63 is idempotent with live records and immutable closed periods", async () => {
    const before = await db.query(
      "SELECT * FROM certops_management_periods ORDER BY id",
    );
    await db.query(migrations.find((m) => m.version === 63).sql);
    await db.query(migrations.find((m) => m.version === 64).sql);
    await db.query(migrations.find((m) => m.version === 65).sql);
    await db.query(migrations.find((m) => m.version === 73).postCommitSql);
    await db.query(migrations.find((m) => m.version === 139).sql);
    assert.deepEqual(
      (await db.query("SELECT * FROM certops_management_periods ORDER BY id"))
        .rows,
      before.rows,
    );
  });
  it("deduplicates normalized fingerprints concurrently within a workspace and isolates workspaces", async () => {
    const ws = await workspace(),
      other = await workspace();
    await Promise.all(
      Array.from({ length: 8 }, (_, n) =>
        source(ws, n % 2 ? A : ` ${A.toUpperCase().match(/../g).join(":")} `),
      ),
    );
    await source(other, A);
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certops_certificate_identities WHERE workspace_id=$1",
          [ws],
        )
      ).rows[0].n,
      1,
    );
    assert.notEqual((await identity(ws, A)).id, (await identity(other, A)).id);
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("endpoint deletion/recreation preserves identity, observations and separate source periods", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws);
    const first = await source(ws, A, {
      source: "endpoint_monitor",
      sourceRef: dm.id,
    });
    await observation(ws, first, A, time(), {
      source: "endpoint_monitor",
      domainMonitorId: dm.id,
    });
    const old = await period(first),
      pending = await job(ws, first);
    await db.query("DELETE FROM domain_monitors WHERE id=$1", [dm.id]);
    assert((await period(first)).ended_at);
    assert.equal(
      (
        await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [
          pending.id,
        ])
      ).rows[0].status,
      "cancelled",
    );
    const recreated = await endpoint(ws),
      second = await source(ws, A, {
        source: "endpoint_monitor",
        sourceRef: recreated.id,
      });
    const list = await listCertificateIdentities({
      workspaceId: ws,
      client: db,
    });
    assert.equal(list.items.length, 1);
    assert.equal(list.items[0].sourceCount, 2);
    assert.equal(list.items[0].activeSourceCount, 1);
    assert(
      list.items[0].sources.some(
        (s) => s.periodId === old.id && s.periodEndedAt,
      ),
    );
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certificate_instances WHERE managed_certificate_id=$1",
          [first.id],
        )
      ).rows[0].n,
      1,
    );
    assert.equal(
      (await period(second)).current_identity_id,
      (await identity(ws, A)).id,
    );
  });
  it("deletion closes a Domain Checker source reused by an endpoint", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      mc = await source(ws, A, { source: "domain_checker" });
    await observation(ws, mc, A, time(), {
      source: "domain_checker",
      domainMonitorId: dm.id,
    });
    await db.query("DELETE FROM domain_monitors WHERE id=$1", [dm.id]);
    assert.equal((await period(mc)).ended_reason, "endpoint_monitor_deleted");
  });
  for (const retirement of ["decommissioned", "revoked"]) {
    it("records the checker removal, " + retirement + " and same-certificate re-add sequence", async () => {
    const ws = await workspace();
    const first = await endpoint(ws);
    const ssl = {
      ssl_fingerprint: A,
      ssl_valid_to: new Date("2027-12-31"),
      ssl_subject: "CN=synthetic.example.test",
      ssl_issuer: "Synthetic issuer",
      ssl_serial: "01",
    };
    const priorEnabled = process.env.CERTOPS_ENABLED;
    process.env.CERTOPS_ENABLED = "true";
    const capture = async (monitor) => {
      const claim = randomUUID();
      await db.query("UPDATE domain_monitors SET check_claim_id=$2 WHERE id=$1", [monitor.id, claim]);
      const client = await db.connect();
      try { return await worker.persistEndpointCertificateResult(client, monitor, claim, ssl); }
      finally { client.release(); }
    };
    try {
      const initial = await capture(first);
      const managed = (await db.query("SELECT * FROM managed_certificates WHERE workspace_id=$1 AND source='endpoint_monitor' AND source_ref=$2", [ws, String(first.id)])).rows[0];
      assert.ok(managed, "first capture must create a managed certificate");
      await db.query("DELETE FROM domain_monitors WHERE id=$1", [first.id]);
      assert.ok((await period(managed)).ended_at);
      const certIdentity = await identity(ws, A);
      await retireCertificateIdentity({ workspaceId: ws, identityId: certIdentity.id,
        expectedFingerprintSha256: A, status: retirement, reason: "Synthetic test",
        acknowledgeUncertainty: true, actorUserId: userId, client: db });
      const second = (await db.query("INSERT INTO domain_monitors(workspace_id,created_by,url) VALUES($1,$2,$3) RETURNING *", [ws, userId, first.url])).rows[0];
      const readded = await capture(second);
      const rows = (await db.query("SELECT id,status,token_id FROM managed_certificates WHERE workspace_id=$1 AND fingerprint_sha256=$2 ORDER BY id", [ws, A])).rows;
      const assets = (await db.query("SELECT id,cert_lifecycle_status FROM tokens WHERE workspace_id=$1 ORDER BY id", [ws])).rows;
      assert.equal(readded.tokenId, initial.tokenId, "re-added checker must reuse the existing asset");
      assert.equal(assets.length, 1);
      assert.equal(rows.length, 1, "re-added checker must not create a duplicate managed certificate");
      assert.equal(rows[0].status, retirement);
      assert.equal(assets[0].cert_lifecycle_status, retirement);
      assert.ok((await period(managed)).ended_at, "observation must not reopen management");
      await capture(second);
      assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM managed_certificates WHERE workspace_id=$1 AND fingerprint_sha256=$2", [ws, A])).rows[0].n, 1,
        "later observations must continue to reuse the record");
    } finally {
      if (priorEnabled === undefined) delete process.env.CERTOPS_ENABLED;
      else process.env.CERTOPS_ENABLED = priorEnabled;
    }
    });
  }
  it("restores a decommissioned identity atomically while preserving closed management", async () => {
    const ws = await workspace();
    const anotherWorkspace = await workspace();
    const linked = await token(ws);
    const first = await source(ws, A, { tokenId: linked });
    const second = await source(ws, A, { tokenId: linked });
    const unrelated = await source(ws, B);
    const original = await identity(ws, A);
    const pending = await job(ws, first);
    const args = { workspaceId: ws, identityId: original.id, expectedFingerprintSha256: A,
      reason: "Corrected decommission decision", actorUserId: userId, client: db };
    await retireCertificateIdentity({ ...args, status: "decommissioned", acknowledgeUncertainty: true });

    await assert.rejects(() => restoreCertificateIdentity({ ...args, expectedFingerprintSha256: B }),
      { code: "CERTOPS_IDENTITY_PRECONDITION_FAILED" });
    await assert.rejects(() => restoreCertificateIdentity({ ...args, workspaceId: anotherWorkspace }),
      { code: "CERTOPS_CERTIFICATE_NOT_FOUND" });
    await assert.rejects(() => db.query("UPDATE certops_certificate_identities SET lifecycle_status='active' WHERE id=$1", [original.id]),
      /restore|terminal/i);
    assert.equal((await identity(ws, A)).lifecycle_status, "decommissioned");

    await restoreCertificateIdentity(args);
    assert.equal((await identity(ws, A)).lifecycle_status, "active");
    assert.ok((await period(first)).ended_at);
    assert.ok((await period(second)).ended_at);
    const rows = await db.query("SELECT id,status FROM managed_certificates WHERE id=ANY($1::uuid[])", [[first.id, second.id, unrelated.id]]);
    const statuses = new Map(rows.rows.map(row => [row.id, row.status]));
    assert.equal(statuses.get(first.id), "discovered");
    assert.equal(statuses.get(second.id), "discovered");
    assert.equal(statuses.get(unrelated.id), "discovered");
    const asset = await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [linked]);
    assert.equal(asset.rows[0].cert_lifecycle_status, "active");
    const request = await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [pending.id]);
    assert.equal(request.rows[0].status, "cancelled");
    const audit = await db.query(`SELECT actor_user_id,metadata FROM audit_events
      WHERE workspace_id=$1 AND action='CERTOPS_CERTIFICATE_RESTORED'`, [ws]);
    assert.equal(audit.rows.length, 1);
    assert.equal(audit.rows[0].actor_user_id, userId);
    assert.equal(audit.rows[0].metadata.reason, args.reason);
  });

  it("refuses restoration of a revoked identity", async () => {
    const ws = await workspace();
    await source(ws, A);
    const original = await identity(ws, A);
    const args = { workspaceId: ws, identityId: original.id, expectedFingerprintSha256: A, reason: "Synthetic test",
      actorUserId: userId, client: db };
    await retireCertificateIdentity({ ...args, status: "revoked" });
    await assert.rejects(() => restoreCertificateIdentity(args), { code: "CERTOPS_LIFECYCLE_DOWNGRADE" });
    assert.equal((await identity(ws, A)).lifecycle_status, "revoked");
  });

  it("rolls back both the restore and audit with a caller-owned transaction", async () => {
    const ws = await workspace();
    await source(ws, A);
    const original = await identity(ws, A);
    const args = { workspaceId: ws, identityId: original.id, expectedFingerprintSha256: A,
      reason: "Synthetic transaction test", actorUserId: userId };
    await retireCertificateIdentity({ ...args, status: "decommissioned", acknowledgeUncertainty: true, client: db });
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await restoreCertificateIdentity({ ...args, client });
      await client.query("SET CONSTRAINTS certops_restore_audit_at_commit IMMEDIATE");
      const changed = await client.query("SELECT lifecycle_status FROM certops_certificate_identities WHERE id=$1", [original.id]);
      assert.equal(changed.rows[0].lifecycle_status, "active");
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
    assert.equal((await identity(ws, A)).lifecycle_status, "decommissioned");
    const audit = await db.query("SELECT id FROM audit_events WHERE workspace_id=$1 AND action='CERTOPS_CERTIFICATE_RESTORED'", [ws]);
    assert.equal(audit.rowCount, 0);
  });

  it("retired rediscovery remains retired; revoked A does not leak into rotated B", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      id = await identity(ws, A);
    await retireCertificateIdentity({
      workspaceId: ws,
      identityId: id.id,
      expectedFingerprintSha256: A,
      status: "revoked",
      reason: "Revoked test",
      client: db,
    });
    await upsertManagedCertificateByMonitorSource(
      db,
      { fingerprintSha256: A, notAfter: "2027-01-01" },
      {
        workspaceId: ws,
        source: mc.source,
        sourceRef: mc.source_ref,
        status: "active",
        observedAt: time(5),
      },
      0,
    );
    assert.equal((await identity(ws, A)).lifecycle_status, "revoked");
    await upsertManagedCertificateByMonitorSource(
      db,
      { fingerprintSha256: B, notAfter: "2027-01-01" },
      {
        workspaceId: ws,
        source: mc.source,
        sourceRef: mc.source_ref,
        status: "active",
        observedAt: time(10),
      },
      0,
    );
    assert.equal((await identity(ws, B)).lifecycle_status, "active");
    await readdObservedSource(ws, mc);
    assert.equal(
      (await period(mc)).current_identity_id,
      (await identity(ws, B)).id,
    );
    assert.equal(
      (
        await db.query("SELECT status FROM managed_certificates WHERE id=$1", [
          mc.id,
        ])
      ).rows[0].status,
      "discovered",
    );
  });
  it("late A observations update history without moving B's management association backwards", async () => {
    const ws = await workspace(),
      mc = await source(ws, A, { observedAt: time(0) });
    const observe = async (fp, seconds) => {
      await upsertManagedCertificateByMonitorSource(
        db,
        { fingerprintSha256: fp, notAfter: "2027-01-01", commonName: fp[0] },
        {
          workspaceId: ws,
          source: mc.source,
          sourceRef: mc.source_ref,
          observedAt: time(seconds),
        },
        0,
      );
      await observation(ws, mc, fp, time(seconds));
    };
    await observe(B, 20);
    await observe(A, 10);
    assert.equal(
      (await period(mc)).current_identity_id,
      (await identity(ws, B)).id,
    );
    const history = await db.query(
      "SELECT identity_id,superseded_at FROM certops_management_associations WHERE period_id=$1 ORDER BY associated_at",
      [(await period(mc)).id],
    );
    assert.equal(history.rows.length, 2);
    assert(history.rows[0].superseded_at);
    assert.equal(history.rows[1].identity_id, (await identity(ws, B)).id);
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certificate_instances WHERE managed_certificate_id=$1",
          [mc.id],
        )
      ).rows[0].n,
      2,
    );
  });
  it("retirement and rotation respect active fingerprints sharing one token", async () => {
    const ws = await workspace(),
      tid = await token(ws),
      first = await source(ws, A, { tokenId: tid });
    await source(ws, B, { tokenId: tid });
    await retireCertificateIdentity({
      workspaceId: ws,
      identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A,
      status: "revoked",
      reason: "A only",
      client: db,
    });
    assert.equal(
      (
        await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [
          tid,
        ])
      ).rows[0].cert_lifecycle_status,
      "active",
    );
    assert.equal((await identity(ws, B)).lifecycle_status, "active");
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1",
      [first.id, C],
    );
    assert.equal((await identity(ws, C)).lifecycle_status, "active");
    await readdObservedSource(ws, first);
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
  });
  it("database lifecycle rejects retired reactivation and revoked downgrade", async () => {
    const ws = await workspace();
    await source(ws, A);
    const id = await identity(ws, A);
    await db.query(
      "UPDATE certops_certificate_identities SET lifecycle_status='revoked' WHERE id=$1",
      [id.id],
    );
    for (const status of ["active", "decommissioned"])
      await assert.rejects(
        db.query(
          "UPDATE certops_certificate_identities SET lifecycle_status=$2 WHERE id=$1",
          [id.id, status],
        ),
        { code: "23514" },
      );
  });
  it("stop/re-add creates a new admitted period and old periods stay immutable", async () => {
    const ws = await workspace(1),
      mc = await source(ws, A),
      old = await period(mc);
    await stopManagingSource({ workspaceId: ws, periodId: old.id, client: db });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 0);
    await readdManagingSource({
      workspaceId: ws,
      managedCertificateId: mc.id,
      renewalProfileId: null,
      automationEnabled: false,
      client: db,
    });
    const replacement = await period(mc);
    assert.notEqual(replacement.id, old.id);
    const audits = (await db.query("SELECT action,metadata FROM audit_events WHERE workspace_id=$1 AND action IN ('CERTOPS_MANAGEMENT_STARTED','CERTOPS_MANAGEMENT_STOPPED')", [ws])).rows;
    const stopped = audits.find(row => row.action === 'CERTOPS_MANAGEMENT_STOPPED' && row.metadata.periodId === old.id);
    const started = audits.find(row => row.action === 'CERTOPS_MANAGEMENT_STARTED' && row.metadata.periodId === replacement.id);
    for (const row of [stopped, started]) {
      assert.equal(row.metadata.managedCertificateId, mc.id);
      assert.equal(row.metadata.commonName, mc.common_name);
      assert.equal(row.metadata.fingerprintSha256, A);
      assert.equal(typeof row.metadata.automationEnabled, 'boolean');
    }
    for (const assignment of [
      "ended_at=NULL",
      "ended_reason='rewritten'",
      "automation_enabled=TRUE",
    ]) {
      await assert.rejects(
        db.query(
          `UPDATE certops_management_periods SET ${assignment} WHERE id=$1`,
          [old.id],
        ),
        { code: "23514" },
      );
    }
  });
  it("replace-management refuses another certificate's period and leaves both sources managed", async () => {
    const ws = await workspace(),
      mcA = await source(ws, A),
      mcB = await source(ws, B),
      periodA = await period(mcA);
    await assert.rejects(
      replaceManagingSource({
        workspaceId: ws,
        periodId: periodA.id,
        managedCertificateId: mcB.id,
        renewalProfileId: null,
        automationEnabled: false,
        client: db,
      }),
      { code: "CERTOPS_MANAGEMENT_PERIOD_MISMATCH" },
    );
    assert.equal((await period(mcA)).id, periodA.id);
    assert.equal((await period(mcA)).ended_at, null);
    assert.equal((await period(mcB)).ended_at, null);
  });

  describe("replace-management names the open period when it refuses", () => {
    async function profile(ws, name) {
      return (
        await db.query(
          "INSERT INTO certificate_profiles(workspace_id,name) VALUES($1,$2) RETURNING id",
          [ws, name],
        )
      ).rows[0].id;
    }
    const replace = (ws, mc, periodId) =>
      replaceManagingSource({
        workspaceId: ws,
        periodId,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: false,
        client: db,
      });
    const refused = (promise) =>
      promise.then(
        () => assert.fail("expected refusal"),
        (error) => error,
      );

    it("(a) no open period and no periodId starts a new period", async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        old = await period(mc);
      await stopManagingSource({ workspaceId: ws, periodId: old.id, client: db });
      const result = await replace(ws, mc, null);
      assert.equal(result.stopped, null);
      assert.notEqual(result.readded.periodId, old.id);
      assert.equal((await period(mc)).ended_at, null);
    });

    it("(b) open period and no periodId: 409 code kept, body names the open period", async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        open = await period(mc),
        profileId = await profile(ws, "Edge IIS");
      await db.query(
        "UPDATE certops_management_periods SET renewal_profile_id=$2, automation_enabled=TRUE WHERE id=$1",
        [open.id, profileId],
      );
      await db.query(
        "UPDATE managed_certificates SET key_reference='vault://secret/path' WHERE id=$1",
        [mc.id],
      );
      const error = await refused(replace(ws, mc, null));
      assert.equal(error.code, "CERTOPS_MANAGEMENT_ALREADY_OPEN");
      assert.equal(error.details.reason, "period_id_required");
      assert.equal(error.details.currentPeriod.periodId, open.id);
      assert.equal(error.details.currentPeriod.managementMode, "automatic");
      assert.deepEqual(error.details.currentPeriod.renewalProfile, {
        id: profileId,
        name: "Edge IIS",
      });
      assert.ok(error.details.currentPeriod.startedAt);
      assert.match(error.message, /already managed/);
      assert.ok(error.message.includes(open.id));
      assert.ok(error.message.includes("Edge IIS"));
      assert.match(error.message, /periodId/);
      assert.ok(!JSON.stringify(error.details).includes("vault://"));
      assert.equal((await period(mc)).id, open.id);
      assert.equal((await period(mc)).ended_at, null);
    });

    it("(c) a stale periodId is refused with the current open period", async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        old = await period(mc);
      await stopManagingSource({ workspaceId: ws, periodId: old.id, client: db });
      const current = (
        await readdManagingSource({
          workspaceId: ws,
          managedCertificateId: mc.id,
          renewalProfileId: null,
          automationEnabled: false,
          client: db,
        })
      ).periodId;
      const error = await refused(replace(ws, mc, old.id));
      assert.equal(error.code, "CERTOPS_MANAGEMENT_ALREADY_OPEN");
      assert.equal(error.details.reason, "period_id_stale");
      assert.equal(error.details.currentPeriod.periodId, current);
      assert.equal(error.details.currentPeriod.managementMode, "tracking");
      assert.equal(error.details.currentPeriod.renewalProfile, null);
      assert.ok(error.message.includes(current));
      assert.equal((await period(mc)).id, current);
      assert.equal((await period(mc)).ended_at, null);
    });

    it("(c) another certificate's periodId is a mismatch that still names this certificate's period", async () => {
      const ws = await workspace(),
        mcA = await source(ws, A),
        mcB = await source(ws, B),
        periodA = await period(mcA),
        periodB = await period(mcB);
      const error = await refused(replace(ws, mcB, periodA.id));
      assert.equal(error.code, "CERTOPS_MANAGEMENT_PERIOD_MISMATCH");
      assert.equal(error.details.reason, "period_id_mismatch");
      assert.equal(error.details.currentPeriod.periodId, periodB.id);
      assert.ok(!error.message.includes(periodA.id));
      assert.equal((await period(mcA)).ended_at, null);
    });

    it("(c) an unknown periodId stays a not-found refusal without details", async () => {
      const ws = await workspace(),
        mc = await source(ws, A);
      const error = await refused(replace(ws, mc, randomUUID()));
      assert.equal(error.code, "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND");
      assert.equal(error.details, undefined);
    });

    it("(d) the correct open periodId ends it and starts the replacement", async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        open = await period(mc);
      const result = await replace(ws, mc, open.id);
      assert.equal(result.stopped.periodId, open.id);
      assert.notEqual(result.readded.periodId, open.id);
      assert.equal((await period(mc)).id, result.readded.periodId);
    });

    it("does not disclose another workspace's periods, even by id", async () => {
      const wsA = await workspace(),
        wsB = await workspace(),
        mcA = await source(wsA, A),
        mcB = await source(wsB, B),
        periodA = await period(mcA),
        periodB = await period(mcB);
      const foreignPeriod = await refused(replace(wsA, mcA, periodB.id));
      assert.equal(foreignPeriod.code, "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND");
      assert.equal(foreignPeriod.details, undefined);
      assert.ok(!foreignPeriod.message.includes(periodB.id));
      for (const periodId of [null, periodA.id, periodB.id]) {
        const foreignSource = await refused(replace(wsA, mcB, periodId));
        assert.ok(
          [
            "CERTOPS_CERTIFICATE_NOT_FOUND",
            "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND",
            "CERTOPS_MANAGEMENT_PERIOD_MISMATCH",
          ].includes(foreignSource.code),
          foreignSource.code,
        );
        assert.equal(foreignSource.details?.currentPeriod ?? null, null);
        assert.ok(!foreignSource.message.includes(periodB.id));
      }
      assert.equal((await period(mcB)).ended_at, null);
    });

    it("plain re-add of a managed certificate reports the open period too", async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        open = await period(mc);
      const error = await refused(
        readdManagingSource({
          workspaceId: ws,
          managedCertificateId: mc.id,
          renewalProfileId: null,
          automationEnabled: false,
          client: db,
        }),
      );
      assert.equal(error.code, "CERTOPS_MANAGEMENT_ALREADY_OPEN");
      assert.equal(error.details.reason, "already_managed");
      assert.equal(error.details.currentPeriod.periodId, open.id);
    });
  });

  it("replace-management rolls back the stop when the re-attach is refused", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      open = await period(mc);
    await assert.rejects(
      replaceManagingSource({
        workspaceId: ws,
        periodId: open.id,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: true,
        client: db,
      }),
      { code: "CERTOPS_MANAGEMENT_CONFIG_REQUIRED" },
    );
    assert.equal((await period(mc)).id, open.id);
    assert.equal((await period(mc)).ended_at, null);
  });

  it("a re-added provisional source reports its actual new management start time", async () => {
    const ws = await workspace(1),
      mc = await source(ws, null);
    await db.query(
      "UPDATE managed_certificates SET created_at=NOW()-INTERVAL '1 day' WHERE id=$1",
      [mc.id],
    );
    const old = await period(mc);
    await stopManagingSource({ workspaceId: ws, periodId: old.id, client: db });
    await readdManagingSource({
      workspaceId: ws,
      managedCertificateId: mc.id,
      renewalProfileId: null,
      automationEnabled: false,
      client: db,
    });
    const current = await period(mc);
    const record = (
      await listCertificateIdentities({ workspaceId: ws, client: db })
    ).items[0];
    assert.equal(record.identityId, null);
    assert.notEqual(current.id, old.id);
    assert.equal(record.sources[0].periodId, current.id);
    assert.equal(
      new Date(record.sources[0].startedAt).toISOString(),
      new Date(current.started_at).toISOString(),
    );
  });
  it("quota admission does not serialize lifecycle or unchanged source captures", async () => {
    const ws = await workspace(1),
      mc = await source(ws, A),
      id = await identity(ws, A);
    await clients(async (holder, writer) => {
      await holder.query("BEGIN");
      await holder.query(
        "SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))",
        [ws],
      );
      await writer.query("BEGIN");
      await writer.query("SET LOCAL statement_timeout = '1500ms'");
      await writer.query(
        "UPDATE managed_certificates SET updated_at=updated_at WHERE id=$1",
        [mc.id],
      );
      await upsertManagedCertificateByMonitorSource(
        writer,
        {
          fingerprintSha256: A,
          commonName: "unchanged",
          notAfter: "2027-01-01",
        },
        {
          workspaceId: ws,
          source: mc.source,
          sourceRef: mc.source_ref,
          observedAt: new Date(),
        },
        0,
      );
      const result = await retireCertificateIdentity({
        workspaceId: ws,
        identityId: id.id,
        expectedFingerprintSha256: A,
        status: "revoked",
        reason: "Scoped lifecycle lock",
        client: writer,
      });
      assert.equal(result.lifecycleStatus, "revoked");
      // Calling the compatibility helper must not reintroduce a quota lock.
      const {
        retireManagedCertificate,
      } = require("../../apps/api/services/certops/inventory");
      await retireManagedCertificate(writer, {
        workspaceId: ws,
        certificateId: mc.id,
        status: "revoked",
        reason: "Idempotent scoped retirement",
      });
      await writer.query("ROLLBACK");
      await writer.query("BEGIN");
      const pids = await blockedBy(writer, holder);
      const enrolled = writer.query(
        "INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256) VALUES($1,'agent_filesystem',$2,$3)",
        [ws, randomUUID(), A],
      );
      await waitForBlock(pids);
      await holder.query("COMMIT");
      await enrolled;
      await writer.query("COMMIT");
    });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("existing identity lifecycle row locks do not block source captures or observation foreign keys", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      id = await identity(ws, A),
      target = (
        await db.query(
          "INSERT INTO certificate_targets(workspace_id,name,target_type) VALUES($1,'Lock fixture','host') RETURNING id",
          [ws],
        )
      ).rows[0];
    await clients(async (lifecycle, capture) => {
      await lifecycle.query("BEGIN");
      await lifecycle.query(
        "SELECT id FROM certops_certificate_identities WHERE id=$1 FOR NO KEY UPDATE",
        [id.id],
      );
      await capture.query("BEGIN");
      await capture.query("SET LOCAL statement_timeout = '1500ms'");
      await capture.query(
        "UPDATE managed_certificates SET common_name='more metadata' WHERE id=$1",
        [mc.id],
      );
      await capture.query(
        "INSERT INTO certificate_instances(workspace_id,managed_certificate_id,source,source_ref,observed_fingerprint_sha256,observed_at,target_id) VALUES($1,$2,'endpoint_monitor',$3,$4,clock_timestamp(),$5)",
        [ws, mc.id, randomUUID(), A, target.id],
      );
      await capture.query("COMMIT");
      await lifecycle.query("COMMIT");
    });
  });
  for (const observationFirst of [true, false]) {
    it(`observation/decommission races derive the conflict when observation commits ${observationFirst ? "first" : "last"}`, async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        id = await identity(ws, A),
        monitor = await endpoint(ws),
        target = (
          await db.query(
            "INSERT INTO certificate_targets(workspace_id,name,target_type) VALUES($1,'Race fixture','host') RETURNING id",
            [ws],
          )
        ).rows[0];
      await clients(async (lifecycle, capture) => {
        await lifecycle.query("BEGIN");
        await capture.query("BEGIN");
        await lifecycle.query("SET LOCAL statement_timeout = '1500ms'");
        await capture.query("SET LOCAL statement_timeout = '1500ms'");
        await retireCertificateIdentity({
          workspaceId: ws,
          identityId: id.id,
          expectedFingerprintSha256: A,
          status: "decommissioned",
          reason: "No known service usage",
          acknowledgeUncertainty: true,
          client: lifecycle,
        });
        await capture.query(
          "INSERT INTO certificate_instances(workspace_id,managed_certificate_id,source,source_ref,domain_monitor_id,observed_fingerprint_sha256,observed_at,target_id) VALUES($1,$2,'endpoint_monitor',$3,$4,$5,clock_timestamp(),$6)",
          [ws, mc.id, monitor.id, monitor.id, A, target.id],
        );
        await (observationFirst ? capture : lifecycle).query("COMMIT");
        await (observationFirst ? lifecycle : capture).query("COMMIT");
      });
      const hidden = await listCertificateIdentities({
        client: db,
        workspaceId: ws,
        excludeRetired: true,
      });
      assert.equal(
        hidden.items.find((item) => item.identityId === id.id),
        undefined,
      );
      const listing = await listCertificateIdentities({
        client: db,
        workspaceId: ws,
      });
      const row = listing.items.find((item) => item.identityId === id.id);
      assert(row, "Retired certificate stays visible when retired rows are included");
      assert.equal(row.lifecycleStatus, "decommissioned");
      assert.equal(row.stillObserved, true);
      assert.match(String(row.lifecycleDisplay), /Still observed/);
    });
  }
  it("retirement skips a contended source while preserving authoritative lifecycle and token state", async () => {
    const ws = await workspace(),
      t = await token(ws),
      mc = await source(ws, A, { tokenId: t }),
      id = await identity(ws, A);
    await clients(async (writer, lifecycle) => {
      await writer.query("BEGIN");
      await writer.query(
        "SELECT id FROM managed_certificates WHERE id=$1 FOR UPDATE",
        [mc.id],
      );
      await lifecycle.query("BEGIN");
      await lifecycle.query("SET LOCAL statement_timeout = '1500ms'");
      await retireCertificateIdentity({
        workspaceId: ws,
        identityId: id.id,
        expectedFingerprintSha256: A,
        status: "revoked",
        reason: "Contended source cache",
        client: lifecycle,
      });
      await lifecycle.query("COMMIT");
      assert.equal(
        (
          await db.query(
            "SELECT cert_lifecycle_status FROM tokens WHERE id=$1",
            [t],
          )
        ).rows[0].cert_lifecycle_status,
        "revoked",
      );
      await writer.query(
        "UPDATE managed_certificates SET common_name='refreshed after retirement' WHERE id=$1",
        [mc.id],
      );
      await writer.query("COMMIT");
    });
    assert.equal(
      (
        await db.query("SELECT status FROM managed_certificates WHERE id=$1", [
          mc.id,
        ])
      ).rows[0].status,
      "revoked",
    );
  });
  it("endpoint token-first ingestion and retirement cannot invert token/source locks", async () => {
    const ws = await workspace(),
      t = await token(ws),
      mc = await source(ws, A, { tokenId: t }),
      id = await identity(ws, A);
    await clients(async (ingestion, lifecycle) => {
      await ingestion.query("BEGIN");
      await ingestion.query(
        "SELECT id FROM tokens WHERE id=$1 FOR NO KEY UPDATE",
        [t],
      );
      await lifecycle.query("BEGIN");
      const pids = await blockedBy(lifecycle, ingestion);
      const retired = retireCertificateIdentity({
        workspaceId: ws,
        identityId: id.id,
        expectedFingerprintSha256: A,
        status: "revoked",
        reason: "Token-first endpoint interleaving",
        client: lifecycle,
      });
      await waitForBlock(pids);
      await ingestion.query("SET LOCAL statement_timeout = '1500ms'");
      await ingestion.query(
        "UPDATE managed_certificates SET common_name='endpoint capture' WHERE id=$1",
        [mc.id],
      );
      await ingestion.query("COMMIT");
      await retired;
      await lifecycle.query("COMMIT");
    });
    assert.equal((await identity(ws, A)).lifecycle_status, "revoked");
  });
  it("retirement cancellation locks only work for the affected fingerprint", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      other = await source(ws, B),
      id = await identity(ws, A);
    await job(ws, mc);
    const unrelated = await job(ws, other);
    await clients(async (lifecycle, unrelatedWorker) => {
      await lifecycle.query("BEGIN");
      await retireCertificateIdentity({
        workspaceId: ws,
        identityId: id.id,
        expectedFingerprintSha256: A,
        status: "revoked",
        reason: "Targeted cancellation",
        client: lifecycle,
      });
      await unrelatedWorker.query("BEGIN");
      await unrelatedWorker.query("SET LOCAL statement_timeout='1500ms'");
      await unrelatedWorker.query(
        "SELECT id FROM certificate_jobs WHERE id=$1 FOR UPDATE",
        [unrelated.id],
      );
      await unrelatedWorker.query("COMMIT");
      await lifecycle.query("COMMIT");
    });
    assert.equal(
      (
        await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [
          unrelated.id,
        ])
      ).rows[0].status,
      "pending",
    );
  });
  it("suppresses a failed job for its retired identity after the source rotates", async () => {
    const ws = await workspace(), tid = await token(ws);
    const mc = await source(ws, A, { tokenId: tid });
    const oldIdentity = await identity(ws, A);
    const oldJob = await job(ws, mc, "failed");
    await db.query("UPDATE managed_certificates SET fingerprint_sha256=$2, identity_observed_at=clock_timestamp() WHERE id=$1", [mc.id, B]);
    await retireCertificateIdentity({ workspaceId: ws, identityId: oldIdentity.id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Retire historical identity", client: db });
    const { queueCertRenewalFailedAlert } = require("../../apps/api/services/certops/renewalFailureAlerts");
    const outcome = await queueCertRenewalFailedAlert({ client: db, workspaceId: ws, job: oldJob });
    assert.equal(outcome.reason, "certificate_retired");
    assert.equal((await identity(ws, B)).lifecycle_status, "active");
    const { enqueueOutboxEvent, OUTBOX_EVENT_TYPES } = require("../../apps/api/services/certops/outbox");
    const event = await enqueueOutboxEvent({ client: db, workspaceId: ws,
      eventType: OUTBOX_EVENT_TYPES.RENEWAL_ALERT_REQUESTED, dedupeKey: oldJob.id,
      payload: { jobId: oldJob.id, operation: "renew", subjectType: "managed_certificate", subjectId: mc.id } });
    const certopsWorker = await import("../../apps/worker/src/certops-worker.js");
    const summary = await certopsWorker.drainCertOpsOutbox({ dbPool: db,
      log: { debug() {}, info() {}, error() {} } });
    assert.equal(summary.skipped, 1);
    assert.deepEqual((await db.query("SELECT status,outcome_reason FROM certops_outbox WHERE id=$1", [event.id])).rows[0],
      { status: "skipped", outcome_reason: "certificate_retired" });
  });

  it("retiring a shared token's displayed certificate projects the live sibling and retired rediscovery cannot overwrite it", async () => {
    const ws = await workspace(), tid = await token(ws), ref = randomUUID();
    const retiring = await source(ws, A, { tokenId: tid, sourceRef: ref, notAfter: "2027-01-01" });
    await source(ws, B, { tokenId: tid, notAfter: "2027-05-01" });
    await retireCertificateIdentity({ workspaceId: ws, identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Shared certificate retired", client: db });
    const read = async () => (await db.query("SELECT expiration::text,cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0];
    assert.deepEqual(await read(), { expiration: "2027-05-01", cert_lifecycle_status: "active" });
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: A, commonName: "retired.example", notAfter: "2027-01-01" },
      { workspaceId: ws, source: "agent_filesystem", sourceRef: ref, tokenId: tid,
        status: "discovered", observedAt: new Date(), reuseCertificateId: retiring.id }, 0);
    assert.deepEqual(await read(), { expiration: "2027-05-01", cert_lifecycle_status: "active" });
    assert.equal((await identity(ws, A)).lifecycle_status, "revoked");
  });

  it("removes only the retired identity's queued failures across source rotation and retains sent history", async () => {
    const ws = await workspace(), tid = await token(ws);
    const mc = await source(ws, A, { tokenId: tid });
    const oldIdentity = await identity(ws, A), oldJob = await job(ws, mc, "failed");
    await db.query("UPDATE managed_certificates SET fingerprint_sha256=$2, identity_observed_at=clock_timestamp() WHERE id=$1", [mc.id, B]);
    const replacementJob = await job(ws, mc, "failed");
    for (const [key, state] of [[`cert_renewal_failed:${oldJob.id}`, "pending"],
      [`cert_renewal_failed:${replacementJob.id}`, "pending"], [`token_expiry:${tid}:poswin:7`, "pending"],
      [`cert_renewal_failed:${oldJob.id}:sent-history`, "sent"]]) {
      await db.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,0,CURRENT_DATE,'[\"email\"]'::jsonb,$4)", [userId,tid,key,state]);
    }
    await retireCertificateIdentity({ workspaceId: ws, identityId: oldIdentity.id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Retire historical identity", client: db });
    const keys = (await db.query("SELECT alert_key FROM alert_queue WHERE token_id=$1", [tid])).rows.map(row => row.alert_key);
    assert.equal((await db.query("SELECT status,error_message FROM alert_queue WHERE alert_key=$1", [`cert_renewal_failed:${oldJob.id}`])).rows[0].error_message,
      "Discarded: certificate revoked or decommissioned");
    assert(keys.includes(`cert_renewal_failed:${replacementJob.id}`));
    assert(keys.includes(`token_expiry:${tid}:poswin:7`));
    assert(keys.includes(`cert_renewal_failed:${oldJob.id}:sent-history`));
    assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0].cert_lifecycle_status, "active");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM audit_events WHERE workspace_id=$1 AND action='CERTOPS_CERTIFICATE_RETIRED'", [ws])).rows[0].count, 1);
  });

  it("never infers an ambiguous historical job identity from a rotated source", async () => {
    const ws = await workspace(), tid = await token(ws);
    const mc = await source(ws, A, { tokenId: tid }), failed = await job(ws, mc, "failed");
    const legacy = await db.connect();
    try {
      await legacy.query("BEGIN");
      // Reproduce the deliberately unknown attribution produced by migration 63.
      await legacy.query("ALTER TABLE certificate_jobs DISABLE TRIGGER trg_certops_a_tag_management_job");
      await legacy.query("UPDATE certificate_jobs SET certificate_identity_id=NULL WHERE id=$1", [failed.id]);
      await legacy.query("ALTER TABLE certificate_jobs ENABLE TRIGGER trg_certops_a_tag_management_job");
      await legacy.query("COMMIT");
    } catch (error) { await legacy.query("ROLLBACK"); throw error; } finally { legacy.release(); }
    await db.query("UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1", [mc.id, B]);
    await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Ambiguous historical rotation" });
    const { loadRenewalAlertCertificate } = require("../../packages/alert-eligibility");
    assert.equal(await loadRenewalAlertCertificate(db, { workspaceId: ws, jobId: failed.id }), null);
    await assert.rejects(db.query("UPDATE certificate_jobs SET status='claimed' WHERE id=$1", [failed.id]), { code: "55000" });
    const { queueCertRenewalFailedAlert } = require("../../apps/api/services/certops/renewalFailureAlerts");
    assert.equal((await queueCertRenewalFailedAlert({ client: db, workspaceId: ws, job: failed })).queued, false);
    const queued = (await db.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,0,CURRENT_DATE,'[\"email\"]','pending') RETURNING id", [userId,tid,`cert_renewal_failed:${failed.id}`])).rows[0];
    const { spawnSync } = require("node:child_process");
    const delivery = spawnSync(process.execPath, ["apps/worker/src/delivery-worker.js"], {
      cwd: require("node:path").resolve(__dirname, "../.."), encoding: "utf8", timeout: 30000,
      env: { ...process.env, NODE_ENV: "test", DB_NAME: dbName, ENABLE_METRICS: "false", METRICS_ENABLED: "false",
        SMTP_HOST: "127.0.0.1", SMTP_PORT: "11025", SMTP_USER: "", SMTP_PASS: "",
        DELIVERY_WINDOW_DEFAULT_START: "00:00", DELIVERY_WINDOW_DEFAULT_END: "23:59" },
    });
    assert.equal(delivery.status, 0, delivery.stderr || delivery.stdout);
    const discarded = (await db.query("SELECT status,error_message FROM alert_queue WHERE id=$1", [queued.id])).rows[0];
    assert.equal(discarded.status, "sent"); assert.match(discarded.error_message, /^Discarded:/);
    assert.equal((await db.query("SELECT count(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id=$1 AND status='success'", [queued.id])).rows[0].n, 0);
  });

  it("does not reroute a failed job to a newly linked token", async () => {
    const ws = await workspace(), original = await token(ws), replacement = await token(ws);
    const mc = await source(ws, A, { tokenId: original }), failed = await job(ws, mc, "failed");
    await db.query("UPDATE managed_certificates SET token_id=$2 WHERE id=$1", [mc.id, replacement]);
    const { loadRenewalAlertCertificate } = require("../../packages/alert-eligibility");
    assert.equal(await loadRenewalAlertCertificate(db, { workspaceId: ws, jobId: failed.id }), null);
    assert.equal((await db.query("SELECT certificate_token_id FROM certificate_jobs WHERE id=$1", [failed.id])).rows[0].certificate_token_id, original);
    const { queueCertRenewalFailedAlert } = require("../../apps/api/services/certops/renewalFailureAlerts");
    assert.equal((await queueCertRenewalFailedAlert({ client: db, workspaceId: ws, job: failed })).queued, false);
  });

  it("captures job-time token links on insertion and rejects forged or rewritten attribution", async () => {
    const ws = await workspace(), original = await token(ws), different = await token(ws);
    const mc = await source(ws, A, { tokenId: original }), created = await job(ws, mc, "failed");
    assert.equal(created.certificate_token_id, original);
    await assert.rejects(db.query("UPDATE certificate_jobs SET certificate_token_id=$2 WHERE id=$1", [created.id,different]), { code: "23514" });
    await assert.rejects(db.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,certificate_token_id) VALUES($1,'managed_certificate',$2,'renew','failed',$3)", [ws,mc.id,different]), { code: "23514" });
    await db.query(migrations.find(m => m.version === 73).sql);
    assert.equal((await db.query("SELECT certificate_token_id FROM certificate_jobs WHERE id=$1", [created.id])).rows[0].certificate_token_id, original);
    assert.equal((await db.query("SELECT certificate_token_id FROM certificate_jobs WHERE id=$1", [fixture.job.id])).rows[0].certificate_token_id, null);
  });

  it("upgrades historical alert context without guessing token links or erasing successful delivery evidence", async () => {
    const history = (await db.query("SELECT status,certificate_token_id FROM certificate_jobs WHERE id=$1", [fixture.job.id])).rows[0];
    assert.deepEqual(history, { status: "cancelled", certificate_token_id: null });
    const pending = (await db.query("SELECT status,error_message FROM alert_queue WHERE id=$1", [fixture.pendingAlertBeforeContext])).rows[0];
    assert.deepEqual(pending, { status: "sent", error_message: "Discarded: original certificate alert context unknown" });
    assert.deepEqual((await db.query("SELECT status,error_message FROM alert_queue WHERE id=$1", [fixture.sentAlertBeforeContext])).rows[0], { status: "sent", error_message: null });
    assert.deepEqual((await db.query("SELECT * FROM alert_delivery_log WHERE id=$1", [fixture.receiptBeforeContext.id])).rows[0], fixture.receiptBeforeContext);
  });

  it("rejects a claim racing retirement without advancing the attempt or lease", async () => {
    const ws = await workspace(), mc = await source(ws, A), pending = await job(ws, mc);
    await db.query("UPDATE certificate_jobs SET payload=$2::jsonb WHERE id=$1", [pending.id,JSON.stringify({ targetFingerprintSha256: B, canRestoreOriginal: false })]);
    await clients(async (retiring, claiming) => {
      await retiring.query("BEGIN"); await claiming.query("BEGIN");
      const pids = await blockedBy(claiming, retiring);
      await retiring.query("UPDATE certops_certificate_identities SET lifecycle_status='revoked',retired_at=NOW() WHERE workspace_id=$1 AND fingerprint_sha256=$2", [ws,A]);
      const claim = claiming.query("UPDATE certificate_jobs SET status='claimed',attempt_count=attempt_count+1,claim_id=gen_random_uuid(),lease_expires_at=NOW()+INTERVAL '1 minute' WHERE id=$1", [pending.id]);
      const rejected = assert.rejects(claim, { code: "55000" });
      await waitForBlock(pids); await retiring.query("COMMIT"); await rejected; await claiming.query("ROLLBACK");
    });
    const row = (await db.query("SELECT status,attempt_count,claim_id,lease_expires_at FROM certificate_jobs WHERE id=$1", [pending.id])).rows[0];
    assert.deepEqual(row, { status: "pending", attempt_count: 0, claim_id: null, lease_expires_at: null });
  });

  it("keeps expiry alerts and facts consistent for an unidentified active sibling", async () => {
    const ws = await workspace(), tid = await token(ws);
    await source(ws, A, { tokenId: tid });
    await source(ws, null, { tokenId: tid, status: "discovered", notAfter: "2027-01-01" });
    await db.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,7,CURRENT_DATE,'[\"email\"]','pending')", [userId,tid,`token_expiry:${tid}:poswin:7`]);
    await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Identified sibling retired" });
    assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0].cert_lifecycle_status, "active");
    assert.equal((await db.query("SELECT status FROM alert_queue WHERE alert_key=$1", [`token_expiry:${tid}:poswin:7`])).rows[0].status, "pending");
    assert.equal((await db.query("SELECT expiration::text FROM tokens WHERE id=$1", [tid])).rows[0].expiration, "2027-01-01");
  });

  for (const operation of ["renew", "deploy", "reload"]) {
    it(`rejects unproved replacement assertions during ${operation} admission and claim`, async () => {
      const ws = await workspace(), mc = await source(ws, A);
      await db.query("UPDATE managed_certificates SET key_mode='agent-local' WHERE id=$1", [mc.id]);
      const pending = await job(ws, mc, "pending", operation);
      await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws, A)).id,
        expectedFingerprintSha256: A, status: "revoked", reason: "No authorized replacement" });
      const payload = { targetFingerprintSha256: B, canRestoreOriginal: false };
      const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
      await assert.rejects(createCertificateJob({ client: db, workspaceId: ws, operation,
        subjectType: "managed_certificate", subjectId: mc.id, payload, mode: "dry_run" }), { code: "CERTOPS_CERTIFICATE_RETIRED" });
      await assert.rejects(db.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,payload) VALUES($1,'managed_certificate',$2,$3,'pending',$4::jsonb)", [ws,mc.id,operation,JSON.stringify(payload)]), { code: "55000" });
      const attempted = await db.query("UPDATE certificate_jobs SET status='claimed' WHERE id=$1 RETURNING status", [pending.id]);
      assert.equal(attempted.rows[0].status, "cancelled");
    });
  }

  it("dispatch never signs a retired replacement assertion while non-mutating work remains claimable", async () => {
    const ws = await workspace(), mc = await source(ws, A);
    const unsafe = (await db.query("INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,payload) VALUES($1,'managed_certificate',$2,'deploy','pending',$3::jsonb) RETURNING id", [ws,mc.id,JSON.stringify({ targetFingerprintSha256: B, canRestoreOriginal: false })])).rows[0];
    await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Dispatch lifecycle guard" });
    const safe = await job(ws, await source(ws, B), "pending", "noop");
    const agentRow = (await db.query("INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash,status) VALUES($1,$2,'1.0.0','1.0.0',$3,$4,'active') RETURNING id", [ws,`review-${randomUUID()}`,`ttagent_${randomUUID().replace(/-/g, "").slice(0,16)}`,A])).rows[0];
    const signed = [];
    const { claimJobs } = require("./helpers/authenticated-agent-dispatch");
    const claimed = await claimJobs({ dbPool: db, agent: { id: agentRow.id, workspaceId: ws },
      body: { supportedActions: ["deploy", "noop"], maxJobs: 2 },
      deps: { enforceAgentSequence: async () => {},
        lockWorkspaceForCertOpsSideEffect: args => require("../../apps/api/services/certops/workspaceKillSwitch")
          .lockWorkspaceForCertOpsSideEffect({ ...args, env: { CERTOPS_ENABLED: "true" } }),
        computeAgentCompatibility: () => ({ compatibilityState: "compatible" }),
        signJobForDispatch: async args => { signed.push(args); return args; } } });
    assert.equal(claimed.jobs.length, 1);
    assert.equal(signed.length, 1);
    assert.equal((await db.query("SELECT status,attempt_count FROM certificate_jobs WHERE id=$1", [unsafe.id])).rows[0].status, "cancelled");
    assert.equal((await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [safe.id])).rows[0].status, "claimed");
  });

  it("permits only initial provisioning with no previously observed fingerprint", async () => {
    const ws = await workspace();
    const freshAgent = await source(ws, null, { source: "agent_issuance", status: "provisioning" });
    const initial = await job(ws, freshAgent, "pending");
    await db.query(migrations.find(m => m.version === 73).sql);
    assert.equal((await db.query("SELECT status FROM certificate_jobs WHERE id=$1",[initial.id])).rows[0].status,"pending");
    await db.query("UPDATE certificate_jobs SET status='claimed' WHERE id=$1",[initial.id]);
    const controller = await require("../../apps/api/services/certops/inventory").upsertManagedCertificateForControllerProvisioning(db,
      {workspaceId:ws,sourceRef:randomUUID(),name:"Initial controller certificate",keyReference:"k8s://test/first",
        clusterId:randomUUID(),namespace:"test",certificateName:"first"});
    const created = await require("../../apps/api/services/certops/jobs").createCertificateJob({ client: db,
      workspaceId: ws, operation: "deploy", executorKind: "controller", source: "controller_provisioning",
      subjectType: "managed_certificate", subjectId: controller.id,
      payload: { kind: "cert_manager_provision", desiredCertificate: {} }, mode: "dry_run" });
    await db.query("UPDATE certificate_jobs SET status='claimed' WHERE id=$1",[created.id]);
    const unknown = await source(ws, null, { source: "agent_filesystem", status: "provisioning" });
    await assert.rejects(job(ws, unknown, "claimed"), { code: "55000" });
    const retired = await source(ws, A, { source: "agent_issuance", status: "active" });
    await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws,A)).id,
      expectedFingerprintSha256: A, status: "revoked", reason: "Cannot disguise retirement as initial issuance" });
    await db.query("UPDATE managed_certificates SET status='provisioning',fingerprint_sha256=NULL WHERE id=$1",[retired.id]);
    await assert.rejects(job(ws, retired, "claimed"), { code: "55000" });
    assert.equal((await identity(ws,A)).lifecycle_status,"revoked");
  });
  it("accepts a replacement's active identity before admitting and claiming its next job", async () => {
    const ws = await workspace(), tid = await token(ws), mc = await source(ws, A, { tokenId: tid });
    await db.query("UPDATE managed_certificates SET key_mode='agent-local' WHERE id=$1", [mc.id]);
    await retireCertificateIdentity({ client: db, workspaceId: ws, identityId: (await identity(ws, A)).id,
      expectedFingerprintSha256: A, status: "decommissioned", reason: "Replace retired certificate", acknowledgeUncertainty: true });
    await db.query("UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp(),status='active' WHERE id=$1", [mc.id,B]);
    await readdObservedSource(ws, mc);
    const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
    const created = await createCertificateJob({ client: db, workspaceId: ws, operation: "deploy",
      subjectType: "managed_certificate", subjectId: mc.id, payload: {}, mode: "dry_run" });
    const frozen = (await db.query("SELECT certificate_identity_id,certificate_token_id FROM certificate_jobs WHERE id=$1", [created.id])).rows[0];
    assert.deepEqual(frozen, { certificate_identity_id: (await identity(ws,B)).id, certificate_token_id: tid });
    await db.query("UPDATE certificate_jobs SET status='claimed' WHERE id=$1", [created.id]);
    assert.equal((await identity(ws,A)).lifecycle_status, "decommissioned");
    assert.equal((await identity(ws,B)).lifecycle_status, "active");
  });

  it("rearms expiry windows after replacement without deleting alert or delivery history", async () => {
    const ws = await workspace(), tid = await token(ws), ref = randomUUID();
    const nextExpiry = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
    await db.query(`INSERT INTO workspace_settings(workspace_id,email_alerts_enabled,contact_groups,default_contact_group_id)
      VALUES($1,TRUE,'[{"id":"expiry-ops","email_contact_ids":["contact"]}]'::jsonb,'expiry-ops')
      ON CONFLICT(workspace_id) DO UPDATE SET email_alerts_enabled=TRUE,
        contact_groups=EXCLUDED.contact_groups,default_contact_group_id=EXCLUDED.default_contact_group_id`, [ws]);
    // A past date never equals the new expiry, whatever the day of the run.
    await db.query("UPDATE tokens SET expiration='2020-01-01' WHERE id=$1", [tid]);
    await source(ws, A, { tokenId: tid, sourceRef: ref, notAfter: "2020-01-01" });
    for (const [threshold, state] of [[7, "pending"], [30, "sent"]]) {
      await db.query("INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,$4,CURRENT_DATE,'[\"email\"]'::jsonb,$5)",
        [userId,tid,`token_expiry:${tid}:poswin:${threshold}`,threshold,state]);
    }
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: B, commonName: "replacement.example", notAfter: nextExpiry },
      { workspaceId: ws, source: "agent_filesystem", sourceRef: ref, tokenId: tid,
        status: "discovered", observedAt: new Date() }, 0);
    const history = (await db.query("SELECT id,alert_key,status,error_message FROM alert_queue WHERE token_id=$1", [tid])).rows;
    assert.equal(history.length, 2);
    assert(history.every(row => row.alert_key.includes(":previous_expiration:2020-01-01:")));
    assert.equal(history.find(row => row.alert_key.includes(":poswin:7:")).error_message, "Discarded: certificate expiry changed");
    assert.equal(history.find(row => row.alert_key.includes(":poswin:30:")).error_message, null);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM alert_queue WHERE token_id=$1 AND alert_key NOT LIKE '%:previous_expiration:%'", [tid])).rows[0].count, 0);
    const { spawnSync } = require("node:child_process");
    const discovery = spawnSync(process.execPath, ["apps/worker/src/queue-manager.js"], {
      cwd: require("node:path").resolve(__dirname, "../.."),
      env: { ...process.env, NODE_ENV: "test", DB_NAME: dbName, ENABLE_METRICS: "false" },
      encoding: "utf8", timeout: 30000,
    });
    assert.equal(discovery.status, 0, discovery.stderr || discovery.stdout);
    assert.equal((await db.query("SELECT status FROM alert_queue WHERE alert_key=$1", [`token_expiry:${tid}:poswin:7`])).rows[0]?.status, "pending");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM alert_queue WHERE token_id=$1 AND alert_key LIKE '%:previous_expiration:%'", [tid])).rows[0].count, 2);
  });

  it("uses immutable retirement for inventory and scheduling while the source status cache is locked", async () => {
    const ws = await workspace(), mc = await source(ws, A, { status: "active", notAfter: "2020-01-01" });
    const id = await identity(ws, A);
    await db.query("UPDATE certops_management_periods SET automation_enabled=TRUE WHERE managed_certificate_id=$1", [mc.id]);
    await clients(async (locker, lifecycle) => {
      await locker.query("BEGIN");
      await locker.query("SELECT id FROM managed_certificates WHERE id=$1 FOR UPDATE", [mc.id]);
      await lifecycle.query("BEGIN");
      await retireCertificateIdentity({ workspaceId: ws, identityId: id.id,
        expectedFingerprintSha256: A, status: "revoked", reason: "Retire while observed", client: lifecycle });
      await lifecycle.query("COMMIT");
      assert.equal((await db.query("SELECT status FROM managed_certificates WHERE id=$1", [mc.id])).rows[0].status, "active");
      const active = await listManagedCertificates({ workspaceId: ws, excludeRetired: true, client: db });
      assert.equal(active.items.length, 0);
      const all = await listManagedCertificates({ workspaceId: ws, client: db });
      assert.equal(all.items[0].status, "revoked");
      assert.equal(all.items[0].identityId, id.id);
      const { findCertificatesDueForRenewal } = require("../../apps/api/services/certops/renewalScheduler");
      const due = await findCertificatesDueForRenewal({ db, thresholdDays: 30, terminalStatuses: ["failed", "cancelled", "succeeded"] });
      assert(!due.some(row => row.id === mc.id));
      await locker.query("ROLLBACK");
    });
    await db.query("UPDATE managed_certificates SET key_mode='agent-local' WHERE id=$1", [mc.id]);
    const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
    await assert.rejects(createCertificateJob({ client: db, workspaceId: ws,
      operation: "renew", subjectType: "managed_certificate", subjectId: mc.id,
      payload: {}, mode: "dry_run" }), { code: "CERTOPS_CERTIFICATE_RETIRED" });
  });

  it("quota counts distinct managed identities plus provisionals, regardless of lifecycle", async () => {
    const ws = await workspace(2),
      first = await source(ws, A),
      second = await source(ws, A);
    await source(ws, null, { status: "provisioning" });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
    assert.equal(
      await countQuotaConsumingNewFingerprints(db, ws, [A, B, B]),
      1,
    );
    await assert.rejects(source(ws, B), {
      detail: "CERTOPS_MANAGED_CERT_LIMIT",
    });
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(first)).id,
      client: db,
    });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(second)).id,
      client: db,
    });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("re-add fails admission when another identity took the freed slot", async () => {
    const ws = await workspace(1),
      mc = await source(ws, A),
      old = await period(mc);
    await stopManagingSource({ workspaceId: ws, periodId: old.id, client: db });
    await source(ws, B);
    await assert.rejects(
      readdManagingSource({
        workspaceId: ws,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: false,
        client: db,
      }),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    assert((await period(mc)).ended_at);
  });
  it("two concurrent admissions with one remaining slot cannot both succeed", async () => {
    const ws = await workspace(1);
    const results = await Promise.allSettled([source(ws, A), source(ws, B)]);
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
    assert.equal(
      results.find((r) => r.status === "rejected").reason.detail,
      "CERTOPS_MANAGED_CERT_LIMIT",
    );
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("existing-source rotation allows temporary overage while new enrollment remains blocked", async () => {
    const ws = await workspace(1),
      first = await source(ws, A),
      second = await source(ws, A);
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1",
      [first.id, B],
    );
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
    assert.equal(
      (await period(first)).current_identity_id,
      (await identity(ws, B)).id,
    );
    await assert.rejects(source(ws, C), {
      detail: "CERTOPS_MANAGED_CERT_LIMIT",
    });
    await source(ws, B);
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(second)).id,
      client: db,
    });
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("keeps an issued certificate active when a scan finds it, and activates it again after a renewal", async () => {
    const ws = await workspace(), sourceRef = randomUUID();
    const refresh = require("./helpers/authenticated-agent-dispatch")._test.refreshRenewedCertificateEvidence;
    const scan = async (mc, fingerprint) => (await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: fingerprint, commonName: "app.example", notAfter: "2027-01-01" },
      { workspaceId: ws, source: "agent_filesystem", sourceRef, reuseCertificateId: mc.id,
        status: "discovered", observedAt: new Date() }, 0)).status;
    const renew = async (mc, fingerprint) => {
      const renewed = await job(ws, mc, "claimed");
      renewed.claim_id = randomUUID();
      await db.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [renewed.id, renewed.claim_id]);
      await db.query(
        "INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata) VALUES($1,$2,'validation.passed',$3,$4::jsonb)",
        [ws, renewed.id, renewed.claim_id, JSON.stringify({ step: "verify", fingerprintSha256: fingerprint,
          validTo: "2027-04-12T00:00:00.000Z", subject: "CN=app.example" })]);
      assert.equal((await refresh({ client: db, workspaceId: ws, job: renewed }))?.refreshed, true);
      await db.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [renewed.id]);
      return (await db.query("SELECT status FROM managed_certificates WHERE id=$1", [mc.id])).rows[0].status;
    };

    const issued = await source(ws, A, { source: "agent_issuance", status: "active" });
    assert.equal(await scan(issued, A), "active");
    assert.equal(await scan(issued, B), "active", "a renewed file is still the issued certificate");

    // Earlier versions stored this status after a scan.
    await db.query("UPDATE managed_certificates SET status='discovered' WHERE id=$1", [issued.id]);
    assert.equal(await renew(issued, C), "active");

    const provisioning = await source(ws, null, { source: "agent_issuance", status: "provisioning" });
    assert.equal(await scan(provisioning, "d".repeat(64)), "discovered", "a scan does not activate an unfinished issuance");

    const found = await source(ws, "e".repeat(64));
    assert.equal(await scan(found, "e".repeat(64)), "discovered");
    assert.equal(await renew(found, "f".repeat(64)), "discovered", "TokenTimer did not issue this certificate");
  });
  it("keeps certificate tokens current across discovery and repeated agent renewals", async () => {
    const ws = await workspace(), tid = await token(ws), ref = randomUUID();
    await db.query("UPDATE tokens SET expiration='2026-10-20',notes='Operator notes' WHERE id=$1", [tid]);
    const mc = await source(ws, A, {
      source: "agent_issuance", sourceRef: ref, status: "active",
      tokenId: tid, notAfter: "2026-10-20",
    });
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: A, commonName: "app.example", notAfter: "2026-10-20" },
      { workspaceId: ws, source: "agent_issuance", sourceRef: ref,
        reuseCertificateId: mc.id, tokenId: tid, status: "discovered", observedAt: new Date() }, 0);
    const refresh = require("./helpers/authenticated-agent-dispatch")._test.refreshRenewedCertificateEvidence;
    for (const [fingerprint, expiry] of [[B, "2027-01-12"], [C, "2027-04-12"]]) {
      const renewed = await job(ws, mc, "claimed");
      renewed.claim_id = randomUUID();
      await db.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [renewed.id, renewed.claim_id]);
      await db.query(
        "INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata) VALUES($1,$2,'validation.passed',$3,$4::jsonb)",
        [ws, renewed.id, renewed.claim_id, JSON.stringify({ step: "verify",
          fingerprintSha256: fingerprint, validTo: expiry + "T00:00:00.000Z",
          subject: "CN=app.example", serialNumber: fingerprint.slice(0, 8),
          subjectAltNames: "app.example" })]);
      const client = await db.connect();
      try {
        await client.query("BEGIN");
        const result = await refresh({ client, workspaceId: ws, job: renewed });
        assert.equal(result?.refreshed, true, "discovered certificates must accept verified renewals");
        await client.query("COMMIT");
      } catch (error) { await client.query("ROLLBACK"); throw error; }
      finally { client.release(); }
      const t = (await db.query("SELECT expiration::text,notes,serial_number FROM tokens WHERE id=$1", [tid])).rows[0];
      assert.equal(t.expiration, expiry);
      assert.equal(t.serial_number, fingerprint.slice(0, 8));
      assert.equal(t.notes, "Operator notes");
      assert.equal(
        (await db.query("SELECT token_id FROM managed_certificates WHERE id=$1", [mc.id])).rows[0].token_id,
        tid,
        "renewal keeps the same token while adding another fingerprint identity",
      );
      await db.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [renewed.id]);
    }
    assert.equal(
      (await db.query("SELECT COUNT(*)::int n FROM certops_certificate_identities WHERE workspace_id=$1", [ws])).rows[0].n,
      3,
      "original certificate and both renewed identities remain in history",
    );
    assert.equal(
      (await db.query("SELECT COUNT(DISTINCT identity_id)::int n FROM certops_identity_detail_history WHERE workspace_id=$1 AND token_id=$2", [ws, tid])).rows[0].n,
      3,
      "all three certificate identity snapshots retain their association to the same token",
    );
    assert.equal(
      (await db.query("SELECT COUNT(*)::int n FROM certops_management_associations WHERE workspace_id=$1", [ws])).rows[0].n,
      3,
    );
    assert.equal(
      (await db.query("SELECT COUNT(*)::int n FROM tokens WHERE workspace_id=$1", [ws])).rows[0].n,
      1,
    );
    const linked = (await listManagedCertificates({ workspaceId: ws, client: db })).items;
    assert.deepEqual(linked.map(item => item.fingerprintSha256), [C],
      "renewal snapshots alone do not become additional token action targets");
  });
  it("updates a shared token even when another source has a different certificate identity", async () => {
    const ws = await workspace(), tid = await token(ws);
    const selected = await source(ws, A, { tokenId: tid, notAfter: "2026-10-20" });
    await source(ws, B, { tokenId: tid, notAfter: "2027-02-12" });
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: C, commonName: "app.example", serialNumber: "third-leaf", notAfter: "2027-04-12" },
      { workspaceId: ws, source: selected.source, sourceRef: selected.source_ref,
        tokenId: tid, status: "discovered", observedAt: new Date() }, 0);
    const t = (await db.query("SELECT expiration::text,serial_number FROM tokens WHERE id=$1", [tid])).rows[0];
    assert.deepEqual(t, { expiration: "2027-04-12", serial_number: "third-leaf" });
    assert.equal(
      (await db.query("SELECT COUNT(DISTINCT fingerprint_sha256)::int n FROM managed_certificates WHERE token_id=$1", [tid])).rows[0].n,
      2,
      "different live source identities do not gate the token write",
    );
    const linked = (await listManagedCertificates({ workspaceId: ws, client: db })).items;
    assert.deepEqual(new Set(linked.map(item => item.fingerprintSha256)), new Set([B, C]),
      "a second source on the older fingerprint creates the actual token UI ambiguity");
    await retireCertificateIdentity({ workspaceId: ws, identityId: (await identity(ws, C)).id,
      expectedFingerprintSha256: C, status: "revoked", reason: "Selected certificate revoked", client: db });
    assert.equal((await identity(ws, C)).lifecycle_status, "revoked");
    assert.equal((await identity(ws, B)).lifecycle_status, "active",
      "explicit retirement does not retire another fingerprint sharing the token");
    assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0].cert_lifecycle_status,
      "active", "the token stays active while another live source identity remains");
    await retireCertificateIdentity({ workspaceId: ws, identityId: (await identity(ws, B)).id,
      expectedFingerprintSha256: B, status: "revoked", reason: "Other certificate revoked", client: db });
    assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0].cert_lifecycle_status,
      "revoked", "retiring all linked live identities retires the token");
  });
  it("stopping every management period retains linked fingerprints and their lifecycle evidence", async () => {
    const ws = await workspace(), tid = await token(ws);
    const first = await source(ws,A,{tokenId:tid,status:"active"});
    const second = await source(ws,B,{tokenId:tid,status:"active"});
    await observation(ws,first,A,time());
    await observation(ws,second,B,time());
    await retireCertificateIdentity({ workspaceId:ws,identityId:(await identity(ws,A)).id,
      expectedFingerprintSha256:A,status:"revoked",reason:"Retired before stopping management",client:db });
    for (const mc of [first,second]) await stopManagingSource({workspaceId:ws,periodId:(await period(mc)).id,client:db});
    assert.equal(await countActiveManagedCertificatesWithClient(db,ws),0);
    assert.equal((await db.query("SELECT count(*)::int n FROM managed_certificates WHERE workspace_id=$1 AND token_id=$2",[ws,tid])).rows[0].n,2);
    assert.equal((await db.query("SELECT count(*)::int n FROM certificate_instances WHERE workspace_id=$1",[ws])).rows[0].n,2);
    assert.equal((await identity(ws,A)).lifecycle_status,"revoked");
    assert.equal((await identity(ws,B)).lifecycle_status,"active");
    assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1",[tid])).rows[0].cert_lifecycle_status,"active");
    const retained=await listCertificateIdentities({workspaceId:ws,includeUnmanaged:true,client:db});
    assert.deepEqual(new Set(retained.items.map(item=>item.fingerprintSha256)),new Set([A,B]));
  });
  it("retires three independent identities sharing one token without suppressing live siblings", async () => {
    const ws = await workspace(), tid = await token(ws);
    const { loadRenewalAlertCertificate } = require("../../packages/alert-eligibility");
    const sources = [];
    const failures = [];
    for (const [index, fp] of [A, B, C].entries()) {
      const mc = await source(ws, fp, { tokenId: tid, status: "active",
        observedAt: time(index), notAfter: "2027-01-01" });
      sources.push(mc);
      await observation(ws, mc, fp, time(index));
      const failed = await job(ws, mc, "failed");
      failures.push(failed);
      await db.query(`INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status)
        VALUES($1,$2,$3,0,CURRENT_DATE,'["email"]'::jsonb,'pending')`,
        [userId, tid, "cert_renewal_failed:" + failed.id]);
    }
    const expiryAlert = (await db.query(`INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,channels,status)
      VALUES($1,$2,$3,0,CURRENT_DATE,'["email"]'::jsonb,'pending') RETURNING id`,
      [userId, tid, `token_expiry:${tid}:poswin:0`])).rows[0].id;
    const readToken = async () => (await db.query(
      "SELECT cert_lifecycle_status,expiration::text,serial_number FROM tokens WHERE id=$1", [tid])).rows[0];
    assert.equal((await listManagedCertificates({ workspaceId: ws, status: "active", client: db })).items.length, 3);
    for (const [index, fp] of [A, B, C].entries()) {
      const status = index === 0 ? "revoked" : "decommissioned";
      await retireCertificateIdentity({ workspaceId: ws, identityId: (await identity(ws, fp)).id,
        expectedFingerprintSha256: fp, status, reason: "Three identity operator scenario",
        acknowledgeUncertainty: true, client: db });
      assert.equal((await readToken()).cert_lifecycle_status, index < 2 ? "active" : "revoked");
      const active = await listManagedCertificates({ workspaceId: ws, status: "active", client: db });
      assert.equal(active.items.length, 2 - index);
      for (const [jobIndex, failed] of failures.entries()) {
        const resolved = await loadRenewalAlertCertificate(db, { workspaceId: ws, jobId: failed.id });
        assert.equal(resolved.token_id, tid);
        assert.equal(resolved.status, jobIndex <= index ? (jobIndex === 0 ? "revoked" : "decommissioned") : "active");
        const alert = (await db.query("SELECT status,error_message FROM alert_queue WHERE alert_key=$1",
          ["cert_renewal_failed:" + failed.id])).rows[0];
        assert.equal(alert.status, jobIndex <= index ? "sent" : "pending");
        if (jobIndex <= index) assert.match(alert.error_message, /^Discarded:/);
      }
      const expiry = (await db.query("SELECT status,error_message FROM alert_queue WHERE id=$1",[expiryAlert])).rows[0];
      assert.equal(expiry.status, index < 2 ? "pending" : "sent");
      const visible = await listCertificateIdentities({ workspaceId: ws, client: db });
      const selected = visible.items.find(item => item.fingerprintSha256 === fp);
      assert.equal(selected.lifecycleStatus, status);
      assert.equal(selected.stillObserved, true);
    }
    for (const [index, fp] of [A, B, C].entries()) {
      const mc = sources[index];
      await upsertManagedCertificateByMonitorSource(db,
        { fingerprintSha256: fp, commonName: "shared.example", notAfter: "2027-01-01" },
        { workspaceId: ws, source: mc.source, sourceRef: mc.source_ref, tokenId: tid,
          status: "active", observedAt: new Date() }, 0);
      assert.equal((await identity(ws, fp)).lifecycle_status, index === 0 ? "revoked" : "decommissioned");
    }
    assert.equal((await readToken()).cert_lifecycle_status, "revoked");
    const replacement = "d".repeat(64);
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: replacement, commonName: "shared.example", notAfter: "2027-06-01", serialNumber: "replacement-D" },
      { workspaceId: ws, source: sources[2].source, sourceRef: sources[2].source_ref,
        tokenId: tid, status: "active", observedAt: new Date(Date.now()+1000) }, 0);
    assert.deepEqual(await readToken(), { cert_lifecycle_status: "active", expiration: "2027-06-01", serial_number: "replacement-D" });
    await readdObservedSource(ws, sources[2]);
    const replacementJob = await job(ws, sources[2], "claimed");
    assert.equal(replacementJob.certificate_identity_id, (await identity(ws, replacement)).id);
    assert.equal(replacementJob.certificate_token_id, tid);
    assert.equal((await db.query("SELECT COUNT(*)::int n FROM tokens WHERE workspace_id=$1",[ws])).rows[0].n, 1);
    assert.equal((await db.query("SELECT COUNT(*)::int n FROM certificate_jobs WHERE id=ANY($1::uuid[])",[failures.map(j=>j.id)])).rows[0].n, 3);
    assert.equal((await db.query("SELECT COUNT(*)::int n FROM certificate_instances WHERE workspace_id=$1",[ws])).rows[0].n, 3);
  });
  it("updates the token before fencing a renewal result whose source already rotated", async () => {
    const ws = await workspace(), tid = await token(ws);
    const mc = await source(ws, A, { status: "active", tokenId: tid, notAfter: "2026-10-20" });
    const renewed = await job(ws, mc, "claimed");
    renewed.claim_id = randomUUID();
    await db.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [renewed.id, renewed.claim_id]);
    await db.query(
      "INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata) VALUES($1,$2,'validation.passed',$3,$4::jsonb)",
      [ws, renewed.id, renewed.claim_id, JSON.stringify({ step: "verify",
        fingerprintSha256: B, validTo: "2027-01-12T00:00:00.000Z", serialNumber: "renewed-leaf" })]);
    await upsertManagedCertificateByMonitorSource(db,
      { fingerprintSha256: B, commonName: "app.example", serialNumber: "renewed-leaf", notAfter: "2027-01-12" },
      { workspaceId: ws, source: mc.source, sourceRef: mc.source_ref,
        tokenId: tid, status: "active", observedAt: new Date() }, 0);
    const refresh = require("./helpers/authenticated-agent-dispatch")._test.refreshRenewedCertificateEvidence;
    assert.equal(await refresh({ client: db, workspaceId: ws, job: renewed }), null,
      "a result for the old management association stays fenced");
    assert.equal(
      (await db.query("SELECT expiration::text FROM tokens WHERE id=$1", [tid])).rows[0].expiration,
      "2027-01-12",
      "accepted discovery already synchronized the renewed identity's token",
    );
    assert.equal((await period(mc)).current_identity_id, (await identity(ws, B)).id);
  });
  for (const observedSource of ["agent_filesystem", "agent_windows", "cert_manager"]) {
    it("synchronizes token facts from accepted " + observedSource + " observations and rejects stale projection", async () => {
      const ws = await workspace(), tid = await token(ws), ref = randomUUID();
      await db.query("UPDATE tokens SET expiration='2026-10-20',notes='Keep my notes' WHERE id=$1", [tid]);
      const mc = await source(ws, A, { source: observedSource, sourceRef: ref, tokenId: tid, notAfter: "2026-10-20" });
      const observedAt = new Date();
      const options = { workspaceId: ws, source: observedSource, sourceRef: ref, tokenId: tid, status: "discovered", observedAt };
      const material = { fingerprintSha256: B, commonName: "app.example", subject: "CN=app.example",
        subjectAltNames: ["DNS:app.example"], issuer: "New issuer", serialNumber: "new-serial", notAfter: "2027-01-12" };
      await upsertManagedCertificateByMonitorSource(db, material, options, 0);
      const read = async () => (await db.query("SELECT expiration::text,issuer,serial_number,notes FROM tokens WHERE id=$1", [tid])).rows[0];
      assert.deepEqual(await read(), { expiration: "2027-01-12", issuer: "New issuer", serial_number: "new-serial", notes: "Keep my notes" });
      await upsertManagedCertificateByMonitorSource(db,
        { ...material, fingerprintSha256: A, notAfter: "2026-10-20", serialNumber: "stale" },
        { ...options, observedAt: new Date(observedAt.getTime() - 30000) }, 0);
      assert.equal((await read()).expiration, "2027-01-12");
      assert.equal((await read()).serial_number, "new-serial");
      const client = await db.connect();
      try {
        await client.query("BEGIN");
        await upsertManagedCertificateByMonitorSource(client,
          { ...material, fingerprintSha256: C, notAfter: "2027-04-12" },
          { ...options, observedAt: new Date(observedAt.getTime() + 1000) }, 0);
        assert.equal((await client.query("SELECT expiration::text FROM tokens WHERE id=$1", [tid])).rows[0].expiration, "2027-04-12");
        await client.query("ROLLBACK");
      } finally { client.release(); }
      assert.equal((await read()).expiration, "2027-01-12");
      assert.equal((await period(mc)).current_identity_id, (await identity(ws, B)).id);
    });
  }
  for (const retiredStatus of ["revoked", "decommissioned"]) {
    it("synchronizes token lifecycle through " + retiredStatus + ", replacement, and another renewal", async () => {
      const ws = await workspace(), tid = await token(ws);
      await db.query("UPDATE tokens SET expiration='2026-10-20',notes='Lifecycle notes' WHERE id=$1", [tid]);
      const mc = await source(ws, A, { status: "active", tokenId: tid, notAfter: "2026-10-20" });
      await retireCertificateIdentity({
        workspaceId: ws, identityId: (await identity(ws, A)).id,
        expectedFingerprintSha256: A, status: retiredStatus,
        reason: "Lifecycle verification", acknowledgeUncertainty: true, client: db,
      });
      const readToken = async () => (await db.query(
        "SELECT expiration::text,cert_lifecycle_status,serial_number,notes FROM tokens WHERE id=$1", [tid])).rows[0];
      assert.equal((await readToken()).cert_lifecycle_status, retiredStatus);
      assert.equal((await readToken()).expiration, "2026-10-20");
      await assert.rejects(job(ws, mc, "claimed", "renew"),
        error => error.code === "55000" && /lifecycle blocks|source is stopped/.test(error.message),
        "ordinary renewal of the retired fingerprint must remain blocked");
      await upsertManagedCertificateByMonitorSource(db,
        { fingerprintSha256: A, commonName: "app.example", notAfter: "2026-10-20" },
        { workspaceId: ws, source: mc.source, sourceRef: mc.source_ref,
          tokenId: tid, status: "active", observedAt: new Date() }, 0);
      assert.equal((await identity(ws, A)).lifecycle_status, retiredStatus);
      assert.equal((await readToken()).cert_lifecycle_status, retiredStatus,
        "rediscovery of the same fingerprint does not reactivate its token");
      await upsertManagedCertificateByMonitorSource(db,
        { fingerprintSha256: B, commonName: "app.example", notAfter: "2027-01-12", serialNumber: "replacement-leaf" },
        { workspaceId: ws, source: mc.source, sourceRef: mc.source_ref,
          tokenId: tid, status: "active", observedAt: new Date() }, 0);
      assert.equal((await identity(ws, A)).lifecycle_status, retiredStatus);
      assert.equal((await identity(ws, B)).lifecycle_status, "active");
      assert.deepEqual(await readToken(), { expiration: "2027-01-12",
        cert_lifecycle_status: "active", serial_number: "replacement-leaf", notes: "Lifecycle notes" });
      await readdObservedSource(ws, mc);
      const renewed = await job(ws, mc, "claimed", "renew");
      renewed.claim_id = randomUUID();
      await db.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [renewed.id, renewed.claim_id]);
      await db.query(
        "INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata) VALUES($1,$2,'validation.passed',$3,$4::jsonb)",
        [ws, renewed.id, renewed.claim_id, JSON.stringify({ step: "verify",
          fingerprintSha256: C, validTo: "2027-04-12T00:00:00.000Z", serialNumber: "next-renewal" })]);
      const client = await db.connect();
      try {
        await client.query("BEGIN");
        const result = await require("./helpers/authenticated-agent-dispatch")._test.refreshRenewedCertificateEvidence({
          client, workspaceId: ws, job: renewed,
        });
        assert.equal(result?.refreshed, true);
        await client.query("COMMIT");
      } catch (error) { await client.query("ROLLBACK"); throw error; }
      finally { client.release(); }
      assert.deepEqual(await readToken(), { expiration: "2027-04-12",
        cert_lifecycle_status: "active", serial_number: "next-renewal", notes: "Lifecycle notes" });
      assert.equal((await identity(ws, A)).lifecycle_status, retiredStatus);
    });
  }
  it("v64 repairs already-applied v63 without exempting closed or foreign periods from admission", async () => {
    const ws = await workspace(1),
      first = await source(ws, A),
      second = await source(ws, A);
    const originalPeriod = await period(first);
    await db.query(migrations.find((m) => m.version === 63).sql);
    await assert.rejects(
      db.query(
        "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1",
        [first.id, B],
      ),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    const repair = migrations.find((m) => m.version === 64);
    await db.query(repair.sql);
    await db.query(repair.sql);
    await db.query(migrations.find((m) => m.version === 139).sql);
    const foreign = await source(await workspace(), C);
    await assert.rejects(
      db.query("SELECT certops_admit_management($1,$2,$3)", [
        ws,
        null,
        (await period(foreign)).id,
      ]),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    const closed = await period(second);
    await stopManagingSource({
      workspaceId: ws,
      periodId: closed.id,
      client: db,
    });
    await assert.rejects(
      db.query("SELECT certops_admit_management($1,$2,$3)", [
        ws,
        null,
        closed.id,
      ]),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    await source(ws, A);
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1",
      [first.id, B],
    );
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 2);
    assert.equal((await period(first)).id, originalPeriod.id);
    assert((await period(second)).ended_at);
    await db.query(migrations.find((m) => m.version === 65).sql);
    await db.query(migrations.find((m) => m.version === 73).postCommitSql);
  });
  it("closing cancels only unstarted period jobs and preserves claimed/running reconciliation", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      other = await source(ws, A);
    const jobs = await Promise.all(
      ["pending", "approved", "pending_approval", "claimed", "running"].map(
        (s) => job(ws, mc, s),
      ),
    );
    const unrelated = await job(ws, other);
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(mc)).id,
      client: db,
    });
    for (let n = 0; n < jobs.length; n++) {
      const row = (
        await db.query("SELECT * FROM certificate_jobs WHERE id=$1", [
          jobs[n].id,
        ])
      ).rows[0];
      assert.equal(row.status, n < 3 ? "cancelled" : jobs[n].status);
      if (n >= 3) assert(row.needs_operator_reconciliation);
    }
    assert.equal(
      (
        await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [
          unrelated.id,
        ])
      ).rows[0].status,
      "pending",
    );
    await assert.rejects(job(ws, mc, "claimed"), { code: "55000" });
  });
  it("claim-first versus stop has a deterministic claimed result with reconciliation", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      j = await job(ws, mc),
      p = await period(mc);
    await clients(async (one, two) => {
      const pids = await blockedBy(two, one);
      await one.query("BEGIN");
      await two.query("BEGIN");
      await one.query(
        "UPDATE certificate_jobs SET status='claimed' WHERE id=$1",
        [j.id],
      );
      const close = two.query(
        "UPDATE certops_management_periods SET ended_at=NOW() WHERE id=$1",
        [p.id],
      );
      await waitForBlock(pids);
      await one.query("COMMIT");
      await close;
      await two.query("COMMIT");
    });
    const row = (
      await db.query(
        "SELECT status,needs_operator_reconciliation FROM certificate_jobs WHERE id=$1",
        [j.id],
      )
    ).rows[0];
    assert.equal(row.status, "claimed");
    assert(row.needs_operator_reconciliation);
  });
  it("stop-first while claimant holds job row cancels the claim without a deadlock", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      j = await job(ws, mc),
      p = await period(mc);
    await clients(async (one, two) => {
      const pids = await blockedBy(two, one);
      await one.query("BEGIN");
      await two.query("BEGIN");
      await two.query(
        "SELECT id FROM certificate_jobs WHERE id=$1 FOR UPDATE",
        [j.id],
      );
      await one.query(
        "UPDATE certops_management_periods SET ended_at=NOW() WHERE id=$1",
        [p.id],
      );
      const claim = two.query(
        "UPDATE certificate_jobs SET status='claimed',claim_id=gen_random_uuid() WHERE id=$1 RETURNING status,claim_id",
        [j.id],
      );
      await waitForBlock(pids);
      await one.query("COMMIT");
      const result = await claim;
      await two.query("COMMIT");
      assert.equal(result.rows[0].status, "cancelled");
      assert.equal(result.rows[0].claim_id, null);
    });
  });
  it("INSERT cannot bypass lifecycle protection by directly creating claimed work", async () => {
    const ws = await workspace(),
      mc = await source(ws, A);
    await db.query(
      "UPDATE certops_certificate_identities SET lifecycle_status='revoked' WHERE workspace_id=$1",
      [ws],
    );
    await assert.rejects(job(ws, mc, "claimed"), { code: "55000" });
  });
  it("unchanged endpoint captures remain independent of a held quota lock", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      claim = randomUUID();
    await source(ws, A, {
      source: "endpoint_monitor",
      sourceRef: String(dm.id),
    });
    await db.query("UPDATE domain_monitors SET check_claim_id=$2 WHERE id=$1", [
      dm.id,
      claim,
    ]);
    await clients(async (quota, capture) => {
      await quota.query("BEGIN");
      await quota.query(
        "SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))",
        [ws],
      );
      await capture.query("SET statement_timeout='1500ms'");
      assert.equal(
        await worker.withOwnedEndpointResult(
          capture,
          dm,
          claim,
          async () => "unchanged",
          A,
        ),
        "unchanged",
      );
      await quota.query("COMMIT");
    });
  });
  it("endpoint rotation acquires quota before monitor ownership, allowing deletion to finish", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      claim = randomUUID();
    await source(ws, A, {
      source: "endpoint_monitor",
      sourceRef: String(dm.id),
    });
    await db.query("UPDATE domain_monitors SET check_claim_id=$2 WHERE id=$1", [
      dm.id,
      claim,
    ]);
    await clients(async (quota, capture) => {
      await quota.query("BEGIN");
      await quota.query(
        "SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))",
        [ws],
      );
      const pids = await blockedBy(capture, quota);
      let applied = false;
      const persisted = worker.withOwnedEndpointResult(
        capture,
        dm,
        claim,
        async () => {
          applied = true;
        },
        B,
      );
      await waitForBlock(pids);
      await quota.query("SET LOCAL statement_timeout='1500ms'");
      await quota.query("DELETE FROM domain_monitors WHERE id=$1", [dm.id]);
      await quota.query("COMMIT");
      assert.equal(await persisted, null);
      assert.equal(applied, false);
    });
  });
  it("late endpoint result cannot create tokens, management or mutate a recreated endpoint", async () => {
    const ws = await workspace(),
      old = await endpoint(ws),
      claimId = randomUUID();
    await db.query("UPDATE domain_monitors SET check_claim_id=$2 WHERE id=$1", [
      old.id,
      claimId,
    ]);
    await db.query("DELETE FROM domain_monitors WHERE id=$1", [old.id]);
    const replacement = await endpoint(ws);
    const client = await db.connect();
    try {
      assert.equal(
        await worker.persistEndpointCertificateResult(client, old, claimId, {
          ssl_fingerprint: A,
          ssl_valid_to: new Date("2027-01-01"),
          ssl_subject: "CN=old.example.test",
        }),
        null,
      );
    } finally {
      client.release();
    }
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM tokens WHERE workspace_id=$1",
          [ws],
        )
      ).rows[0].n,
      0,
    );
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 0);
    assert.equal(
      (
        await db.query(
          "SELECT ssl_fingerprint FROM domain_monitors WHERE id=$1",
          [replacement.id],
        )
      ).rows[0].ssl_fingerprint,
      null,
    );
  });
  it("lease takeover suppresses the complete old worker side-effect path", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      oldClaim = randomUUID();
    await db.query("UPDATE domain_monitors SET check_claim_id=$2 WHERE id=$1", [
      dm.id,
      randomUUID(),
    ]);
    const client = await db.connect();
    let called = false;
    try {
      assert.equal(
        await worker.withOwnedEndpointResult(client, dm, oldClaim, () => {
          called = true;
        }),
        null,
      );
    } finally {
      client.release();
    }
    assert.equal(called, false);
  });
  it("global identity/provisional pagination is stable for every sort and direction", async () => {
    const ws = await workspace();
    for (let n = 0; n < 9; n++)
      await source(ws, n % 2 ? n.toString(16).repeat(64) : null, {
        name: `name-${8 - n}`,
        source: n % 3 ? "agent_filesystem" : "cert_manager",
        status: n % 2 ? "active" : "provisioning",
        notAfter: n % 3 ? `2027-01-${10 + n}` : null,
      });
    for (const sort of [
      "expiry",
      "name",
      "status",
      "source",
      "created",
      "keyLocality",
      "renewal",
    ])
      for (const direction of ["asc", "desc"]) {
        const all = await listCertificateIdentities({
          workspaceId: ws,
          sort,
          direction,
          limit: 100,
          client: db,
        });
        const paged = [];
        for (let offset = 0; offset < 9; offset += 3) {
          const page = await listCertificateIdentities({
            workspaceId: ws,
            sort,
            direction,
            limit: 3,
            offset,
            client: db,
          });
          assert.equal(page.pagination.total, 9);
          paged.push(...page.items);
        }
        assert.deepEqual(
          paged.map((r) => r.id),
          all.items.map((r) => r.id),
        );
        assert.equal(new Set(paged.map((r) => r.id)).size, 9);
        if (sort === "name")
          assert.deepEqual(
            all.items.map((r) => r.name),
            Array.from(
              { length: 9 },
              (_, n) => `name-${direction === "asc" ? n : 8 - n}`,
            ),
          );
      }
    const beyond = await listCertificateIdentities({
      workspaceId: ws,
      offset: 999,
      client: db,
    });
    assert.equal(beyond.items.length, 0);
    assert.equal(beyond.pagination.total, 9);
  });
  it("source, lifecycle and management operations cannot cross workspace boundaries", async () => {
    const ws = await workspace(),
      other = await workspace(),
      mc = await source(ws, A),
      p = await period(mc),
      id = await identity(ws, A);
    assert.equal(
      (
        await listCertificateIdentities({
          workspaceId: other,
          identityId: id.id,
          client: db,
        })
      ).items.length,
      0,
    );
    await assert.rejects(
      stopManagingSource({ workspaceId: other, periodId: p.id, client: db }),
      { code: "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND" },
    );
    await assert.rejects(
      readdManagingSource({
        workspaceId: other,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: false,
        client: db,
      }),
      { code: "CERTOPS_CERTIFICATE_NOT_FOUND" },
    );
    await assert.rejects(
      retireCertificateIdentity({
        workspaceId: other,
        identityId: id.id,
        expectedFingerprintSha256: A,
        status: "revoked",
        reason: "No access",
        client: db,
      }),
      { code: "CERTOPS_CERTIFICATE_NOT_FOUND" },
    );
    await assert.rejects(
      db.query(
        "INSERT INTO certops_management_associations(workspace_id,period_id,identity_id,superseded_at) VALUES($1,$2,$3,NOW())",
        [other, p.id, id.id],
      ),
      { code: "23503" },
    );
  });
  it("physical source deletion preserves immutable periods, observations and identity", async () => {
    const ws = await workspace(),
      tid = await token(ws),
      mc = await source(ws, A, { tokenId: tid }),
      p = await period(mc);
    const observed = await observation(ws, mc, A, time(10));
    const pending = await job(ws, mc);
    await db.query("DELETE FROM managed_certificates WHERE id=$1", [mc.id]);
    const history = (
      await db.query("SELECT * FROM certops_management_periods WHERE id=$1", [
        p.id,
      ])
    ).rows[0];
    assert(history.ended_at);
    assert.equal(history.source_ref, mc.source_ref);
    assert.equal(history.ended_reason, "management_source_deleted");
    assert.equal((await identity(ws, A)).lifecycle_status, "active");
    assert.equal(
      (
        await db.query(
          "SELECT managed_certificate_id FROM certificate_instances WHERE id=$1",
          [observed.id],
        )
      ).rows[0].managed_certificate_id,
      null,
    );
    assert.equal(
      (
        await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [
          pending.id,
        ])
      ).rows[0].status,
      "cancelled",
    );
    const detail = await listCertificateIdentities({
      workspaceId: ws,
      identityId: (await identity(ws, A)).id,
      client: db,
    });
    const certificate = detail.items[0];
    assert.equal(certificate.sourceCount, 1);
    assert.deepEqual(certificate.sources[0], {
      periodId: p.id,
      managedCertificateId: mc.id,
      source: p.source,
      sourceRef: p.source_ref,
      tokenId: null,
      startedAt: p.started_at,
      endedAt: history.ended_at,
      periodEndedAt: history.ended_at,
      endedReason: "management_source_deleted",
      currentIdentityId: p.current_identity_id,
      renewalProfileId: p.renewal_profile_id,
    });
    assert.equal(certificate.managed, false);
    assert.equal(certificate.tokenId, null);
    assert.equal(certificate.locationCount, 1);
    assert.equal(
      certificate.locations[0].capturedAt.getTime(),
      observed.captured_at.getTime(),
    );
    assert(certificate.sources.every((source) => source.tokenId === null));
    const stopped = await stopManagingSource({
      workspaceId: ws,
      periodId: p.id,
      client: db,
    });
    assert.equal(stopped.endedAt.getTime(), history.ended_at.getTime());
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 0);
  });
  it("equal timestamps fail closed, and controller resource versions cannot regress the current fingerprint", async () => {
    const ws = await workspace(),
      captured = time(5),
      plain = await source(ws, A, { observedAt: captured });
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=$3 WHERE id=$1",
      [plain.id, B, captured],
    );
    assert.equal(
      (
        await db.query(
          "SELECT fingerprint_sha256 FROM managed_certificates WHERE id=$1",
          [plain.id],
        )
      ).rows[0].fingerprint_sha256,
      A,
    );
    const controller = await source(ws, A, {
      source: "cert_manager",
      observedAt: captured,
    });
    await db.query(
      "UPDATE managed_certificates SET public_metadata=$2::jsonb WHERE id=$1",
      [
        controller.id,
        JSON.stringify({ controllerObservation: { resourceVersion: "100" } }),
      ],
    );
    const update = (fp, version) =>
      db.query(
        "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=$3,public_metadata=$4::jsonb WHERE id=$1",
        [
          controller.id,
          fp,
          captured,
          JSON.stringify({
            controllerObservation: { resourceVersion: version },
          }),
        ],
      );
    await update(B, "101");
    await update(B, "98");
    await update(A, "99");
    assert.equal(
      (await period(controller)).current_identity_id,
      (await identity(ws, B)).id,
    );
    assert.equal(
      (
        await db.query(
          "SELECT public_metadata#>>'{controllerObservation,resourceVersion}' version FROM managed_certificates WHERE id=$1",
          [controller.id],
        )
      ).rows[0].version,
      "101",
    );
  });
  it("every direct period opening, including provisional management, passes admission", async () => {
    const ws = await workspace(1),
      mc = await source(ws, null);
    await assert.rejects(source(ws, null), {
      detail: "CERTOPS_MANAGED_CERT_LIMIT",
    });
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(mc)).id,
      client: db,
    });
    await source(ws, B);
    await assert.rejects(
      db.query(
        "INSERT INTO certops_management_periods(workspace_id,managed_certificate_id) VALUES($1,$2)",
        [ws, mc.id],
      ),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    assert.equal(await countActiveManagedCertificatesWithClient(db, ws), 1);
  });
  it("decommission respects fresh serving evidence and proven absence after binding rotation", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      mc = await source(ws, A, {
        source: "endpoint_monitor",
        sourceRef: dm.id,
      });
    const target = (
      await db.query(
        "INSERT INTO certificate_targets(workspace_id,name,target_type) VALUES($1,'TLS service','host') RETURNING id",
        [ws],
      )
    ).rows[0].id;
    await observation(ws, mc, A, time(5), {
      targetId: target,
      domainMonitorId: dm.id,
      source: "endpoint_monitor",
      locationKind: "iis_binding",
    });
    const retire = (acknowledgeUncertainty = false) =>
      retireCertificateIdentity({
        workspaceId: ws,
        identityId: identityA.id,
        expectedFingerprintSha256: A,
        status: "decommissioned",
        reason: "Replacement verified",
        acknowledgeUncertainty,
        client: db,
      });
    const identityA = await identity(ws, A);
    await assert.rejects(retire(true), {
      code: "CERTOPS_CERTIFICATE_STILL_SERVING",
    });
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=$3 WHERE id=$1",
      [mc.id, B, time(20)],
    );
    await observation(ws, mc, B, time(20), {
      targetId: target,
      domainMonitorId: dm.id,
      source: "endpoint_monitor",
      locationKind: "iis_binding",
    });
    await db.query(
      "UPDATE certificate_instances SET observed_at=$3 WHERE workspace_id=$1 AND observed_fingerprint_sha256=$2",
      [ws, A, time(10)],
    );
    const old = (
      await db.query(
        "SELECT presence_state FROM certificate_instances WHERE workspace_id=$1 AND observed_fingerprint_sha256=$2",
        [ws, A],
      )
    ).rows;
    assert(old.every((r) => r.presence_state === "confirmed_absent"));
    assert.equal((await retire()).lifecycleStatus, "decommissioned");
    assert.equal((await identity(ws, B)).lifecycle_status, "active");
  });
  it("legacy raw service-binding fingerprints block decommission on the safety read path", async () => {
    const ws = await workspace(),
      dm = await endpoint(ws),
      mc = await source(ws, A, {
        source: "endpoint_monitor",
        sourceRef: dm.id,
      }),
      identityA = await identity(ws, A),
      observed = await observation(ws, mc, A, time(5), {
        source: "endpoint_monitor",
        domainMonitorId: dm.id,
        locationKind: "iis_binding",
      });
    const rawFingerprint = `  ${A.match(/../g).join(":").toUpperCase()}  `;
    const legacy = await db.connect();
    try {
      await legacy.query("BEGIN");
      // Preserve a pre-migration format while leaving every other trigger active.
      await legacy.query(
        "ALTER TABLE certificate_instances DISABLE TRIGGER trg_certops_record_positive_observation",
      );
      await legacy.query(
        "UPDATE certificate_instances SET observed_fingerprint_sha256=$2 WHERE id=$1",
        [observed.id, rawFingerprint],
      );
      await legacy.query(
        "ALTER TABLE certificate_instances ENABLE TRIGGER trg_certops_record_positive_observation",
      );
      await legacy.query("COMMIT");
    } catch (error) {
      await legacy.query("ROLLBACK");
      throw error;
    } finally {
      legacy.release();
    }
    const readObservation = async () =>
      (
        await db.query("SELECT * FROM certificate_instances WHERE id=$1", [
          observed.id,
        ])
      ).rows[0];
    const raw = await readObservation();
    assert.equal(raw.observed_fingerprint_sha256, rawFingerprint);
    assert.equal(raw.presence_state, "confirmed_present");
    assert.equal(raw.evidence_kind, "service_binding");
    assert.equal(raw.captured_at.getTime(), observed.captured_at.getTime());
    assert.equal(
      (
        await db.query(
          "SELECT tgenabled FROM pg_trigger WHERE tgrelid='certificate_instances'::regclass AND tgname='trg_certops_record_positive_observation'",
        )
      ).rows[0].tgenabled,
      "O",
    );
    await assert.rejects(
      retireCertificateIdentity({
        workspaceId: ws,
        identityId: identityA.id,
        expectedFingerprintSha256: A,
        status: "decommissioned",
        reason: "Legacy service still uses this certificate",
        acknowledgeUncertainty: true,
        client: db,
      }),
      { code: "CERTOPS_CERTIFICATE_STILL_SERVING" },
    );
    assert.equal((await identity(ws, A)).lifecycle_status, "active");
    assert.equal(
      (await readObservation()).observed_fingerprint_sha256,
      rawFingerprint,
    );
  });
  for (const jobStatus of ["claimed", "running"]) {
    for (const operation of ["renew", "deploy", "reload"]) {
      it(`records reconciliation for a ${jobStatus} ${operation} job completed after revocation`, async () => {
        const { ingestResult } = require("../../apps/api/services/certops/agentDispatch");
        const { bindAuthenticatedAgent } = require("../../apps/api/services/certops/agentCredentialFence");
        const ws = await workspace(),
          tid = await token(ws),
          mc = await source(ws, A, { status: "active", tokenId: tid }),
          sibling = await source(ws, B, { status: "active", tokenId: tid }),
          identityA = await identity(ws, A),
          mutation = await job(ws, mc, jobStatus, operation),
          unaffected = await job(ws, sibling, "running", operation);
        const agentRow = (await db.query(
          `INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
           VALUES($1,$2,'1.0.0','1.0.0',$3,$4) RETURNING *`,
          [ws, `revocation-${randomUUID()}`, `ttagent_${randomUUID().replace(/-/g, "").slice(0, 16)}`, randomUUID().replace(/-/g, "").repeat(2)],
        )).rows[0];
        const claimId = randomUUID(), nonce = randomUUID();
        await db.query(
          `UPDATE certificate_jobs SET claimed_by_agent_id=$2,claim_id=$3,
             lease_expires_at=NOW()+INTERVAL '5 minutes' WHERE id=$1`,
          [mutation.id, agentRow.id, claimId],
        );
        await db.query(
          `INSERT INTO certops_consumed_nonces(nonce,job_id,workspace_id,issued_to_agent_id,expires_at)
           VALUES($1,$2,$3,$4,NOW()+INTERVAL '5 minutes')`,
          [nonce, mutation.id, ws, agentRow.id],
        );
        const before = (await db.query("SELECT * FROM certificate_jobs WHERE id=$1", [mutation.id])).rows[0];
        await retireCertificateIdentity({
          workspaceId: ws, identityId: identityA.id, expectedFingerprintSha256: A,
          status: "revoked", reason: "Urgent retirement during execution", client: db,
        });
        const retained = (await db.query("SELECT * FROM certificate_jobs WHERE id=$1", [mutation.id])).rows[0];
        assert.equal(retained.status, jobStatus);
        assert.equal(retained.claim_id, claimId);
        assert.equal(retained.claimed_by_agent_id, agentRow.id);
        assert.deepEqual(retained.lease_expires_at, before.lease_expires_at);
        assert.equal(retained.needs_operator_reconciliation, true);
        assert.equal(retained.reconciliation_reason, "certificate_retirement_overlapped_execution");
        const retirementAudit = (await db.query(
          `SELECT metadata FROM audit_events WHERE workspace_id=$1
           AND action='CERTOPS_CERTIFICATE_RETIRED' ORDER BY id DESC LIMIT 1`, [ws],
        )).rows[0];
        assert.equal(retirementAudit.metadata.reconciliationMarkedJobs, 1);
        await db.query(
          `INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata)
           VALUES($1,$2,'validation.passed',$3,$4::jsonb)`,
          [ws, mutation.id, claimId, JSON.stringify({ step: "verify", fingerprintSha256: A, validTo: "2027-01-01T00:00:00Z" })],
        );
        const result = await ingestResult({
          dbPool: db, agent: bindAuthenticatedAgent({ id: agentRow.id, workspaceId: ws, agentId: agentRow.agent_id }, agentRow.credential_hash),
          envelope: { sequence: 1 }, body: { jobId: mutation.id, claimId, nonce, status: "succeeded" },
        });
        assert.equal(result.status, "succeeded", "retain the executor's reported physical outcome");
        const completed = (await db.query("SELECT * FROM certificate_jobs WHERE id=$1", [mutation.id])).rows[0];
        assert.equal(completed.needs_operator_reconciliation, true, "a succeeded outcome must not silently clear the retirement conflict");
        assert.equal(completed.reconciliation_reason, "certificate_retirement_overlapped_execution");
        assert.equal(completed.certificate_identity_id, identityA.id);
        assert.equal((await identity(ws, A)).lifecycle_status, "revoked");
        assert.equal((await db.query("SELECT status FROM managed_certificates WHERE id=$1", [mc.id])).rows[0].status, "revoked");
        assert.equal((await db.query("SELECT needs_operator_reconciliation FROM certificate_jobs WHERE id=$1", [unaffected.id])).rows[0].needs_operator_reconciliation, false);
        assert.equal((await db.query("SELECT cert_lifecycle_status FROM tokens WHERE id=$1", [tid])).rows[0].cert_lifecycle_status, "active");
        assert.equal((await db.query("SELECT COUNT(*)::int n FROM certificate_evidence WHERE job_id=$1", [mutation.id])).rows[0].n, 1);
      });
    }
  }
  it("records reconciliation when completion holds the job lock during revocation", async () => {
    const { ingestResult } = require("../../apps/api/services/certops/agentDispatch");
    const { bindAuthenticatedAgent } = require("../../apps/api/services/certops/agentCredentialFence");
    const { consumeNonce } = require("../../apps/api/services/certops/jobSigning");
    const ws = await workspace(), mc = await source(ws, A, { status: "active" }),
      identityA = await identity(ws, A), mutation = await job(ws, mc, "running", "deploy");
    const agentRow = (await db.query(
      `INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
       VALUES($1,$2,'1.0.0','1.0.0',$3,$4) RETURNING *`,
      [ws, `revocation-${randomUUID()}`, `ttagent_${randomUUID().replace(/-/g, "").slice(0, 16)}`, randomUUID().replace(/-/g, "").repeat(2)],
    )).rows[0];
    const claimId = randomUUID(), nonce = randomUUID();
    await db.query("UPDATE certificate_jobs SET claimed_by_agent_id=$2,claim_id=$3 WHERE id=$1", [mutation.id,agentRow.id,claimId]);
    await db.query(`INSERT INTO certops_consumed_nonces(nonce,job_id,workspace_id,issued_to_agent_id,expires_at)
      VALUES($1,$2,$3,$4,NOW()+INTERVAL '5 minutes')`, [nonce,mutation.id,ws,agentRow.id]);
    await db.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,metadata)
      VALUES($1,$2,'validation.passed',$3,$4::jsonb)`, [ws,mutation.id,claimId,
      JSON.stringify({step:"verify",fingerprintSha256:A,validTo:"2027-01-01T00:00:00Z"})]);
    let releaseResult, jobLockReached;
    const pause = new Promise(resolve => { releaseResult = resolve; });
    const locked = new Promise(resolve => { jobLockReached = resolve; });
    const completion = ingestResult({ dbPool:db,
      agent:bindAuthenticatedAgent({id:agentRow.id,workspaceId:ws,agentId:agentRow.agent_id},agentRow.credential_hash),
      envelope:{sequence:1},body:{jobId:mutation.id,claimId,nonce,status:"succeeded"},
      deps:{consumeNonce:async options=>{ jobLockReached(); await pause; return consumeNonce(options); }},
    });
    const retirementPool = new Pool({...dbConfig,database:dbName,max:1,statement_timeout:2000});
    try {
      await locked;
      await retireCertificateIdentity({workspaceId:ws,identityId:identityA.id,
        expectedFingerprintSha256:A,status:"revoked",reason:"Urgent retirement during completion",client:retirementPool});
    } finally {
      releaseResult();
      await retirementPool.end();
    }
    assert.equal((await completion).status,"succeeded");
    const completed=(await db.query("SELECT * FROM certificate_jobs WHERE id=$1",[mutation.id])).rows[0];
    assert.equal(completed.needs_operator_reconciliation,true);
    assert.equal(completed.reconciliation_reason,"certificate_retirement_overlapped_execution");
    assert.equal((await identity(ws,A)).lifecycle_status,"revoked");
    assert.equal((await db.query("SELECT status FROM managed_certificates WHERE id=$1",[mc.id])).rows[0].status,"revoked");
  });
  it("preserves an existing reconciliation reason across revocation and completion", async () => {
    const ws = await workspace(), mc = await source(ws,A,{status:"active"}),
      mutation = await job(ws,mc,"running","deploy");
    await db.query(`UPDATE certificate_jobs SET needs_operator_reconciliation=TRUE,
      reconciliation_reason='lease_expired_mutation' WHERE id=$1`,[mutation.id]);
    await retireCertificateIdentity({workspaceId:ws,identityId:(await identity(ws,A)).id,
      expectedFingerprintSha256:A,status:"revoked",reason:"Urgent revocation",client:db});
    await db.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1",[mutation.id]);
    const completed=(await db.query("SELECT * FROM certificate_jobs WHERE id=$1",[mutation.id])).rows[0];
    assert.equal(completed.needs_operator_reconciliation,true);
    assert.equal(completed.reconciliation_reason,"lease_expired_mutation");
  });
  it("does not flag dry-run or read-only work as a retirement mutation conflict", async () => {
    const ws=await workspace(),mc=await source(ws,A,{status:"active"});
    const dryRun=(await db.query(`INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,mode)
      VALUES($1,'managed_certificate',$2,'deploy','running','dry_run') RETURNING id`,[ws,mc.id])).rows[0];
    const readOnly=await job(ws,mc,"running","noop");
    await retireCertificateIdentity({workspaceId:ws,identityId:(await identity(ws,A)).id,
      expectedFingerprintSha256:A,status:"revoked",reason:"Urgent revocation",client:db});
    // Restarting an already migrated deployment must preserve the same boundary.
    await db.query(migrations.find((migration) => migration.version === 73).postCommitSql);
    await db.query("UPDATE certificate_jobs SET status='dry_run_complete' WHERE id=$1",[dryRun.id]);
    await db.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1",[readOnly.id]);
    for(const row of (await db.query("SELECT * FROM certificate_jobs WHERE id=ANY($1::uuid[])",[[dryRun.id,readOnly.id]])).rows){
      assert.equal(row.needs_operator_reconciliation,false);
      assert.equal(row.reconciliation_reason,null);
    }
  });
  it("records revocation without deadlocking a completion that already owns the token", async () => {
    const { ingestResult } = require("../../apps/api/services/certops/agentDispatch");
    const { bindAuthenticatedAgent } = require("../../apps/api/services/certops/agentCredentialFence");
    const { consumeNonce } = require("../../apps/api/services/certops/jobSigning");
    const ws=await workspace(),tid=await token(ws),mc=await source(ws,A,{status:"active",tokenId:tid}),
      identityA=await identity(ws,A),mutation=await job(ws,mc,"running","deploy");
    const agentRow=(await db.query(`INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
      VALUES($1,$2,'1.0.0','1.0.0',$3,$4) RETURNING *`,[ws,`revocation-${randomUUID()}`,
      `ttagent_${randomUUID().replace(/-/g,"").slice(0,16)}`,randomUUID().replace(/-/g,"").repeat(2)])).rows[0];
    const claimId=randomUUID(),nonce=randomUUID();
    await db.query("UPDATE certificate_jobs SET claimed_by_agent_id=$2,claim_id=$3 WHERE id=$1",[mutation.id,agentRow.id,claimId]);
    await db.query(`INSERT INTO certops_consumed_nonces(nonce,job_id,workspace_id,issued_to_agent_id,expires_at)
      VALUES($1,$2,$3,$4,NOW()+INTERVAL '5 minutes')`,[nonce,mutation.id,ws,agentRow.id]);
    let releaseResult,tokenLockReached;
    const pause=new Promise(resolve=>{releaseResult=resolve;});
    const locked=new Promise(resolve=>{tokenLockReached=resolve;});
    const completion=ingestResult({dbPool:db,agent:bindAuthenticatedAgent({id:agentRow.id,workspaceId:ws,agentId:agentRow.agent_id},agentRow.credential_hash),
      envelope:{sequence:1},body:{jobId:mutation.id,claimId,nonce,status:"succeeded"},
      deps:{consumeNonce:async options=>{
        await options.client.query("SELECT id FROM tokens WHERE id=$1 FOR UPDATE",[tid]);
        tokenLockReached();await pause;return consumeNonce(options);
      }}});
    await locked;
    const applicationName=`revocation_token_order_${randomUUID()}`;
    const retirementPool=new Pool({...dbConfig,database:dbName,max:1,statement_timeout:5000,application_name:applicationName});
    const retirement=retireCertificateIdentity({workspaceId:ws,identityId:identityA.id,
      expectedFingerprintSha256:A,status:"revoked",reason:"Revocation overlaps token refresh",client:retirementPool});
    retirement.catch(()=>{});
    try {
      let waiting=false;const deadline=Date.now()+5000;
      while(Date.now()<deadline){
        waiting=(await db.query("SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock'",[applicationName])).rowCount>0;
        if(waiting)break;
        await new Promise(resolve=>setImmediate(resolve));
      }
      assert(waiting,"retirement must reach the token-lock barrier before completion resumes");
    } finally { releaseResult(); }
    const outcomes=await Promise.allSettled([retirement,completion]);
    await retirementPool.end();
    for(const outcome of outcomes)assert.equal(outcome.status,"fulfilled",outcome.reason?.message);
    assert.equal((await identity(ws,A)).lifecycle_status,"revoked");
    const completed=(await db.query("SELECT * FROM certificate_jobs WHERE id=$1",[mutation.id])).rows[0];
    assert.equal(completed.needs_operator_reconciliation,true);
    assert.equal(completed.reconciliation_reason,"certificate_retirement_overlapped_execution");
  });
  for (const jobStatus of ["running", "pending"]) {
    it(`retirement never trusts ${jobStatus} job replacement assertions`, async () => {
      for (const targetFingerprint of [
        A.match(/../g).join(":").toUpperCase(),
        "invalid",
        B,
      ]) {
        const ws = await workspace(),
          mc = await source(ws, A),
          identityA = await identity(ws, A),
          mutation = await job(ws, mc, jobStatus, "deploy");
        await db.query(
          "UPDATE certificate_jobs SET payload=$2::jsonb WHERE id=$1",
          [
            mutation.id,
            JSON.stringify({
              targetFingerprintSha256: targetFingerprint,
              canRestoreOriginal: false,
            }),
          ],
        );
        const retire = () =>
          retireCertificateIdentity({
            workspaceId: ws,
            identityId: identityA.id,
            expectedFingerprintSha256: A,
            status: "decommissioned",
            reason: "Check job target identity",
            acknowledgeUncertainty: true,
            client: db,
          });
        if (jobStatus === "running") {
          await assert.rejects(retire(), { code: "CERTOPS_MUTATION_RUNNING" });
          assert.equal((await identity(ws, A)).lifecycle_status, "active");
        } else {
          await retire();
        }
        const expectedStatus =
          jobStatus === "pending"
            ? "cancelled"
            : jobStatus;
        assert.equal(
          (
            await db.query("SELECT status FROM certificate_jobs WHERE id=$1", [
              mutation.id,
            ])
          ).rows[0].status,
          expectedStatus,
        );
      }
    });
  }
  for (const unknownSource of ["instance", "unmanaged endpoint", "slot"]) {
    it(`visibility includes an unknown ${unknownSource} beyond the first 20 locations in list and detail`, async () => {
      const ws = await workspace(),
        mc = await source(ws, A),
        identityA = await identity(ws, A);
      for (let n = 0; n < 20; n++) {
        await observation(ws, mc, A, time(n), {
          locationRef: `file:///fresh-${n}.pem`,
        });
      }
      let unknown;
      if (unknownSource === "instance") {
        unknown = await observation(
          ws,
          mc,
          A,
          new Date(Date.now() - 30 * 60000),
          {
            source: "cert_manager",
            locationRef: "file:///stale.pem",
          },
        );
        await db.query(
          "UPDATE certificate_instances SET scan_interval_seconds=60 WHERE id=$1",
          [unknown.id],
        );
      } else if (unknownSource === "unmanaged endpoint") {
        unknown = (
          await db.query(
            `INSERT INTO certops_unmanaged_observations(workspace_id,source_ref,fingerprint_sha256,captured_at)
           VALUES($1,'deleted endpoint',$2,NOW()-INTERVAL '2 minutes') RETURNING id`,
            [ws, A],
          )
        ).rows[0];
      } else {
        unknown = (
          await db.query(
            `INSERT INTO certops_slot_observations(workspace_id,source_ref,fingerprint_sha256,location_ref,captured_at)
           VALUES($1,'stale slot',$2,'file:///stale.pem',NOW()-INTERVAL '2 days') RETURNING id`,
            [ws, A],
          )
        ).rows[0];
      }
      for (const selectedIdentity of [undefined, identityA.id]) {
        const certificate = (
          await listCertificateIdentities({
            workspaceId: ws,
            identityId: selectedIdentity,
            client: db,
          })
        ).items[0];
        assert.equal(certificate.locations.length, 20);
        assert.equal(certificate.locationCount, 21);
        assert(
          certificate.locations.every(
            (location) => location.presenceState === "confirmed_present",
          ),
        );
        assert(
          !certificate.locations.some((location) => location.id === unknown.id),
        );
        assert.equal(certificate.stillObserved, true);
        assert.equal(certificate.visibilityUnknown, true);
      }
    });
  }
  it("shows the prior HTTP.sys classification under the newer IIS observation without erasing either", async () => {
    const ws = await workspace(), mc = await source(ws, A), identityA = await identity(ws, A);
    const target = async (kind, address, reference, site = null) => (await db.query(
      `INSERT INTO certificate_targets(workspace_id,name,target_type,source,source_ref,hostname,location_kind,windows_port,windows_site,public_metadata,deployment_reference)
       VALUES($1,'Observed host','agent-host','agent_windows',$2,'gpo-outside',$3,18450,$4,$5::jsonb,$6) RETURNING id`,
      [ws, `test-agent/gpo-outside/${kind}/${kind==='http_sys'?'::1:18450':`${site}:18450${address==='::1'?'@::1':''}`}`, kind, site, JSON.stringify({agentId:'test-agent', ...(address ? {boundAddress:address} : {})}),reference],
    )).rows[0].id;
    const httpTarget=await target('http_sys',null,'http-sys://[::1]:18450');
    const iisTarget=await target('iis_binding','::1','iis://Default Web Site:18450@[::1]','Default Web Site');
    const wildcardTarget=await target('iis_binding','0.0.0.0','iis://Default Web Site:18450','Default Web Site');
    const http=await observation(ws,mc,A,time(0),{targetId:httpTarget,source:'agent_windows',sourceRef:'test-agent/gpo-outside/http_sys/::1:18450',locationKind:'http_sys',locationRef:'http-sys://[::1]:18450'});
    const iis=await observation(ws,mc,A,time(10),{targetId:iisTarget,source:'agent_windows',sourceRef:'test-agent/gpo-outside/iis_binding/Default Web Site:18450@::1',locationKind:'iis_binding',locationRef:'iis://Default Web Site:18450@[::1]'});
    const wildcard=await observation(ws,mc,A,time(5),{targetId:wildcardTarget,source:'agent_windows',sourceRef:'test-agent/gpo-outside/iis_binding/Default Web Site:18450',locationKind:'iis_binding',locationRef:'iis://Default Web Site:18450'});
    const unverified=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(unverified.locationCount,3,'older agents without proof must not be reclassified');
    const attest=()=>db.query(`UPDATE certificate_instances SET public_metadata=public_metadata ||
      jsonb_build_object('iisTopologyProof','v1','iisTopologyProofObservedAt',
        to_char(captured_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')) WHERE id=$1`,[iis.id]);
    await attest();
    const detail=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(detail.locationCount,2);
    assert.deepEqual(new Set(detail.locations.map(location=>location.id)),new Set([iis.id,wildcard.id]));
    const active=detail.locations.find(location=>location.id===iis.id);
    assert.equal(active.previousObservationCount,1);
    assert.equal(active.previousObservations[0].id,http.id);
    assert.equal(active.previousObservations[0].locationKind,'http_sys');
    assert.equal((await db.query('SELECT COUNT(*)::int n FROM certificate_instances WHERE workspace_id=$1',[ws])).rows[0].n,3);
    await db.query("UPDATE certificate_instances SET public_metadata=public_metadata-'iisTopologyProof' WHERE id=$1",[iis.id]);
    assert.equal((await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0].locationCount,3,'a later observation without proof must not retain the grouping');
    await attest();
    await db.query(`UPDATE certificate_instances SET public_metadata=jsonb_set(public_metadata,'{iisTopologyProofObservedAt}','"2026-01-01T00:00:00.000Z"'::jsonb) WHERE id=$1`,[iis.id]);
    assert.equal((await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0].locationCount,3,'a proof bound to another observation must not be reused');
    await attest();
    await db.query("UPDATE certificate_instances SET captured_at=captured_at+INTERVAL '1 microsecond' WHERE id=$1",[iis.id]);
    assert.equal((await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0].locationCount,3,'sub-millisecond changes must not reuse a proof');
    await db.query("UPDATE certificate_instances SET captured_at=captured_at-INTERVAL '1 microsecond' WHERE id=$1",[iis.id]);
    const server=fork(path.join(__dirname,'helpers/certops-identity-projection-http-server.js'),[],{
      env:{...process.env,DB_HOST:dbConfig.host,DB_PORT:String(dbConfig.port),DB_USER:dbConfig.user,DB_PASSWORD:dbConfig.password,DB_NAME:dbName,CERTOPS_ENABLED:'true',NODE_ENV:'test',TT_PROJECTION_WORKSPACE:ws,TT_PROJECTION_USER:String(userId)},
      stdio:['ignore','ignore','pipe','ipc'],
    });
    let stderr='';server.stderr.on('data',chunk=>{stderr+=chunk});
    try {
      const port=await new Promise((resolve,reject)=>{server.once('message',message=>resolve(message.port));server.once('exit',code=>reject(new Error(`HTTP fixture exited ${code}: ${stderr}`)))});
      for(const role of ['manager','viewer']){
        const response=await fetch(`http://127.0.0.1:${port}/api/v1/workspaces/${ws}/certops/certificate-identities/${identityA.id}`,{headers:{'X-Test-Role':role}});
        const text=await response.text();assert.equal(response.status,200,text);
        const certificate=JSON.parse(text).certificate,previous=certificate.locations.find(location=>location.id===iis.id).previousObservations[0];
        assert.equal(previous.id,http.id);
        if(role==='manager')assert.equal(previous.deploymentReference,'http-sys://[::1]:18450');
        else {assert.equal(previous.deploymentReference,undefined);assert.equal(previous.sourceRef,undefined);assert.equal(previous.targetHostname,undefined);assert(!text.includes('gpo-outside'));assert(!text.includes('::1'));}
      }
    } finally {server.send('close');await new Promise(resolve=>server.once('exit',resolve));}
    const slot=(await db.query(`INSERT INTO certops_slot_observations(workspace_id,target_id,fingerprint_sha256,location_ref,source,location_kind,source_ref,captured_at)
      SELECT workspace_id,target_id,observed_fingerprint_sha256,deployment_reference,source,location_kind,source_ref,captured_at
      FROM certificate_instances WHERE id=$1 RETURNING id`,[iis.id])).rows[0];
    const tied=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(tied.locationCount,2,'an equal-time slot cannot displace the authoritative IIS instance');
    assert(tied.locations.find(location=>location.id===iis.id).previousObservations.some(previous=>previous.id===http.id));
    await db.query('DELETE FROM certops_slot_observations WHERE id=$1',[slot.id]);
    await db.query("UPDATE certificate_instances SET captured_at=NOW()-INTERVAL '30 minutes',scan_interval_seconds=60 WHERE id=$1",[http.id]);
    const oldSlot=(await db.query(`INSERT INTO certops_slot_observations(workspace_id,target_id,fingerprint_sha256,location_ref,source,location_kind,source_ref,captured_at)
      SELECT workspace_id,target_id,observed_fingerprint_sha256,deployment_reference,source,location_kind,source_ref,captured_at
      FROM certificate_instances WHERE id=$1 RETURNING id`,[http.id])).rows[0];
    const stoppedSlot=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(stoppedSlot.visibilityUnknown,true,'an equal-time slot cannot make a stale instance appear fresh');
    assert.equal(stoppedSlot.locations.find(location=>location.id===iis.id).previousObservations.find(previous=>previous.id===http.id).observationReason,'stale');
    await db.query('DELETE FROM certops_slot_observations WHERE id=$1',[oldSlot.id]);
    await db.query('UPDATE certificate_instances SET scan_interval_seconds=NULL WHERE id=$1',[http.id]);
    await db.query("UPDATE certificate_instances SET captured_at=NOW()-INTERVAL '2 days' WHERE id=$1",[http.id]);
    const stale=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(stale.visibilityUnknown,true,'folding must not hide an underlying visibility gap');
    assert.equal(stale.locations.find(location=>location.id===iis.id).previousObservations[0].observationReason,'stale');
    await db.query("UPDATE certificate_instances SET captured_at=date_trunc('milliseconds',NOW()-INTERVAL '1 day') WHERE id=$1",[iis.id]);
    await attest();
    const stopped=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(stopped.locationCount,2);
    assert.equal(stopped.visibilityUnknown,true);
    assert.equal(stopped.locations.find(location=>location.id===iis.id).observationReason,'stale');
    await db.query('UPDATE certificate_instances SET captured_at=NOW() WHERE id=$1',[http.id]);
    const newerHttp=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(newerHttp.locationCount,3,'a newer HTTP.sys observation must be shown again');
    await db.query('UPDATE certificate_instances SET captured_at=$2 WHERE id=$1',[http.id,time(0)]);
    await db.query('UPDATE certificate_instances SET captured_at=$2 WHERE id=$1',[iis.id,time(10)]);
    await attest();
    for(let n=0;n<25;n++) await observation(ws,mc,A,time(20+n),{source:'cert_manager',locationRef:`file:///other-${n}.pem`});
    const limited=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(limited.locations.length,20);
    assert.equal(limited.locationCount,27,'reconciliation must precede the 20-location response limit');
    const other=await source(ws,B,{name:'Other certificate'});
    const competitor=await target('iis_binding','::1','iis://Second Site:18450@[::1]','Second Site');
    await observation(ws,other,B,time(11),{targetId:competitor,source:'agent_windows',sourceRef:'test-agent/gpo-outside/iis_binding/Second Site:18450@::1',locationKind:'iis_binding',locationRef:'iis://Second Site:18450@[::1]'});
    const ambiguous=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(ambiguous.locationCount,28,'a competing site or certificate prevents folding');
    for(let n=0;n<37;n++) await observation(ws,mc,A,time(45+n),{source:'cert_manager',locationRef:`file:///overflow-${n}.pem`});
    const overflow=(await listCertificateIdentities({workspaceId:ws,identityId:identityA.id,client:db})).items[0];
    assert.equal(overflow.locationCount,65,'an incomplete candidate set must never be reconciled');
    assert.equal(overflow.locations.length,20);
  });
  it("groups recreated endpoint monitors before pagination without hiding genuine visibility gaps", async () => {
    const ws = await workspace(),
      mc = await source(ws, A);
    const url = "https://shared.example.test:10443";
    for (let n = 0; n < 25; n++) {
      await observation(ws, mc, A, time(n), {
        source: "endpoint_monitor",
        locationRef: url,
      });
    }
    const monitor = await endpoint(ws);
    const current = await observation(ws, mc, A, time(30), {
      source: "endpoint_monitor",
      locationRef: url,
      domainMonitorId: monitor.id,
    });
    const lost = await observation(ws, mc, A, time(31), {
      source: "endpoint_monitor",
      locationRef: "https://removed.example.test:10443",
    });
    await observation(ws, mc, A, time(32), { locationRef: "file:///same.pem" });
    await observation(ws, mc, A, time(33), { locationRef: "file:///same.pem" });
    const detail = (
      await listCertificateIdentities({ workspaceId: ws, client: db })
    ).items[0];
    assert.equal(detail.locationCount, 4);
    assert.equal(detail.locations.length, 4);
    const endpointLocation = detail.locations.find((l) => l.id === current.id);
    assert.equal(endpointLocation.presenceState, "confirmed_present");
    assert.equal(endpointLocation.previousObservationCount, 25);
    assert.equal(endpointLocation.previousObservations.length, 20);
    assert(
      endpointLocation.previousObservations.every((l) => l.monitoringEnded),
    );
    assert.equal(
      detail.locations.find((l) => l.id === lost.id).observationReason,
      "monitoring_ended",
    );
    assert.equal(detail.visibilityUnknown, true);
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certificate_instances WHERE workspace_id=$1",
          [ws],
        )
      ).rows[0].n,
      29,
    );
    await assert.rejects(
      retireCertificateIdentity({
        workspaceId: ws,
        identityId: detail.identityId,
        expectedFingerprintSha256: A,
        status: "decommissioned",
        reason: "Not in use",
        acknowledgeUncertainty: true,
        client: db,
      }),
      { code: "CERTOPS_CERTIFICATE_STILL_SERVING" },
    );
  });
  it("previous deleted monitors do not make a freshly observed endpoint uncertain", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      monitor = await endpoint(ws);
    await observation(ws, mc, A, time(20), {
      source: "endpoint_monitor",
      locationRef: monitor.url,
    });
    await observation(ws, mc, A, time(10), {
      source: "endpoint_monitor",
      locationRef: monitor.url,
      domainMonitorId: monitor.id,
    });
    const certificate = (
      await listCertificateIdentities({ workspaceId: ws, client: db })
    ).items[0];
    assert.equal(certificate.locationCount, 1);
    assert.equal(certificate.visibilityUnknown, false);
    assert.equal(certificate.locations[0].monitoringEnded, false);
    assert.equal(certificate.locations[0].presenceState, "confirmed_present");
  });
  it("visibility is known when all 21 locations are fresh in list and detail", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      identityA = await identity(ws, A);
    for (let n = 0; n < 21; n++) {
      await observation(ws, mc, A, time(n), {
        locationRef: `file:///fresh-${n}.pem`,
      });
    }
    for (const selectedIdentity of [undefined, identityA.id]) {
      const certificate = (
        await listCertificateIdentities({
          workspaceId: ws,
          identityId: selectedIdentity,
          client: db,
        })
      ).items[0];
      assert.equal(certificate.locations.length, 20);
      assert.equal(certificate.locationCount, 21);
      assert.equal(certificate.visibilityUnknown, false);
    }
  });
  it("visibility distinguishes no evidence from fresh confirmed absence", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      identityA = await identity(ws, A);
    const detail = async () =>
      (
        await listCertificateIdentities({
          workspaceId: ws,
          identityId: identityA.id,
          client: db,
        })
      ).items[0];
    assert.equal((await detail()).visibilityUnknown, true);
    const observed = await observation(ws, mc, A, time(5), {
      source: "cert_manager",
    });
    await db.query(
      "UPDATE certificate_instances SET presence_state='confirmed_absent' WHERE id=$1",
      [observed.id],
    );
    const certificate = await detail();
    assert.equal(certificate.stillObserved, false);
    assert.equal(certificate.locations[0].presenceState, "confirmed_absent");
    assert.equal(certificate.visibilityUnknown, false);
  });
  it("stored-copy uncertainty requires acknowledgment and decommissioned rediscovery stays visible", async () => {
    const ws = await workspace(),
      mc = await source(ws, A),
      identityA = await identity(ws, A);
    await observation(ws, mc, A, time(10));
    const retire = (acknowledgeUncertainty) =>
      retireCertificateIdentity({
        workspaceId: ws,
        identityId: identityA.id,
        expectedFingerprintSha256: A,
        status: "decommissioned",
        reason: "Stored copies reviewed",
        acknowledgeUncertainty,
        client: db,
      });
    await assert.rejects(retire(false), {
      code: "CERTOPS_VISIBILITY_ACK_REQUIRED",
    });
    await retire(true);
    await db.query(
      "UPDATE managed_certificates SET status='discovered',identity_observed_at=$2 WHERE id=$1",
      [mc.id, time(20)],
    );
    await observation(ws, mc, A, time(20));
    const detail = (
      await listCertificateIdentities({
        workspaceId: ws,
        identityId: identityA.id,
        client: db,
      })
    ).items[0];
    assert.equal(detail.lifecycleStatus, "decommissioned");
    assert(detail.stillObserved);
    assert(detail.locationCount >= 1);
    assert.equal((await listCertificateIdentities({ workspaceId: ws, excludeRetired: true, client: db })).pagination.total, 0);
    const observedRetired = await listCertificateIdentities({ workspaceId: ws,
      excludeRetired: true, includeObservedRetired: true, client: db });
    assert.equal(observedRetired.pagination.total, 1);
    assert.equal(observedRetired.items[0].lifecycleDisplay, "Decommissioned · Still observed");
    assert.equal((await listCertificateIdentities({ workspaceId: ws, status: "active",
      includeObservedRetired: true, client: db })).pagination.total, 0);
    await stopManagingSource({ workspaceId: ws, periodId: (await period(mc)).id, client: db });
    const observedAfterStop = await listCertificateIdentities({ workspaceId: ws,
      excludeRetired: true, includeObservedRetired: true, unmanaged: false, client: db });
    assert.equal(observedAfterStop.pagination.total, 1);
    assert.equal(observedAfterStop.items[0].lifecycleStatus, "decommissioned");
    assert.equal(observedAfterStop.items[0].managed, false);
  });
  it("late claimed results cannot update a re-added provisioning source or a rotated active source", async () => {
    const {
      reconcileProvisionedCertificate,
      refreshRenewedCertificateEvidence,
    } = require("./helpers/authenticated-agent-dispatch")._test;
    const ws = await workspace(),
      provisional = await source(ws, null, {
        status: "provisioning",
        source: "agent_issuance",
      });
    const issued = await job(ws, provisional, "claimed", "issue");
    await stopManagingSource({
      workspaceId: ws,
      periodId: (await period(provisional)).id,
      client: db,
    });
    await readdManagingSource({
      workspaceId: ws,
      managedCertificateId: provisional.id,
      renewalProfileId: null,
      automationEnabled: false,
      client: db,
    });
    const active = await source(ws, A, { status: "active" }),
      renewed = await job(ws, active, "claimed");
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=$3 WHERE id=$1",
      [active.id, B, time(25)],
    );
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      assert.equal(
        await reconcileProvisionedCertificate({
          client,
          workspaceId: ws,
          job: issued,
        }),
        null,
      );
      assert.equal(
        await refreshRenewedCertificateEvidence({
          client,
          workspaceId: ws,
          job: renewed,
        }),
        null,
      );
      await client.query("COMMIT");
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
    assert.equal(
      (
        await db.query(
          "SELECT status,token_id,fingerprint_sha256 FROM managed_certificates WHERE id=$1",
          [provisional.id],
        )
      ).rows[0].status,
      "provisioning",
    );
    assert.equal(
      (await period(active)).current_identity_id,
      (await identity(ws, B)).id,
    );
    assert.equal(
      (
        await db.query(
          "SELECT status,needs_operator_reconciliation FROM certificate_jobs WHERE id=$1",
          [issued.id],
        )
      ).rows[0].status,
      "claimed",
    );
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM tokens WHERE workspace_id=$1",
          [ws],
        )
      ).rows[0].n,
      0,
    );
  });
  it("filters grouped inventory by Windows observation source", async () => {
    const ws = await workspace();
    const mc = await source(ws, A, { source: "import" });
    const target = (await db.query(`INSERT INTO certificate_targets(workspace_id,name,target_type)
      VALUES($1,'Windows host','host') RETURNING id`, [ws])).rows[0].id;
    await db.query(`INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,source,observed_fingerprint_sha256,observed_at)
      VALUES($1,$2,$3,'agent_windows',$4,NOW())`, [ws, mc.id, target, A]);
    const page = await listCertificateIdentities({ workspaceId: ws, source: "agent_windows", client: db });
    assert.equal(page.pagination.total, 1);
    assert.equal(page.items[0].managedCertificateId, mc.id);
  });

  it("keeps an active renewal profile representative when later discovery observes the same leaf", async () => {
    const ws = await workspace();
    const issued = await source(ws, A, { source: "agent_issuance", status: "active" });
    const profileId = (await db.query(
      "INSERT INTO certificate_profiles(workspace_id,name) VALUES($1,'Issued certificate renewal') RETURNING id",
      [ws],
    )).rows[0].id;
    await db.query("UPDATE managed_certificates SET profile_id=$2 WHERE id=$1", [issued.id, profileId]);
    const discovered = await source(ws, A);
    const identityId = (await identity(ws, A)).id;
    for (const filter of [{}, { identityId }]) {
      const page = await listCertificateIdentities({ workspaceId: ws, client: db, ...filter });
      assert.equal(page.pagination.total, 1);
      assert.equal(page.items[0].managedCertificateId, issued.id);
      assert.equal(page.items[0].profileId, profileId);
      assert.equal(page.items[0].sourceCount, 2);
    }
    await stopManagingSource({ workspaceId: ws, periodId: (await period(issued)).id, client: db });
    const stopped = await listCertificateIdentities({ workspaceId: ws, identityId, client: db });
    assert.equal(stopped.items[0].managedCertificateId, discovered.id);
    assert.equal(stopped.items[0].profileId, null, "A stopped profile cannot override an active source");
  });

  it("matches only the owning identity when a certificate source rotates", async () => {
    const ws = await workspace();
    const first = await source(ws, A, { name: "rotate.example" });
    await source(ws, A, { name: "rotate.example" });
    await db.query("UPDATE managed_certificates SET serial_number='0123ABCD' WHERE id=$1", [first.id]);
    await db.query(
      `UPDATE managed_certificates SET fingerprint_sha256=$2, serial_number='DE:AD:01:23:45:67',
         identity_observed_at=clock_timestamp() WHERE id=$1`,
      [first.id, B],
    );

    async function matches(q, expected, options = {}) {
      const page = await listCertificateIdentities({ workspaceId: ws, q, client: db, ...options });
      assert.equal(page.pagination.total, expected.length, q);
      assert.deepEqual(page.items.map(item => item.fingerprintSha256).sort(), expected, q);
    }
    for (const q of [B, "BBBBBB", "bb:bb:bb", "DE:AD:01:23:45:67", "dead01234567", "DE AD 01 23 45 67"]) {
      await matches(q, [B]);
    }
    await matches("0123abcd", [A]);
    await matches(A, [A]);
    await matches("rotate.example", [A, B]);
    await matches("DE:AD:01:23:45:67", [], { restrictedSearch: true });
    await matches("BB:BB:BB", [B], { restrictedSearch: true });
    await matches("xyz-bbbbbb", []);
    await matches("BB-BB-BB", [B], { unmanaged: false, limit: 1 });
    await matches("01:23:AB:CD", [A], { unmanaged: false });
    await matches(B, [], { workspaceId: await workspace() });
  });

  it("tracks separately issued certificates while keeping their common organization label", async () => {
    const ws = await workspace();
    const observed = [[A, "01"], [B, "02"]].map(([fingerprintSha256, serialNumber]) =>
      discovery.certificateFor({
        fingerprintSha256,
        publicCertificate: {
          subject: "O=Example Devices",
          issuer: "CN=Fixture Issuer",
          serialNumber,
          notAfter: "2030-06-20T00:00:00Z",
          subjectAltNames: [],
        },
      }),
    );
    const tokenIds = [];
    for (const certificate of observed) {
      const options = { workspaceId: ws, source: "agent_filesystem", sourceRef: randomUUID() };
      const tokenId = await ensureManagedCertificateToken(db, certificate, options);
      await upsertManagedCertificateByMonitorSource(db, certificate, { ...options, tokenId }, 0);
      tokenIds.push(tokenId);
    }
    assert.notEqual(tokenIds[0], tokenIds[1]);
    assert.equal(await ensureManagedCertificateToken(db, observed[0], { workspaceId: ws }), tokenIds[0]);
    const { rows } = await db.query(
      "SELECT name, domains, serial_number FROM tokens WHERE workspace_id=$1 ORDER BY serial_number",
      [ws],
    );
    assert.deepEqual(rows, [
      { name: "Example Devices", domains: [], serial_number: "01" },
      { name: "Example Devices", domains: [], serial_number: "02" },
    ]);
  });

  it("uses the current public name for viewer search and keeps the past label searchable by managers", async () => {
    const ws = await workspace();
    await source(ws, A, { name: "Current certificate name" });
    const current = await identity(ws, A);
    await db.query(
      "UPDATE certops_identity_detail_history SET certificate_details = certificate_details || $3::jsonb WHERE workspace_id=$1 AND identity_id=$2",
      [ws, current.id, JSON.stringify({ commonName: "Earlier inventory label", subjectAltNames: ["archive.example.test"] })],
    );
    const matches = (q, canReadTopology = false) =>
      listCertificateIdentities({ workspaceId: ws, q, canReadTopology, client: db });
    assert.equal((await matches("current certificate")).items[0].identityId, current.id);
    assert.equal((await matches("archive.example.test")).items[0].identityId, current.id);
    assert.equal((await matches("earlier inventory")).pagination.total, 0);
    assert.equal((await matches("earlier inventory", true)).items[0].identityId, current.id);
  });

  it("searches every associated managed certificate's public properties", async () => {
    const ws = await workspace();
    const first = await source(ws, A, { name: "primary" });
    const other = await source(ws, A, { name: "secondary" });
    await db.query(`UPDATE managed_certificates SET subject_alt_names=ARRAY['alt.search.test'],
      serial_number='serial-search-123', public_key_algorithm='ecdsa-search',
      public_key_size=384, key_mode='agent-local', key_reference='file://private-topology-marker' WHERE id=$1`, [other.id]);
    for (const q of [first.id, other.id, "alt.search.test", "serial-search-123", "ecdsa-search", "384", "agent-local"]) {
      const page = await listCertificateIdentities({ workspaceId: ws, q, client: db });
      assert.equal(page.pagination.total, 1, q);
      assert.equal(page.items[0].identityId, (await identity(ws, A)).id);
    }
    assert.equal((await listCertificateIdentities({ workspaceId: await workspace(), q: other.id, client: db })).pagination.total, 0);
    assert.equal((await listCertificateIdentities({ workspaceId: ws, q: 'private-topology-marker', client: db })).pagination.total, 0);
    assert.equal((await listCertificateIdentities({ workspaceId: ws, q: 'private-topology-marker', canReadTopology: true, client: db })).pagination.total, 1);
  });

  it("transfers several tokens with managed certificate histories atomically", async () => {
    const { transferTokenAssociations } = require("../../apps/api/services/workspaceTokenTransfer");
    const from = await workspace(), to = await workspace();
    const t1 = await token(from), t2 = await token(from);
    const one = await source(from, A, { tokenId: t1 });
    const two = await source(from, B, { tokenId: t2 });
    const j1 = await job(from, one, "succeeded"), j2 = await job(from, two);
    const issuer = (await db.query(`INSERT INTO certificate_issuers(workspace_id,kind,name) VALUES($1,'adcs','Transfer CA') RETURNING id`, [from])).rows[0].id;
    const enrollment = (await db.query(`INSERT INTO certificate_enrollments(workspace_id,certificate_id,issuer_id,issuer_version,state,snapshot_bytes,snapshot_sha256,deploy_target,current_job_id)
      VALUES($1,$2,$3,1,'installed','snapshot',$4,'{}',$5) RETURNING id`, [from,one.id,issuer,A,j1.id])).rows[0].id;
    await db.query("UPDATE certificate_jobs SET enrollment_id=$1 WHERE id=$2", [enrollment,j1.id]);
    for (const j of [j1, j2]) {
      await db.query(`INSERT INTO certops_agent_log_job_state(workspace_id,job_id,next_ingest_order) VALUES($1,$2,7)`, [from, j.id]);
      const claim = randomUUID();
      await db.query(`INSERT INTO certops_agent_log_stream(workspace_id,job_id,claim_id,agent_id,attempt_number,status)
        VALUES($1,$2,$3,$4,1,'final')`, [from, j.id, claim, randomUUID()]);
      await db.query(`INSERT INTO certops_agent_job_log(workspace_id,job_id,claim_id,seq,ts,level,step,message,fields,content_hash,ingest_order)
        VALUES($1,$2,$3,1,NOW(),'info','verify','Certificate verified','{"result":"verified"}',$4,7)`, [from,j.id,claim,A]);
    }
    const c = await db.connect();
    try {
      await c.query("BEGIN");
      const result = await transferTokenAssociations(c, { tokenIds: [t1,t2], fromWorkspaceId: from, toWorkspaceId: to, targetOwnerId: userId });
      assert.equal(result.movedCertificates, 2);
      await c.query("COMMIT");
    } finally { await c.query("ROLLBACK"); c.release(); }
    assert.equal((await listCertificateIdentities({ workspaceId: to, client: db })).pagination.total, 2);
    assert.equal((await db.query("SELECT COUNT(*)::int n FROM tokens WHERE workspace_id=$1", [to])).rows[0].n, 2);
    assert.equal((await db.query("SELECT COUNT(*)::int n FROM certops_agent_log_stream WHERE workspace_id=$1", [to])).rows[0].n, 2);
    assert.equal((await db.query("SELECT SUM(next_ingest_order)::int n FROM certops_agent_log_job_state WHERE workspace_id=$1", [to])).rows[0].n, 14);
    const logs = (await db.query("SELECT message,fields,ingest_order FROM certops_agent_job_log WHERE workspace_id=$1", [to])).rows;
    assert.equal(logs.length, 2);
    assert(logs.every(row => row.message === "Certificate verified" && row.fields.result === "verified" && Number(row.ingest_order) === 7));
    assert.equal((await db.query("SELECT enrollment_id FROM certificate_jobs WHERE id=$1", [j1.id])).rows[0].enrollment_id, null);
    assert.equal((await db.query("SELECT workspace_id FROM certificate_enrollments WHERE id=$1", [enrollment])).rows[0].workspace_id, from);
  });

  it("refuses transfer during an active AD CS enrollment without moving any token", async () => {
    const { transferTokenAssociations } = require("../../apps/api/services/workspaceTokenTransfer");
    const from = await workspace(), to = await workspace(), tid = await token(from);
    const mc = await source(from, A, { tokenId: tid });
    const issuer = (await db.query(`INSERT INTO certificate_issuers(workspace_id,kind,name) VALUES($1,'adcs','Pending CA') RETURNING id`, [from])).rows[0].id;
    const enrollment = (await db.query(`INSERT INTO certificate_enrollments(workspace_id,certificate_id,issuer_id,issuer_version,state,snapshot_bytes,snapshot_sha256,deploy_target)
      VALUES($1,$2,$3,1,'pending_issuance','snapshot',$4,'{}') RETURNING id`, [from,mc.id,issuer,A])).rows[0].id;
    const c = await db.connect();
    try {
      await c.query("BEGIN");
      await assert.rejects(transferTokenAssociations(c, { tokenIds: [tid], fromWorkspaceId: from, toWorkspaceId: to }),
        error => error.code === 'TRANSFER_CONFLICT' && error.details[0].enrollment_id === enrollment);
      await c.query("ROLLBACK");
    } finally { await c.query("ROLLBACK"); c.release(); }
    assert.equal((await db.query("SELECT workspace_id FROM tokens WHERE id=$1", [tid])).rows[0].workspace_id, from);
  });

  it("workspace transfers deduplicate independently, retain closed provenance and admit destination management", async () => {
    const from = await workspace(),
      to = await workspace(1),
      mc = await source(from, A);
    const identityA = await identity(from, A);
    await retireCertificateIdentity({
      workspaceId: from,
      identityId: identityA.id,
      expectedFingerprintSha256: A,
      status: "revoked",
      reason: "Old fingerprint",
      client: db,
    });
    await db.query(
      "UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=$3 WHERE id=$1",
      [mc.id, B, time(25)],
    );
    await readdObservedSource(from, mc);
    await source(to, B);
    const original = await period(mc),
      pending = await job(from, mc);
    await db.query(
      "SELECT certops_transfer_management_sources($1,$2,$3::uuid[])",
      [from, to, [mc.id]],
    );
    assert.equal(
      (
        await db.query(
          "SELECT workspace_id FROM managed_certificates WHERE id=$1",
          [mc.id],
        )
      ).rows[0].workspace_id,
      to,
    );
    assert(
      (
        await db.query(
          "SELECT ended_at FROM certops_management_periods WHERE id=$1",
          [original.id],
        )
      ).rows[0].ended_at,
    );
    assert.equal((await identity(from, A)).lifecycle_status, "revoked");
    assert.equal((await identity(to, A)).lifecycle_status, "revoked");
    assert.equal((await identity(to, B)).lifecycle_status, "active");
    assert.equal(await countActiveManagedCertificatesWithClient(db, to), 1);
    assert.equal(
      (
        await db.query(
          "SELECT workspace_id,status FROM certificate_jobs WHERE id=$1",
          [pending.id],
        )
      ).rows[0].workspace_id,
      to,
    );
    const detail = (
      await listCertificateIdentities({
        workspaceId: from,
        identityId: (await identity(from, B)).id,
        client: db,
      })
    ).items[0];
    assert.equal(detail.managed, false);
    assert.equal(detail.tokenId, null);
    assert.equal(detail.keyReference, null);
    assert(detail.sources.length);
    await db.query("DELETE FROM workspaces WHERE id=$1", [from]);
    assert(await identity(to, B));
    await db.query("DELETE FROM workspaces WHERE id=$1", [to]);
  });
  it("workspace transfer preserves source snapshots without hydrating destination token or source data", async () => {
    const from = await workspace(),
      to = await workspace(1),
      tid = await token(from),
      mc = await source(from, A, { tokenId: tid }),
      original = await period(mc),
      identityA = await identity(from, A);
    await source(to, A);
    const before = (
      await listCertificateIdentities({
        workspaceId: from,
        identityId: identityA.id,
        client: db,
      })
    ).items[0];
    assert.equal(before.sources[0].tokenId, tid);
    await db.query(
      "SELECT certops_transfer_management_sources($1,$2,$3::uuid[])",
      [from, to, [mc.id]],
    );
    await db.query("UPDATE tokens SET workspace_id=$2 WHERE id=$1", [tid, to]);
    const destinationRef = `destination-${randomUUID()}`;
    await db.query(
      "UPDATE managed_certificates SET source_ref=$2,name=$2 WHERE id=$1",
      [mc.id, destinationRef],
    );
    for (const selectedIdentity of [undefined, identityA.id]) {
      const certificate = (
        await listCertificateIdentities({
          workspaceId: from,
          identityId: selectedIdentity,
          client: db,
        })
      ).items[0];
      assert.equal(certificate.sourceCount, 1);
      assert.equal(certificate.managed, false);
      assert.equal(certificate.tokenId, null);
      assert.equal(certificate.sources[0].periodId, original.id);
      assert.equal(certificate.sources[0].managedCertificateId, mc.id);
      assert.equal(certificate.sources[0].source, original.source);
      assert.equal(certificate.sources[0].sourceRef, original.source_ref);
      assert.equal(certificate.sources[0].tokenId, null);
      assert.equal(certificate.sources[0].currentIdentityId, identityA.id);
      assert.equal(certificate.sources[0].endedReason, "workspace_transfer");
      assert(certificate.sources[0].endedAt);
      assert(certificate.sources.every((source) => source.tokenId === null));
      assert(!JSON.stringify(certificate).includes(destinationRef));
    }
    const destinationIdentity = await identity(to, A);
    const destination = (
      await listCertificateIdentities({
        workspaceId: to,
        identityId: destinationIdentity.id,
        client: db,
      })
    ).items[0];
    assert.equal(destination.managed, true);
    assert.equal(destination.tokenId, tid);
    assert.equal(destination.activeSourceCount, 2);
    const currentSource = destination.sources.find(
      (source) => source.managedCertificateId === mc.id && !source.endedAt,
    );
    assert(currentSource);
    assert.equal(currentSource.tokenId, tid);
    assert.equal(currentSource.currentIdentityId, destinationIdentity.id);
    assert.notEqual(currentSource.periodId, original.id);
    assert.equal(await countActiveManagedCertificatesWithClient(db, to), 1);
    assert.equal(
      (await db.query("SELECT workspace_id FROM tokens WHERE id=$1", [tid]))
        .rows[0].workspace_id,
      to,
    );
    const stopped = await stopManagingSource({
      workspaceId: from,
      periodId: original.id,
      client: db,
    });
    assert(stopped.endedAt);
    assert.equal(stopped.runningJobs, 0);
  });
  it("workspace transfer rolls back completely on quota denial or in-flight work", async () => {
    const from = await workspace(),
      to = await workspace(0),
      mc = await source(from, A),
      original = await period(mc);
    await assert.rejects(
      db.query("SELECT certops_transfer_management_sources($1,$2,$3::uuid[])", [
        from,
        to,
        [mc.id],
      ]),
      { detail: "CERTOPS_MANAGED_CERT_LIMIT" },
    );
    assert.equal((await period(mc)).ended_at, null);
    assert.equal(
      (
        await db.query(
          "SELECT workspace_id FROM managed_certificates WHERE id=$1",
          [mc.id],
        )
      ).rows[0].workspace_id,
      from,
    );
    await job(from, mc, "claimed");
    await assert.rejects(
      db.query("SELECT certops_transfer_management_sources($1,$2,$3::uuid[])", [
        from,
        to,
        [mc.id],
      ]),
      { code: "55000" },
    );
    assert.equal((await period(mc)).id, original.id);
  });
  it("source detail retains every historical period beyond the list summary limit", async () => {
    const ws = await workspace(),
      mc = await source(ws, A);
    for (let n = 0; n < 22; n++) {
      await stopManagingSource({
        workspaceId: ws,
        periodId: (await period(mc)).id,
        client: db,
      });
      await readdManagingSource({
        workspaceId: ws,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: false,
        client: db,
      });
    }
    const list = (
      await listCertificateIdentities({ workspaceId: ws, client: db })
    ).items[0];
    const detail = (
      await listCertificateIdentities({
        workspaceId: ws,
        identityId: (await identity(ws, A)).id,
        client: db,
      })
    ).items[0];
    assert.equal(list.sources.length, 20);
    assert.equal(list.sourceCount, 23);
    assert.equal(list.activeSourceCount, 1);
    assert.equal(detail.sources.length, 23);
  });
  it("identity and legacy retirement helpers preserve a caller-owned PostgreSQL transaction", async () => {
    const {
      retireManagedCertificate,
    } = require("../../apps/api/services/certops/inventory");
    const ws = await workspace(),
      mc = await source(ws, A),
      identityA = await identity(ws, A);
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      const result = await retireManagedCertificate(client, {
        workspaceId: ws,
        certificateId: mc.id,
        status: "revoked",
        reason: "Uncommitted retirement",
      });
      assert.equal(result.lifecycleStatus, "revoked");
      assert.equal(
        (
          await client.query(
            "SELECT lifecycle_status FROM certops_certificate_identities WHERE id=$1",
            [identityA.id],
          )
        ).rows[0].lifecycle_status,
        "revoked",
      );
      assert.equal((await identity(ws, A)).lifecycle_status, "active");
      await client.query("ROLLBACK");
      assert.equal((await identity(ws, A)).lifecycle_status, "active");
      await client.query("BEGIN");
      await stopManagingSource({
        workspaceId: ws,
        periodId: (await period(mc)).id,
        client,
      });
      await readdManagingSource({
        workspaceId: ws,
        managedCertificateId: mc.id,
        renewalProfileId: null,
        automationEnabled: false,
        client,
      });
      await client.query("ROLLBACK");
      assert.equal(
        (
          await db.query(
            "SELECT COUNT(*)::int n FROM certops_management_periods WHERE managed_certificate_id=$1",
            [mc.id],
          )
        ).rows[0].n,
        1,
      );
      assert.equal((await period(mc)).ended_at, null);
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  });
  it("fingerprint-only instance changes create normalized identities without moving management", async () => {
    const ws = await workspace(),
      mc = await source(ws, A);
    const observed = await observation(ws, mc, A, time(5));
    const newer = time(15);
    await db.query(
      "UPDATE certificate_instances SET observed_at=$2 WHERE id=$1",
      [observed.id, newer],
    );
    const slots = await db.query(
      "SELECT captured_at FROM certops_slot_observations WHERE workspace_id=$1 AND fingerprint_sha256=$2",
      [ws, A],
    );
    assert.equal(slots.rowCount, 1);
    assert.equal(
      new Date(slots.rows[0].captured_at).toISOString(),
      newer.toISOString(),
    );
    assert.equal(await identity(ws, B), undefined);
    const updated = await db.query(
      "UPDATE certificate_instances SET observed_fingerprint_sha256=$2 WHERE id=$1 RETURNING observed_fingerprint_sha256",
      [observed.id, ` ${B.toUpperCase().match(/../g).join(":")} `],
    );
    assert.equal(updated.rows[0].observed_fingerprint_sha256, B);
    assert.equal((await identity(ws, B)).lifecycle_status, "active");
    assert.equal(
      (await period(mc)).current_identity_id,
      (await identity(ws, A)).id,
    );
  });
  it("v63 reruns after workspace erasure without attributing orphaned audit fingerprints", async () => {
    await db.query(
      "INSERT INTO audit_events(action,metadata) VALUES('CERTOPS_CERTIFICATE_RETIRED',$1::jsonb)",
      [
        JSON.stringify({
          fingerprintSha256: "f4".repeat(32),
          status: "revoked",
        }),
      ],
    );
    const beforeCount = (
      await db.query(
        "SELECT COUNT(*)::int n FROM certops_certificate_identities",
      )
    ).rows[0].n;
    await db.query(migrations.find((m) => m.version === 63).sql);
    await db.query(migrations.find((m) => m.version === 64).sql);
    await db.query(migrations.find((m) => m.version === 65).sql);
    await db.query(migrations.find((m) => m.version === 73).postCommitSql);
    await db.query(migrations.find((m) => m.version === 139).sql);
    assert.equal(
      (
        await db.query(
          "SELECT COUNT(*)::int n FROM certops_certificate_identities",
        )
      ).rows[0].n,
      beforeCount,
    );
  });
});
