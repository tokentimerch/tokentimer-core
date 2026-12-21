"use strict";
const { test, after } = require("node:test");
const assert = require("node:assert/strict");
const { pool } = require("../../apps/api/db/database");
const { listRenewalAlertTimeline } = require("../../apps/api/services/certops/renewalAlertTimeline");
const { queueCertRenewalFailedAlert } = require("../../apps/api/services/certops/renewalFailureAlerts");

after(async () => pool.end());

test("projects isolated renewal records and enforces workspace and operation scope", async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`CREATE TEMP TABLE certificate_jobs (id uuid, workspace_id uuid, operation text);
      CREATE TEMP TABLE certops_outbox (id uuid, workspace_id uuid, event_type text, dedupe_key text, status text, outcome_reason text, created_at timestamptz, updated_at timestamptz);
      CREATE TEMP TABLE alert_queue (id integer, alert_key text, status text, created_at timestamp, updated_at timestamp);
      CREATE TEMP TABLE certificate_job_log (id uuid, workspace_id uuid, job_id uuid, event_type text, message text, metadata jsonb, created_by_user_id integer, created_by_api_token_id uuid, created_at timestamptz);
      CREATE TEMP TABLE alert_delivery_log (id integer, alert_queue_id integer, workspace_id uuid, channel text, status text, sent_at timestamp, metadata jsonb, error_message text)`);
    const workspace = "11111111-1111-4111-8111-111111111111";
    const other = "22222222-2222-4222-8222-222222222222";
    const job = "33333333-3333-4333-8333-333333333333";
    await client.query("INSERT INTO certificate_jobs VALUES ($1,$2,'renew')", [job, workspace]);
    await client.query("INSERT INTO certops_outbox VALUES ($1,$2,'renewal_alert_requested',$3,'succeeded',NULL,now(),now())", ["44444444-4444-4444-8444-444444444444", workspace, job]);
    await client.query("INSERT INTO alert_queue VALUES (1,$1,'partial',now(),now())", [`cert_renewal_failed:${job}`]);
    await client.query("INSERT INTO alert_delivery_log VALUES (1,1,$1,'email','success',now(),$2::jsonb,NULL), (2,1,$3,'email','failed',now(),'{}',NULL)", [workspace, JSON.stringify({ renewalAlertGroups: [{ id: "g", name: "Original" }], recipient: "private" }), other]);
    const items = await listRenewalAlertTimeline({ client, workspaceId: workspace, jobId: job });
    assert.deepEqual(items.map(item => item.eventType), ["alert.requested", "alert.queued", "alert.state", "alert.delivery"]);
    assert.equal(items[0].createdAt.toISOString(), items[1].createdAt.toISOString());
    assert.equal(items[0].createdAt.toISOString(), items[2].createdAt.toISOString());
    assert.equal(items[0].createdAt.toISOString(), items[3].createdAt.toISOString());
    assert.match(items[3].message, /Original/);
    assert.doesNotMatch(JSON.stringify(items), /private/);
    assert.deepEqual(await listRenewalAlertTimeline({ client, workspaceId: other, jobId: job }), []);
    await client.query(`INSERT INTO certificate_job_log VALUES ($1,$2,$3,'job.progress','Renewal alert queued',$4::jsonb,NULL,NULL,now())`, ["55555555-5555-4555-8555-555555555555", workspace, job, JSON.stringify({ renewalAlert: "queued", groups: [{ id: "g", name: "Original" }], channels: ["email"] })]);
    const before = await listRenewalAlertTimeline({ client, workspaceId: workspace, jobId: job });
    await client.query("UPDATE certops_outbox SET status='skipped', outcome_reason='no_recipient'");
    const skipped = await listRenewalAlertTimeline({ client, workspaceId: workspace, jobId: job });
    assert.equal(skipped.find(item => item.eventType === "alert.skipped").createdAt.toISOString(), items[0].createdAt.toISOString());
    await client.query("DELETE FROM certops_outbox");
    await client.query("DELETE FROM alert_queue");
    const retained = await listRenewalAlertTimeline({ client, workspaceId: workspace, jobId: job });
    assert.deepEqual(retained.map(item => item.eventType), ["alert.queued"]);
    assert.equal(retained[0].id, before.find(item => item.eventType === "alert.queued").id);
    assert.match(retained[0].message, /Original/);
    assert.equal(retained[0].createdAt.toISOString(), items[0].createdAt.toISOString());
    await client.query("UPDATE certificate_jobs SET operation='issue'");
    assert.deepEqual(await listRenewalAlertTimeline({ client, workspaceId: workspace, jobId: job }), []);
  } finally {
    await client.query("ROLLBACK");
    client.release();
  }
});

test("queue and historical context are atomic and replay remains deduplicated after queue retention", async () => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`CREATE TEMP TABLE alert_queue (id integer GENERATED ALWAYS AS IDENTITY, user_id integer, token_id integer, alert_key text UNIQUE, threshold_days integer, due_date date, channels jsonb, status text);
      CREATE TEMP TABLE certificate_job_log (id uuid DEFAULT gen_random_uuid(), workspace_id uuid, job_id uuid, event_type text, message text, metadata jsonb, created_by_user_id integer, created_by_api_token_id uuid)`);
    const workspaceId = "11111111-1111-4111-8111-111111111111";
    const jobId = "33333333-3333-4333-8333-333333333333";
    let forceConflict = false;
    const db = { query: async (sql, args) => {
      if (sql.includes("FROM managed_certificates")) return { rows: [{ id: "cert", token_id: 77, status: "active" }] };
      if (sql.includes("FROM workspace_memberships")) return { rows: [{ user_id: 5 }] };
      if (sql.includes("FROM workspace_settings")) return { rows: [{ email_alerts_enabled: true, contact_groups: [{ id: "g", name: "Original", email_contact_ids: ["c"] }], default_contact_group_id: "g", webhook_urls: [] }] };
      if (sql.includes("FROM token_contact_groups")) return { rows: [] };
      if (forceConflict && sql.includes("SELECT id::text FROM alert_queue")) return { rows: [] };
      return client.query(sql, args);
    } };
    const args = { client: db, workspaceId, job: { id: jobId, operation: "renew", subject_type: "managed_certificate", subject_id: "cert" } };
    assert.equal((await queueCertRenewalFailedAlert(args)).queued, true);
    forceConflict = true;
    assert.equal((await queueCertRenewalFailedAlert(args)).reason, "already_queued");
    forceConflict = false;
    await client.query("DELETE FROM alert_queue");
    assert.equal((await queueCertRenewalFailedAlert(args)).reason, "already_queued");
    const rows = await client.query("SELECT metadata FROM certificate_job_log");
    assert.equal(rows.rowCount, 1);
    assert.equal(rows.rows[0].metadata.groups[0].name, "Original");
    assert.equal((await client.query("SELECT * FROM alert_queue")).rowCount, 0);
  } finally {
    await client.query("ROLLBACK");
    client.release();
  }
});
