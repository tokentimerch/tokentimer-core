"use strict";

// Runs the delivery worker against a fully migrated application database.
// Start Postgres first:
//   docker run --name tt-rv-worker-pg -e POSTGRES_USER=tokentimer -e POSTGRES_PASSWORD=password -e POSTGRES_DB=tokentimer_delivery_worker -p 54330:5432 -d postgres:16

process.env.NODE_ENV = "test";
process.env.DB_HOST = process.env.DELIVERY_WORKER_DB_HOST || "127.0.0.1";
process.env.DB_PORT = process.env.DELIVERY_WORKER_DB_PORT || "54330";
process.env.DB_NAME = process.env.DELIVERY_WORKER_DB_NAME || "tokentimer_delivery_worker";
process.env.DB_USER = process.env.DELIVERY_WORKER_DB_USER || "tokentimer";
process.env.DB_PASSWORD = process.env.DELIVERY_WORKER_DB_PASSWORD || "password";
process.env.TT_DEPLOYMENT = "self-hosted";
process.env.RECIPIENT_VERIFICATION_MODE = "enforce";
process.env.RECIPIENT_FINGERPRINT_SECRET = "delivery-worker-ledger-test-secret";
delete process.env.DB_SSL;
delete process.env.ENABLE_METRICS;

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const test = require("node:test");
const { Pool } = require("pg");
const verification = require("../../packages/recipient-verification");
const { currentWorkspaceAccessSql } = require("../../apps/api/services/rbac");

const ROOT = path.join(__dirname, "..", "..");
let hookServer = null;
const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  max: 4,
});

function migrate() {
  const result = spawnSync(process.execPath, ["apps/api/migrations/migrate.js"], {
    cwd: ROOT,
    env: process.env,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(result.stderr || result.stdout || `migrate exited ${result.status}`);
  }
}

async function createWorkspace(label, { contact, group, webhooks }) {
  const user = await pool.query(
    `INSERT INTO users (email, display_name, auth_method, password_hash, email_verified)
     VALUES ($1, $2, 'local', 'hash', true)
     RETURNING id`,
    [`ledger-worker-${label}-${Date.now()}@example.com`, label],
  );
  const userId = user.rows[0].id;
  const workspaceId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO workspaces (id, name, plan, created_by) VALUES ($1, $2, 'oss', $3)`,
    [workspaceId, label, userId],
  );
  await pool.query(
    `INSERT INTO workspace_memberships (user_id, workspace_id, role, invited_by)
     VALUES ($1, $2, 'admin', $1)`,
    [userId, workspaceId],
  );
  const contactId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO workspace_contacts (id, workspace_id, first_name, last_name, phone_e164, details)
     VALUES ($1, $2, 'Ada', 'Lovelace', $3, $4::jsonb)`,
    [contactId, workspaceId, contact.phone || null, JSON.stringify({ email: contact.email || null })],
  );
  if (contact.verification) {
    const normalized = verification.normalizeDestination(contact.verification.channel, contact.verification.destination);
    await pool.query(
      `INSERT INTO contact_channel_verifications
         (workspace_id, contact_id, channel, destination_normalized, destination_fingerprint, status, opted_out_at, opt_out_method)
       VALUES ($1, $2, $3, $4, $5, $6, NOW(), 'recipient')`,
      [
        workspaceId,
        contactId,
        contact.verification.channel,
        normalized.value,
        verification.destinationFingerprint(contact.verification.channel, normalized.value),
        contact.verification.status,
      ],
    );
  }
  await pool.query(
    `INSERT INTO workspace_settings
       (workspace_id, contact_groups, default_contact_group_id, webhook_urls, email_alerts_enabled,
        webhooks_alerts_enabled, alert_thresholds, delivery_window_start, delivery_window_end, delivery_window_tz)
     VALUES ($1, $2::jsonb, $3, $4::jsonb, true, true, $5::jsonb, '00:00', '23:59', 'UTC')`,
    [
      workspaceId,
      JSON.stringify([{ id: "default", name: "Default", ...group }]),
      "default",
      JSON.stringify(webhooks),
      JSON.stringify([7]),
    ],
  );
  const token = await pool.query(
    `INSERT INTO tokens (user_id, workspace_id, created_by, name, expiration, type, category)
     VALUES ($1, $2, $1, $3, CURRENT_DATE + INTERVAL '7 days', 'api_key', 'general')
     RETURNING id`,
    [userId, workspaceId, label],
  );
  const tokenId = token.rows[0].id;
  await pool.query(
    `INSERT INTO token_contact_groups (token_id, workspace_id, contact_group_id)
     VALUES ($1, $2, 'default')`,
    [tokenId, workspaceId],
  );
  return { userId, workspaceId, contactId, tokenId };
}

async function enqueue(row, channels) {
  const inserted = await pool.query(
    `INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
     VALUES ($1, $2, $3, 7, CURRENT_DATE, $4::jsonb, 'pending')
     RETURNING id`,
    [row.userId, row.tokenId, `ledger-worker:${row.tokenId}:${crypto.randomUUID()}`, JSON.stringify(channels)],
  );
  return inserted.rows[0].id;
}

async function loadAlert(id) {
  const result = await pool.query(
    `SELECT id, user_id, status, attempts, channels, error_message, delivery_claim_id, next_attempt_at
       FROM alert_queue WHERE id = $1`,
    [id],
  );
  return result.rows[0];
}

function retryAccessSql() {
  return `${currentWorkspaceAccessSql(`COALESCE(
        (SELECT t.workspace_id FROM tokens t WHERE t.id = aq.token_id),
        (SELECT ca.workspace_id FROM certops_agents ca WHERE ca.id = aq.certops_agent_id)
      )`, "$3")} OR (aq.token_id IS NULL AND aq.certops_agent_id IS NULL)`;
}

function applyRetry(alert, channels, userId = alert.user_id) {
  return pool.query(
    verification.manualRetryUpdateSql(retryAccessSql(), "aq.id, aq.channels, aq.delivery_claim_id, aq.status"),
    [
      JSON.stringify(channels),
      alert.id,
      userId,
      alert.status,
      JSON.stringify(alert.channels),
      alert.delivery_claim_id,
    ],
  );
}

function startWebhookServer() {
  const routes = new Map();
  const hits = [];
  let openHold = () => {};
  const hold = new Promise((resolve) => {
    openHold = resolve;
  });
  const server = http.createServer((req, res) => {
    const pathName = String(req.url || "/").split("?")[0];
    hits.push(pathName);
    if (pathName === "/hold") {
      hold.then(() => {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      });
      return;
    }
    const queue = routes.get(pathName) || [404];
    const status = queue.length > 1 ? queue.shift() : queue[0];
    res.writeHead(status, { "content-type": "text/plain" });
    res.end(status >= 200 && status < 300 ? "ok" : "no");
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        server,
        port: server.address().port,
        hits,
        route(pathName, statuses) {
          routes.set(pathName, statuses.slice());
        },
        releaseHold() {
          openHold();
        },
      });
    });
  });
}

test("delivery worker records ledger outcomes and notifications on a migrated database", async () => {
  migrate();
  const hook = await startWebhookServer();
  hookServer = hook.server;
  hook.route("/permanent", [404]);
  await pool.query(
    `DELETE FROM alert_delivery_log
      WHERE alert_queue_id IN (SELECT id FROM alert_queue WHERE alert_key LIKE 'ledger-worker:%')`,
  );
  await pool.query("DELETE FROM alert_queue WHERE alert_key LIKE 'ledger-worker:%'");
  const mixed = await createWorkspace("mixed", {
    contact: { email: "unverified@example.com" },
    group: { email_contact_ids: [], webhook_names: ["Private"] },
    webhooks: [{ name: "Private", url: `http://127.0.0.1:${hook.port}/permanent`, kind: "generic" }],
  });
  await pool.query(
    `UPDATE workspace_settings
        SET contact_groups = $2::jsonb
      WHERE workspace_id = $1`,
    [mixed.workspaceId, JSON.stringify([{
      id: "default",
      name: "Default",
      email_contact_ids: [mixed.contactId],
      webhook_names: ["Private"],
    }])],
  );
  const transient = await createWorkspace("transient", {
    contact: { email: "nobody@example.com" },
    group: { webhook_names: ["Slack"] },
    webhooks: [{ name: "Slack", url: "https://hooks.slack.com/services/T0/B0/__fail__", kind: "slack" }],
  });
  const opted = await createWorkspace("opted", {
    contact: {
      phone: "+14155550100",
      verification: { channel: "whatsapp", destination: "+14155550100", status: "opted_out" },
    },
    group: { whatsapp_contact_ids: [] },
    webhooks: [],
  });
  await pool.query(
    `UPDATE workspace_settings SET contact_groups = $2::jsonb WHERE workspace_id = $1`,
    [opted.workspaceId, JSON.stringify([{
      id: "default",
      name: "Default",
      whatsapp_contact_ids: [opted.contactId],
    }])],
  );

  const mixedId = await enqueue(mixed, ["email", "webhooks"]);
  const transientId = await enqueue(transient, ["webhooks"]);
  const optedId = await enqueue(opted, ["whatsapp"]);

  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  const sender = async () => ({ success: true });
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });

  const mixedRow = await loadAlert(mixedId);
  assert.equal(mixedRow.status, "blocked");
  assert.equal(mixedRow.delivery_claim_id, null);
  assert.equal(mixedRow.channels.version, 1);
  assert.equal(mixedRow.channels.outcomes.email.state, "blocked");
  assert.equal(mixedRow.channels.outcomes.email.reason, "eligibility");
  assert.equal(mixedRow.channels.outcomes.webhooks.reason, "provider");
  assert.equal(mixedRow.channels.outcomes.webhooks.terminal, true);
  assert.deepEqual(mixedRow.channels.retry, []);
  assert.match(mixedRow.error_message, /NO_VERIFIED_RECIPIENTS/);
  assert.match(mixedRow.error_message, /PERMANENT_DELIVERY_FAILURE/);
  const mixedNotes = await pool.query(
    `SELECT type, message FROM operational_notifications
      WHERE workspace_id = $1 AND resolved_at IS NULL
      ORDER BY type`,
    [mixed.workspaceId],
  );
  const mixedTypes = mixedNotes.rows.map((row) => row.type).sort();
  assert.deepEqual(mixedTypes, ["delivery_unverified_recipients", "delivery_webhook_permanent"]);
  const unverified = mixedNotes.rows.find((row) => row.type === "delivery_unverified_recipients");
  assert.match(unverified.message, /confirmed/);
  assert.doesNotMatch(unverified.message, /webhook/i);

  const transientRow = await loadAlert(transientId);
  assert.equal(transientRow.status, "failed");
  assert.equal(transientRow.channels.version, 1);
  assert.deepEqual(transientRow.channels.retry, ["webhooks"]);
  assert.equal(transientRow.channels.outcomes.webhooks.terminal, false);
  const transientNotes = await pool.query(
    `SELECT type FROM operational_notifications WHERE workspace_id = $1`,
    [transient.workspaceId],
  );
  assert.deepEqual(transientNotes.rows, []);

  const optedRow = await loadAlert(optedId);
  assert.equal(optedRow.status, "blocked");
  assert.equal(optedRow.channels.outcomes.whatsapp.reason, "eligibility");
  assert.match(optedRow.error_message, /RECIPIENT_OPTED_OUT/);
  const optedNote = await pool.query(
    `SELECT message FROM operational_notifications
      WHERE workspace_id = $1 AND type = 'delivery_unverified_recipients'`,
    [opted.workspaceId],
  );
  assert.match(optedNote.rows[0].message, /opted out/);

  const listed = verification.publicDeliveryChannels(mixedRow.channels);
  assert.deepEqual(listed.map((row) => row.channel), ["email", "webhooks"]);
  assert.equal(listed[0].channel_state, "blocked");
  assert.equal(Object.hasOwn(listed[0], "endpoints"), false);

  const reconciled = verification.reconcileDeliveryChannels(transientRow.channels, ["webhooks"]);
  assert.equal(reconciled.changed, false);
  const wiped = await pool.query(
    `UPDATE alert_queue
        SET channels = $1, updated_at = NOW()
      WHERE id = $2
        AND status = ANY($3::text[])
        AND delivery_claim_id IS NULL
        AND channels = $4`,
    [JSON.stringify(["email"]), transientId, ["pending", "failed", "partial"], JSON.stringify({ version: 0 })],
  );
  assert.equal(wiped.rowCount, 0);
  const stillThere = await loadAlert(transientId);
  assert.equal(stillThere.channels.outcomes.webhooks.state, "failed");

  const added = verification.reconcileDeliveryChannels(stillThere.channels, ["webhooks", "email"]);
  assert.equal(added.changed, true);
  assert.equal(added.channels.outcomes.webhooks.terminal, false);
  assert.ok(added.channels.retry.includes("email"));
  assert.ok(added.channels.retry.includes("webhooks"));
  const repeat = verification.reconcileDeliveryChannels(added.channels, ["webhooks", "email"]);
  assert.equal(repeat.changed, false);

  const emailLogsBefore = await pool.query(
    `SELECT COUNT(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id = $1 AND channel = 'email'`,
    [mixedId],
  );
  const webhookLogsBefore = await pool.query(
    `SELECT COUNT(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id = $1 AND channel = 'webhooks'`,
    [mixedId],
  );
  const retry = verification.planManualRetry(mixedRow.channels, "email");
  assert.equal(retry.ok, true);
  assert.deepEqual(retry.channels.retry, ["email"]);
  assert.equal(retry.channels.outcomes.email, undefined);
  const reopen = verification.planManualRetry(mixedRow.channels, "webhooks");
  assert.equal(reopen.ok, true);
  assert.equal(reopen.channels.outcomes.email.reason, "eligibility");
  assert.equal(reopen.channels.outcomes.webhooks.retryGeneration, 1);
  assert.equal(reopen.channels.outcomes.webhooks.reopened, undefined);
  const reopenedWrite = await applyRetry(mixedRow, reopen.channels, mixed.userId);
  assert.equal(reopenedWrite.rowCount, 1);
  await pool.query(
    `UPDATE alert_queue SET status = 'limit_exceeded' WHERE id = ANY($1::int[])`,
    [[transientId, optedId]],
  );

  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const afterRetry = await loadAlert(mixedId);
  assert.equal(afterRetry.channels.version, 1);
  assert.equal(afterRetry.channels.outcomes.email.state, "blocked");
  assert.equal(afterRetry.channels.outcomes.email.reason, "eligibility");
  assert.deepEqual(afterRetry.channels.retry, []);
  const emailLogsAfter = await pool.query(
    `SELECT COUNT(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id = $1 AND channel = 'email'`,
    [mixedId],
  );
  const webhookLogsAfter = await pool.query(
    `SELECT COUNT(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id = $1 AND channel = 'webhooks'`,
    [mixedId],
  );
  assert.equal(emailLogsAfter.rows[0].n, emailLogsBefore.rows[0].n);
  assert.ok(webhookLogsAfter.rows[0].n > webhookLogsBefore.rows[0].n);
  const permanentHits = hook.hits.filter((hit) => hit === "/permanent").length;
  assert.equal(permanentHits, 2);
  const historical = await pool.query(
    `SELECT metadata FROM alert_delivery_log
      WHERE alert_queue_id = $1 AND channel = 'webhooks'
      ORDER BY id ASC`,
    [mixedId],
  );
  assert.equal(historical.rows[0].metadata.terminal, true);
  assert.equal(Number(historical.rows[0].metadata.retryGeneration || 0), 0);
  assert.equal(historical.rows[1].metadata.terminal, true);
  assert.equal(Number(historical.rows[1].metadata.retryGeneration), 1);

  hook.route("/retry-me", [404, 503, 200]);
  const sequence = await createWorkspace("sequence", {
    contact: { email: "sequence@example.com" },
    group: { webhook_names: ["Retry"] },
    webhooks: [{ name: "Retry", url: `http://127.0.0.1:${hook.port}/retry-me`, kind: "generic" }],
  });
  const sequenceId = await enqueue(sequence, ["webhooks"]);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const first = await loadAlert(sequenceId);
  assert.equal(first.status, "blocked");
  assert.equal(first.delivery_claim_id, null);
  assert.equal(first.channels.outcomes.webhooks.terminal, true);
  assert.equal(first.channels.outcomes.webhooks.reason, "provider");
  const firstNote = await pool.query(
    `SELECT COUNT(*)::int AS n FROM operational_notifications
      WHERE workspace_id = $1 AND type = 'delivery_webhook_permanent' AND resolved_at IS NULL`,
    [sequence.workspaceId],
  );
  assert.equal(firstNote.rows[0].n, 1);
  const opened = verification.planManualRetry(first.channels, "webhooks");
  assert.equal(opened.channels.outcomes.webhooks.retryGeneration, 1);
  assert.equal((await applyRetry(first, opened.channels)).rowCount, 1);

  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const second = await loadAlert(sequenceId);
  assert.equal(second.status, "failed");
  assert.equal(second.delivery_claim_id, null);
  assert.equal(second.attempts, 2);
  assert.deepEqual(second.channels.retry, ["webhooks"]);
  assert.equal(second.channels.outcomes.webhooks.retryGeneration, 1);
  assert.equal(second.channels.outcomes.webhooks.terminal, false);
  assert.ok(second.next_attempt_at);
  const secondLogs = await pool.query(
    `SELECT status, metadata FROM alert_delivery_log
      WHERE alert_queue_id = $1 AND channel = 'webhooks'
      ORDER BY id ASC`,
    [sequenceId],
  );
  assert.equal(secondLogs.rows.length, 2);
  assert.equal(secondLogs.rows[0].metadata.terminal, true);
  assert.equal(Number(secondLogs.rows[0].metadata.retryGeneration || 0), 0);
  assert.equal(secondLogs.rows[1].status, "failed");
  assert.equal(secondLogs.rows[1].metadata.terminal, false);
  assert.equal(Number(secondLogs.rows[1].metadata.retryGeneration), 1);
  const duringTransient = await pool.query(
    `SELECT type FROM operational_notifications
      WHERE workspace_id = $1 AND type = 'delivery_unverified_recipients'`,
    [sequence.workspaceId],
  );
  assert.equal(duringTransient.rows.length, 0);

  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const third = await loadAlert(sequenceId);
  assert.equal(third.status, "sent");
  assert.equal(third.attempts, 3);
  assert.deepEqual(third.channels.retry, []);
  assert.equal(third.channels.outcomes.webhooks.state, "sent");
  assert.equal(third.channels.outcomes.webhooks.retryGeneration, 1);
  const thirdLogs = await pool.query(
    `SELECT status, metadata FROM alert_delivery_log
      WHERE alert_queue_id = $1 AND channel = 'webhooks'
      ORDER BY id ASC`,
    [sequenceId],
  );
  assert.equal(thirdLogs.rows.length, 3);
  assert.equal(thirdLogs.rows[2].status, "success");
  assert.equal(hook.hits.filter((hit) => hit === "/retry-me").length, 3);

  hook.route("/kept", [200]);
  hook.route("/new-permanent", [404, 404]);
  const mixedEndpoints = await createWorkspace("mixed-endpoints", {
    contact: { email: "mixed-endpoints@example.com" },
    group: { webhook_names: ["Kept", "Broken"] },
    webhooks: [
      { name: "Kept", url: `http://127.0.0.1:${hook.port}/kept`, kind: "generic" },
      { name: "Broken", url: `http://127.0.0.1:${hook.port}/new-permanent`, kind: "generic" },
    ],
  });
  const mixedEndpointId = await enqueue(mixedEndpoints, ["webhooks"]);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const partial = await loadAlert(mixedEndpointId);
  assert.equal(partial.status, "partial");
  assert.equal(partial.channels.outcomes.webhooks.endpoints[
    crypto.createHash("sha256").update(`http://127.0.0.1:${hook.port}/kept`).digest("hex")
  ], "sent");
  const reopenedPartial = verification.planManualRetry(partial.channels, "webhooks");
  assert.equal(reopenedPartial.channels.outcomes.webhooks.retryGeneration, 1);
  await pool.query("UPDATE alert_queue SET next_attempt_at = NULL WHERE id = $1", [mixedEndpointId]);
  partial.next_attempt_at = null;
  assert.equal((await applyRetry(partial, reopenedPartial.channels)).rowCount, 1);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  const afterNewPermanent = await loadAlert(mixedEndpointId);
  assert.equal(afterNewPermanent.channels.outcomes.webhooks.retryGeneration, 1);
  assert.equal(afterNewPermanent.channels.outcomes.webhooks.terminal, true);
  assert.deepEqual(afterNewPermanent.channels.retry, []);
  assert.equal(hook.hits.filter((hit) => hit === "/kept").length, 1);
  assert.equal(hook.hits.filter((hit) => hit === "/new-permanent").length, 2);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  assert.equal(hook.hits.filter((hit) => hit === "/kept").length, 1);
  assert.equal(hook.hits.filter((hit) => hit === "/new-permanent").length, 2);
  const repeated = verification.planManualRetry(afterNewPermanent.channels, "webhooks");
  assert.equal(repeated.channels.outcomes.webhooks.retryGeneration, 2);
  await pool.query("UPDATE alert_queue SET next_attempt_at = NULL WHERE id = $1", [mixedEndpointId]);
  afterNewPermanent.next_attempt_at = null;
  assert.equal((await applyRetry(afterNewPermanent, repeated.channels)).rowCount, 1);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  assert.equal(hook.hits.filter((hit) => hit === "/kept").length, 1);
  assert.equal(hook.hits.filter((hit) => hit === "/new-permanent").length, 3);
  const keptLogs = await pool.query(
    `SELECT status FROM alert_delivery_log WHERE alert_queue_id = $1 AND channel = 'webhooks' AND status = 'success'`,
    [mixedEndpointId],
  );
  assert.equal(keptLogs.rows.length, 1);

  hook.route("/valid-mixed", [200]);
  hook.route("/valid-batch", [200]);
  const malformed = await createWorkspace("malformed", {
    contact: { email: "malformed@example.com" },
    group: { webhook_names: ["Broken"] },
    webhooks: [{ name: "Broken", url: "not-a-url", kind: "generic" }],
  });
  const ftp = await createWorkspace("ftp", {
    contact: { email: "ftp@example.com" },
    group: { webhook_names: ["Ftp"] },
    webhooks: [{ name: "Ftp", url: "ftp://example.com/hook", kind: "generic" }],
  });
  const blank = await createWorkspace("blank", {
    contact: { email: "blank@example.com" },
    group: { webhook_names: ["Blank"] },
    webhooks: [{ name: "Blank", url: "", kind: "generic" }],
  });
  const mixedUrl = await createWorkspace("mixed-url", {
    contact: { email: "mixed-url@example.com" },
    group: { webhook_names: ["Good", "Broken"] },
    webhooks: [
      { name: "Good", url: `http://127.0.0.1:${hook.port}/valid-mixed`, kind: "generic" },
      { name: "Broken", url: "not-a-url", kind: "generic" },
    ],
  });
  const validBatch = await createWorkspace("valid-batch", {
    contact: { email: "valid-batch@example.com" },
    group: { webhook_names: ["Good"] },
    webhooks: [{ name: "Good", url: `http://127.0.0.1:${hook.port}/valid-batch`, kind: "generic" }],
  });
  const malformedId = await enqueue(malformed, ["webhooks"]);
  const ftpId = await enqueue(ftp, ["webhooks"]);
  const blankId = await enqueue(blank, ["webhooks"]);
  const mixedUrlId = await enqueue(mixedUrl, ["webhooks"]);
  const validBatchId = await enqueue(validBatch, ["webhooks"]);
  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });

  const malformedRow = await loadAlert(malformedId);
  assert.equal(malformedRow.status, "blocked");
  assert.equal(malformedRow.delivery_claim_id, null);
  assert.equal(malformedRow.channels.outcomes.webhooks.terminal, true);
  assert.equal(malformedRow.channels.outcomes.webhooks.reason, "provider");
  assert.deepEqual(malformedRow.channels.retry, []);
  const malformedLog = await pool.query(
    `SELECT error_message, metadata FROM alert_delivery_log
      WHERE alert_queue_id = $1 AND channel = 'webhooks'`,
    [malformedId],
  );
  assert.equal(malformedLog.rows.length, 1);
  assert.equal(malformedLog.rows[0].error_message, "Invalid webhook URL");
  assert.equal(malformedLog.rows[0].metadata.terminal, true);
  assert.equal(malformedLog.rows[0].metadata.urlDomain, null);
  assert.equal(malformedLog.rows[0].metadata.code, "WEBHOOK_INVALID_URL");
  const malformedAudit = await pool.query(
    `SELECT metadata FROM audit_events
      WHERE workspace_id = $1 AND action = 'ALERT_SEND_FAILED'`,
    [malformed.workspaceId],
  );
  assert.equal(JSON.stringify(malformedAudit.rows).includes("not-a-url"), false);

  const ftpRow = await loadAlert(ftpId);
  assert.equal(ftpRow.status, "blocked");
  assert.equal(ftpRow.delivery_claim_id, null);
  assert.equal(ftpRow.channels.outcomes.webhooks.terminal, true);
  const ftpLog = await pool.query(
    `SELECT error_message, metadata FROM alert_delivery_log WHERE alert_queue_id = $1`,
    [ftpId],
  );
  assert.equal(ftpLog.rows[0].metadata.terminal, true);
  assert.equal(ftpLog.rows[0].metadata.code, "WEBHOOK_INVALID_URL");
  assert.equal(ftpLog.rows[0].metadata.urlDomain, "example.com");
  assert.equal(JSON.stringify(ftpLog.rows[0]).includes("ftp://"), false);

  const blankRow = await loadAlert(blankId);
  assert.equal(blankRow.status, "blocked");
  assert.equal(blankRow.delivery_claim_id, null);
  assert.equal(blankRow.channels.outcomes.webhooks.terminal, true);
  const blankLog = await pool.query(
    `SELECT metadata FROM alert_delivery_log WHERE alert_queue_id = $1`,
    [blankId],
  );
  assert.equal(blankLog.rows[0].metadata.code, "WEBHOOK_INVALID_URL");
  assert.equal(blankLog.rows[0].metadata.terminal, true);

  const mixedUrlRow = await loadAlert(mixedUrlId);
  assert.equal(mixedUrlRow.status, "partial");
  assert.equal(mixedUrlRow.delivery_claim_id, null);
  assert.equal(mixedUrlRow.channels.outcomes.webhooks.state, "partial");
  assert.equal(mixedUrlRow.channels.outcomes.webhooks.terminal, true);
  assert.deepEqual(mixedUrlRow.channels.retry, []);
  assert.equal(hook.hits.filter((hit) => hit === "/valid-mixed").length, 1);

  const validBatchRow = await loadAlert(validBatchId);
  assert.equal(validBatchRow.status, "sent");
  assert.equal(validBatchRow.delivery_claim_id, null);
  assert.equal(hook.hits.filter((hit) => hit === "/valid-batch").length, 1);

  await deliveryWorkerJob({ closePool: false, incidentEmailSender: sender });
  assert.equal(hook.hits.filter((hit) => hit === "/valid-mixed").length, 1);
  assert.equal(hook.hits.filter((hit) => hit === "/valid-batch").length, 1);
  const malformedLogsAfter = await pool.query(
    `SELECT COUNT(*)::int AS n FROM alert_delivery_log WHERE alert_queue_id = $1`,
    [malformedId],
  );
  assert.equal(malformedLogsAfter.rows[0].n, 1);

  await new Promise((resolve, reject) => {
    hook.server.close((err) => (err ? reject(err) : resolve()));
  });
});

for (const channel of ["email", "whatsapp"]) {
  for (const allUnavailable of [false, true]) {
    test(`${channel} worker retries ${allUnavailable ? "all" : "mixed"} verification outages and settles recovered delivery`, async () => {
      migrate();
      const fixture = await createWorkspace(`outage-${channel}-${allUnavailable}`, {
        contact: { email: "first@example.com", phone: "+14155550101" },
        group: {}, webhooks: [],
      });
      const secondId = crypto.randomUUID();
      await pool.query(`INSERT INTO workspace_contacts (id, workspace_id, first_name, last_name, phone_e164, details)
        VALUES ($1,$2,'Grace','Hopper','+14155550102','{"email":"second@example.com"}'::jsonb)`,
      [secondId, fixture.workspaceId]);
      const destinations = channel === "email"
        ? ["first@example.com", "second@example.com"] : ["+14155550101", "+14155550102"];
      for (const [index, contactId] of [fixture.contactId, secondId].entries()) {
        await pool.query(`INSERT INTO contact_channel_verifications
          (workspace_id,contact_id,channel,destination_normalized,destination_fingerprint,status,verified_at,consent_at)
          VALUES ($1,$2,$3,$4,$5,'verified',NOW(),NOW())`,
        [fixture.workspaceId, contactId, channel, destinations[index], verification.destinationFingerprint(channel, destinations[index])]);
      }
      await pool.query("UPDATE workspace_settings SET contact_groups=$2::jsonb WHERE workspace_id=$1", [fixture.workspaceId,
        JSON.stringify([{ id: "default", name: "Default",
          [channel === "email" ? "email_contact_ids" : "whatsapp_contact_ids"]: [fixture.contactId, secondId] }])]);
      const alertId = await enqueue(fixture, [channel]);
      const workerDb = await import("../../apps/worker/src/db.js");
      const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
      const originals = new Map();
      const injectTimeout = (client) => {
        if (originals.has(client)) return;
        const original = client.query;
        originals.set(client, original);
        client.query = function(sql, params, ...rest) {
          if (String(sql).includes("RV_DELIVERY_LOOKUP") && params?.[0] === fixture.workspaceId
              && (allUnavailable || params[1] === secondId)) {
            return Promise.reject(Object.assign(new Error("statement timeout"), { code: "57014" }));
          }
          return original.call(this, sql, params, ...rest);
        };
      };
      workerDb.pool.on("acquire", injectTimeout);
      try {
        await deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
      } finally {
        workerDb.pool.off("acquire", injectTimeout);
        for (const [client, original] of originals) client.query = original;
      }
      const pending = await loadAlert(alertId);
      assert.notEqual(pending.status, "sent", "another recipient's success cannot complete this delivery");
      assert.equal(pending.channels.outcomes[channel].recipients[destinations[1]].state, "unavailable");
      assert.deepEqual(pending.channels.retry, [channel]);
      await pool.query("UPDATE alert_queue SET next_attempt_at=NULL WHERE id=$1", [alertId]);
      await deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
      const recovered = await loadAlert(alertId);
      assert.equal(recovered.status, "sent");
      assert.deepEqual(recovered.channels.retry, []);
      assert.deepEqual(Object.keys(recovered.channels.outcomes[channel].recipients).sort(), destinations.slice().sort());
      const deliveries = await pool.query(`SELECT metadata->>'recipient' AS recipient, COUNT(*)::int AS n
        FROM alert_delivery_log WHERE alert_queue_id=$1 AND channel=$2 AND status='success'
        GROUP BY metadata->>'recipient' ORDER BY recipient`, [alertId, channel]);
      assert.deepEqual(deliveries.rows, destinations.slice().sort().map(recipient => ({ recipient, n: 1 })));
    });
  }
}


test("a successful webhook cannot erase a stored terminal email failure", async () => {
  migrate();
  const hook = await startWebhookServer();
  hook.route("/valid-terminal", [200]);
  try {
    const fixture = await createWorkspace("stored-terminal", {
      contact: { email: "unused@example.test" },
      group: { webhook_names: ["Valid"] },
      webhooks: [{ name: "Valid", url: `http://127.0.0.1:${hook.port}/valid-terminal`, kind: "generic" }],
    });
    const prior = { version: 1, required: ["email", "webhooks"], retry: ["webhooks"],
      outcomes: { email: { state: "failed", terminal: true, reason: "provider", code: "PERMANENT_DELIVERY_FAILURE" } } };
    const id = await enqueue(fixture, prior);
    const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
    await deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
    const result = await loadAlert(id);
    assert.equal(result.status, "partial");
    assert.deepEqual(result.channels.outcomes.email, prior.outcomes.email);
    assert.equal(result.channels.outcomes.webhooks.state, "sent");
    assert.deepEqual(result.channels.retry, []);
    assert.equal(result.next_attempt_at, null);
    assert.equal(hook.hits.length, 1);
    await deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
    assert.equal(hook.hits.length, 1, "a terminal partial must not be sent again");
  } finally {
    await new Promise(resolve => hook.server.close(resolve));
  }
});


for (const channel of ["email", "whatsapp"]) {
  for (const corrected of [false, true]) {
    test(`${channel} worker settles after a failed recipient is ${corrected ? "corrected" : "removed"} without resending a successful sibling`, async () => {
      migrate();
      const kept = channel === "email" ? "kept@example.test" : "+14155550112";
      const old = channel === "email" ? "old@example.test" : "+14155550111";
      const replacement = channel === "email" ? "replacement@example.test" : "+14155550113";
      const fixture = await createWorkspace(`current-${channel}-${corrected}`, {
        contact: channel === "email" ? { email: kept } : { phone: kept },
        group: {}, webhooks: [],
      });
      const contacts = [{ id: fixture.contactId, destination: kept }];
      if (corrected) {
        const id = crypto.randomUUID();
        await pool.query(`INSERT INTO workspace_contacts (id, workspace_id, first_name, last_name, phone_e164, details)
          VALUES ($1,$2,'New','Contact',$3,$4::jsonb)`,
        [id, fixture.workspaceId, channel === "whatsapp" ? replacement : null,
          JSON.stringify({ email: channel === "email" ? replacement : null })]);
        contacts.push({ id, destination: replacement });
      }
      for (const contact of contacts) {
        await pool.query(`INSERT INTO contact_channel_verifications
          (workspace_id,contact_id,channel,destination_normalized,destination_fingerprint,status,verified_at,consent_at)
          VALUES ($1,$2,$3,$4,$5,'verified',NOW(),NOW())`,
        [fixture.workspaceId, contact.id, channel, contact.destination,
          verification.destinationFingerprint(channel, contact.destination)]);
      }
      await pool.query("UPDATE workspace_settings SET contact_groups=$2::jsonb WHERE workspace_id=$1",
        [fixture.workspaceId, JSON.stringify([{ id: "default", name: "Default",
          [channel === "email" ? "email_contact_ids" : "whatsapp_contact_ids"]: contacts.map((row) => row.id) }])]);
      const ledger = { version: 1, required: [channel], retry: [channel], outcomes: {
        [channel]: { state: "failed", terminal: false, recipients: {
          [kept]: { state: "sent" }, [old]: { state: "failed", code: "PROVIDER_ERROR" },
        } },
      } };
      const alertId = await enqueue(fixture, ledger);
      for (const [recipient, status] of [[kept, "success"], [old, "failed"]]) {
        await pool.query(`INSERT INTO alert_delivery_log
          (alert_queue_id,user_id,token_id,workspace_id,channel,status,metadata)
          VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
        [alertId, fixture.userId, fixture.tokenId, fixture.workspaceId, channel, status, JSON.stringify({ recipient })]);
      }
      const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
      await deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
      const result = await loadAlert(alertId);
      assert.equal(result.status, "sent");
      assert.deepEqual(result.channels.retry, []);
      assert.equal(result.channels.outcomes[channel].recipients[old].state, "failed", "history remains truthful");
      const deliveries = await pool.query(`SELECT metadata->>'recipient' AS recipient, COUNT(*)::int AS n
        FROM alert_delivery_log WHERE alert_queue_id=$1 AND channel=$2 AND status='success'
        GROUP BY metadata->>'recipient' ORDER BY recipient`, [alertId, channel]);
      const expected = corrected ? [kept, replacement] : [kept];
      assert.deepEqual(deliveries.rows, expected.sort().map((recipient) => ({ recipient, n: 1 })));
    });
  }
}


test("bulk requeue retries a repaired webhook without resending its successful sibling", async (t) => {
  migrate();
  const fixture = await createWorkspace("bulk-webhook-retry", {
    contact: {}, group: { webhook_names: ["Good", "Repair"] },
    webhooks: [
      { name: "Good", kind: "generic", url: "https://good.example.test/hook" },
      { name: "Repair", kind: "generic", url: "https://repair.example.test/hook" },
    ],
  });
  const alertId = await enqueue(fixture, ["webhooks"]);
  const hits = { good: 0, repair: 0 };
  const webhookSender = async (url) => {
    const destination = new URL(url).hostname.split(".")[0];
    hits[destination]++;
    if (destination === "repair" && hits.repair === 1) return { success: false, status: 401, error: "HTTP 401" };
    return { success: true, status: 200 };
  };
  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  const { logger } = await import("../../apps/worker/src/logger.js");
  const records = [];
  const write = logger.write;
  t.mock.method(logger, "write", function (record, ...args) {
    const result = write.call(this, record, ...args);
    records.push({ ...record });
    return result;
  });
  const run = () => deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }), webhookSender });
  await run();
  const blocked = await loadAlert(alertId);
  assert.equal(blocked.status, "partial");
  assert.deepEqual(blocked.channels.retry, []);
  assert.deepEqual(hits, { good: 1, repair: 1 });
  const partialAudit = await pool.query(
    `SELECT metadata FROM audit_events
      WHERE workspace_id = $1 AND target_id = $2 AND action = 'ALERT_PARTIAL_SUCCESS'`,
    [fixture.workspaceId, fixture.tokenId],
  );
  assert.equal(partialAudit.rowCount, 1);
  assert.equal(partialAudit.rows[0].metadata.failed_webhook_count, 1);
  assert.equal(partialAudit.rows[0].metadata.queue_status, "partial");
  assert.equal(partialAudit.rows[0].metadata.channel, "webhooks");
  assert.equal(Object.hasOwn(partialAudit.rows[0].metadata, "errors"), false);
  assert.equal(JSON.stringify(partialAudit.rows[0].metadata).includes("HTTP 401"), false);
  const { requeueAlertsCore } = require("../../apps/api/services/alertQueue");
  assert.equal(await requeueAlertsCore({ userId: fixture.userId, workspaceId: fixture.workspaceId }), 1);
  await run();
  const resolved = await loadAlert(alertId);
  assert.equal(resolved.status, "sent");
  assert.deepEqual(hits, { good: 1, repair: 2 });
  const statuses = records.filter(record =>
    record.message === "Alert delivery status saved" && record.alertId === alertId
  );
  assert.deepEqual(statuses.map(record => record.status), ["partial", "sent"]);
  const claims = records.filter(record =>
    record.message === "Alert claimed for delivery" && record.alertId === alertId
  );
  assert.deepEqual(claims.map(record => record.runId), statuses.map(record => record.runId));
  const failures = records.filter(record =>
    record.message === "webhook-send-failed" && record.alertId === alertId
  );
  assert.deepEqual(
    failures.map(({ workspaceId, kind, statusCode, runId }) => ({ workspaceId, kind, statusCode, runId })),
    [{ workspaceId: fixture.workspaceId, kind: "generic", statusCode: 401, runId: statuses[0].runId }],
  );
  assert.doesNotMatch(JSON.stringify(failures), /example\.test|HTTP 401/);
  assert.match(statuses[0].runId, /^[0-9a-f-]{36}$/);
  assert.match(statuses[1].runId, /^[0-9a-f-]{36}$/);
  assert.notEqual(statuses[0].runId, statuses[1].runId);
  const partialAuditAfterRetry = await pool.query(
    `SELECT COUNT(*)::int AS n FROM audit_events
      WHERE workspace_id = $1 AND target_id = $2 AND action = 'ALERT_PARTIAL_SUCCESS'`,
    [fixture.workspaceId, fixture.tokenId],
  );
  assert.equal(partialAuditAfterRetry.rows[0].n, 1);
});

test("a webhook failure with no successful endpoint does not record partial success", async () => {
  migrate();
  const fixture = await createWorkspace("webhook-total-failure", {
    contact: {}, group: { webhook_names: ["Bad"] },
    webhooks: [{ name: "Bad", kind: "generic", url: "https://bad.example.test/hook" }],
  });
  const alertId = await enqueue(fixture, ["webhooks"]);
  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  await deliveryWorkerJob({
    closePool: false,
    incidentEmailSender: async () => ({ success: true }),
    webhookSender: async () => ({ success: false, status: 401, error: "HTTP 401" }),
  });
  assert.equal((await loadAlert(alertId)).status, "blocked");
  const partialAudit = await pool.query(
    `SELECT COUNT(*)::int AS n FROM audit_events
      WHERE workspace_id = $1 AND target_id = $2 AND action = 'ALERT_PARTIAL_SUCCESS'`,
    [fixture.workspaceId, fixture.tokenId],
  );
  assert.equal(partialAudit.rows[0].n, 0);
});

test("an unexpected delivery error keeps its cause in the logs without its message", async (t) => {
  migrate();
  const fixture = await createWorkspace("webhook-unexpected-error", {
    contact: {}, group: { webhook_names: ["Broken"] },
    webhooks: [{ name: "Broken", kind: "generic", url: "https://broken.example.test/hook" }],
  });
  const alertId = await enqueue(fixture, ["webhooks"]);
  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  const { logger } = await import("../../apps/worker/src/logger.js");
  const records = [];
  const write = logger.write;
  t.mock.method(logger, "write", function (record, ...args) {
    const result = write.call(this, record, ...args);
    records.push({ ...record });
    return result;
  });
  await deliveryWorkerJob({
    closePool: false,
    incidentEmailSender: async () => ({ success: true }),
    webhookSender: async () => { throw new TypeError("https://user:hunter2@broken.example.test/hook"); },
  });
  const failures = records.filter(record => record.message === "Alert channel delivery failed");
  assert.deepEqual(
    failures.map(({ alertId, workspaceId, channel, errorType }) => ({ alertId, workspaceId, channel, errorType })),
    [{ alertId, workspaceId: fixture.workspaceId, channel: "webhooks", errorType: "TypeError" }],
  );
  assert.doesNotMatch(JSON.stringify(records), /hunter2|broken\.example/);
});

test("email worker reuses member proof without consent and blocks after membership removal", async () => {
  migrate();
  const fixture = await createWorkspace("verified-member", {
    contact: { email: "member-worker@example.test" }, group: {}, webhooks: [],
  });
  await pool.query("UPDATE users SET email_original=$2 WHERE id=$1", [fixture.userId, "member-worker@example.test"]);
  await pool.query("UPDATE workspace_settings SET contact_groups=$2::jsonb WHERE workspace_id=$1",
    [fixture.workspaceId, JSON.stringify([{ id: "default", name: "Default", email_contact_ids: [fixture.contactId] }])]);
  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  const run = () => deliveryWorkerJob({ closePool: false, incidentEmailSender: async () => ({ success: true }) });
  const delivered = await enqueue(fixture, ["email"]);
  await run();
  assert.equal((await loadAlert(delivered)).status, "sent");
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM contact_channel_verifications WHERE contact_id=$1",
    [fixture.contactId])).rows[0].n, 0);
  await pool.query("DELETE FROM workspace_memberships WHERE user_id=$1 AND workspace_id=$2",
    [fixture.userId, fixture.workspaceId]);
  const blocked = await enqueue(fixture, ["email"]);
  await run();
  assert.equal((await loadAlert(blocked)).status, "blocked");
});

test("overlapping delivery runs retain their own references across workspaces", { timeout: 30000 }, async (t) => {
  migrate();
  // Keep the worker's normal claim-time gate enabled for this overlap.
  process.env.NODE_ENV = "development";
  t.after(() => { process.env.NODE_ENV = "test"; });
  const firstUrl = "https://first.example.test/hook";
  const secondUrl = "https://second.example.test/hook";
  const fixture = (label, url) => createWorkspace(label, {
    contact: {},
    group: { webhook_names: ["Test"] },
    webhooks: [{ name: "Test", kind: "generic", url }],
  });
  const first = await fixture("correlation-first", firstUrl);
  const second = await fixture("correlation-second", secondUrl);
  const firstId = await enqueue(first, ["webhooks"]);
  const { deliveryWorkerJob } = await import("../../apps/worker/src/delivery-worker.js");
  const { logger } = await import("../../apps/worker/src/logger.js");
  const records = [];
  const write = logger.write;
  t.mock.method(logger, "write", function (record, ...args) {
    const result = write.call(this, record, ...args);
    records.push({ ...record });
    return result;
  });

  const entered = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const run = (webhookSender) => deliveryWorkerJob({
    closePool: false,
    incidentEmailSender: async () => ({ success: true }),
    webhookSender,
  });
  const firstRun = run(async (url) => {
    if (url === firstUrl) {
      entered.resolve();
      await resume.promise;
    }
    return { success: true, status: 200 };
  });
  try {
    await Promise.race([
      entered.promise,
      firstRun.then(() => assert.fail("First run finished before sending its webhook")),
    ]);
    const secondId = await enqueue(second, ["webhooks"]);
    await run(async () => ({ success: true, status: 200 }));
    assert.equal((await loadAlert(secondId)).status, "sent");
    assert.notEqual((await loadAlert(firstId)).status, "sent");
    resume.resolve();
    await firstRun;

    const claimFor = id => records.find(record =>
      record.message === "Alert claimed for delivery" && record.alertId === id
    );
    const firstClaim = claimFor(firstId);
    const secondClaim = claimFor(secondId);
    assert.equal(firstClaim.workspaceId, first.workspaceId);
    assert.equal(secondClaim.workspaceId, second.workspaceId);
    assert.match(firstClaim.runId, /^[0-9a-f-]{36}$/);
    assert.match(secondClaim.runId, /^[0-9a-f-]{36}$/);
    assert.notEqual(firstClaim.runId, secondClaim.runId);
    for (const claim of [firstClaim, secondClaim]) {
      assert.ok(records.some(record => record.message === "Alert delivery status saved" &&
        record.alertId === claim.alertId && record.runId === claim.runId && record.status === "sent"));
    }
    logger.info("Outside the worker run");
    assert.equal(records.at(-1).runId, undefined);
  } finally {
    resume.resolve();
    await firstRun;
  }
});

test.after(async () => {
  if (hookServer) {
    await new Promise((resolve) => hookServer.close(() => resolve()));
  }
  await pool.end();
  try {
    const db = await import("../../apps/worker/src/db.js");
    await db.pool.end();
  } catch {
    // The worker pool exists only after the job imported it.
  }
  try { await require("../../apps/api/db/database").pool.end(); } catch { /* not loaded */ }
});
