"use strict";

// Preview, submit, read and withdraw a renew request. See actionRequests.js
// for the ordering rules every function here follows.

const { randomUUID } = require("node:crypto");
const { lockConnectionAuthority } = require("./connections");
const {
  CERTOPS_RENEWAL_ALREADY_IN_PROGRESS,
  findActiveJobForSubject,
  preflightManualRenewalRouting,
} = require("../certops/jobs");
const { RENEWAL_PATH_STATES, resolveRenewalPathForCertificate } = require("../certops/renewalPathHealth");
const { hasUnresolvedPublication } = require("../certops/materialDistribution");
const base = require("./actionRequests");
const { CODES, fail, snake, authorize } = base;
const { crypto: _c, reads, hashPlan, renewEffect, lockWorkspaceForCertOpsSideEffect, loadManagedCertificateForRenewal, manualRenewalJobCreator, preflightManualRenewalJob } = base._deps;
const { PLAN_TTL_MS, APPROVAL_TTL_MS, MAX_PENDING_PER_CONNECTION } = base;
const { untrustedText } = require("./projections");
const { resolveRenewalPerCaCap } = require("../certops/renewalCapacity");
const { hashRenewalIntent } = require("./planEffects");
const { endLapsedWindows } = require("./requestMaintenance");
const { releaseUnclaimedAcmeStoreEnrollmentsTx } = require("../certops/acmeStorePersistence");
const { lockAutomationRenewalToken } = require("../automationTokens");

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Resolve the caller's handle (an identity id) to the managed certificate a
// renewal acts on, refusing anything that cannot be renewed.
async function resolveRenewable({ workspaceId, identityId, client }) {
  if (!UUID.test(String(identityId || ""))) throw fail(CODES.NOT_FOUND, "Not found");
  const record = await reads.loadIdentity({ workspaceId, identityId, client });
  if (!record) throw fail(CODES.NOT_FOUND, "Not found");
  if (record.lifecycleStatus && record.lifecycleStatus !== "active") {
    throw fail(CODES.RETIRED, "The certificate is retired, so it cannot be renewed");
  }
  if (!record.managedCertificateId) {
    throw fail(CODES.NOT_MANAGED, "TokenTimer is not managing this certificate, so it cannot be renewed");
  }
  return record;
}

// Hold the source and profile stable through preflight and job materialization.
async function lockRenewalSources(client, workspaceId, certificateId) {
  const source = await client.query("SELECT profile_id FROM managed_certificates WHERE workspace_id = $1 AND id = $2 FOR SHARE", [workspaceId, certificateId]);
  if (source.rows[0]?.profile_id) {
    await client.query("SELECT id FROM certificate_profiles WHERE workspace_id = $1 AND id = $2 FOR SHARE", [workspaceId, source.rows[0].profile_id]);
  }
}

function assistantPendingLimit(perCaCap) {
  return Math.max(0, Math.floor(perCaCap / 2));
}

function renewalOwner(operator, automationToken) {
  return automationToken
    ? { workspaceId: automationToken.workspace_id, id: automationToken.id, column: "automation_token_id", connectionId: null, userId: null }
    : { workspaceId: operator.workspaceId, id: operator.connectionId, column: "connection_id", connectionId: operator.connectionId, userId: operator.userId };
}

async function authorizeRenewal({ client, operator, automationToken, requireEligibleWorkspace }) {
  if (!automationToken) return authorize({ client, operator });
  await lockAutomationRenewalToken(client, automationToken);
  await requireEligibleWorkspace?.(client, automationToken.workspace_id);
}

async function renewalConflictForOwner(client, owner, jobId) {
  const visible = await client.query(
    `SELECT 1 FROM operator_action_requests
      WHERE workspace_id=$1 AND ${owner.column}=$2 AND job_id=$3`,
    [owner.workspaceId, owner.id, jobId],
  );
  return fail(
    CERTOPS_RENEWAL_ALREADY_IN_PROGRESS,
    "A renewal is already in progress for this certificate",
    visible.rowCount ? { jobId } : {},
  );
}

async function createRenewPlan({ client, operator, automationToken, requireEligibleWorkspace, identityId, now = new Date() }) {
  const owner = renewalOwner(operator, automationToken);
  await authorizeRenewal({ client, operator, automationToken, requireEligibleWorkspace });
  if (automationToken) await lockWorkspaceForCertOpsSideEffect({ client, workspaceId: owner.workspaceId });
  const { workspaceId } = owner;
  const record = await resolveRenewable({ workspaceId, identityId, client });

  await lockRenewalSources(client, workspaceId, record.managedCertificateId);
  const certificate = await loadManagedCertificateForRenewal({
    db: client,
    workspaceId,
    certificateId: record.managedCertificateId,
  });
  if (!certificate) throw fail(CODES.NOT_FOUND, "Not found");

  // The same validation a real renewal runs, writing nothing. If it would be
  // refused, the preview says so now instead of after someone approves it.
  let materialized, routing;
  try {
    materialized = await preflightManualRenewalJob({
      client,
      workspaceId,
      certificateId: record.managedCertificateId,
      payload: {},
    });
    routing = await preflightManualRenewalRouting({
      client, workspaceId, certificateId: record.managedCertificateId, payload: materialized,
    });
  } catch (error) {
    throw fail(CODES.NOT_POSSIBLE, "A renewal cannot be requested for this certificate", {
      reason: snake(error.code),
    });
  }

  const ws = await client.query(
    "SELECT certops_paused, certops_require_approval_always FROM workspaces WHERE id = $1",
    [workspaceId],
  );
  if (ws.rows[0]?.certops_require_approval_always !== true) {
    const active = await findActiveJobForSubject({
      client, workspaceId, subjectType: "managed_certificate",
      subjectId: record.managedCertificateId, operation: "renew", realOnly: true,
      ignoreExpiredOperatorApprovals: true,
    });
    if (active) throw await renewalConflictForOwner(client, owner, active.id);
  }
  if (materialized.publication && await hasUnresolvedPublication({
    client, workspaceId, groupId: materialized.publication.groupId, ignoreExpiredOperatorApprovals: true,
  })) {
    throw fail("CERTOPS_PUBLICATION_UNRESOLVED", "Resolve the previous publication before requesting another renewal");
  }
  const effect = renewEffect({
    certificate,
    workspacePaused: ws.rows[0]?.certops_paused === true,
    requireApprovalAlways: ws.rows[0]?.certops_require_approval_always === true,
  });
  const health = await resolveRenewalPathForCertificate({
    db: client, workspaceId, certificateId: record.managedCertificateId,
  });
  if (health?.renewalPathState === RENEWAL_PATH_STATES.UNAVAILABLE) {
    effect.warnings.push("No eligible agent is currently available. The renewal can wait in the queue until an agent can take it.");
  }
  const intentHash = hashRenewalIntent(materialized);
  const fingerprint = (record.fingerprintSha256 || "").toLowerCase() || null;
  const planHash = hashPlan({
    operation: "renew",
    workspaceId,
    connectionId: owner.id,
    subjectId: record.managedCertificateId,
    boundFingerprint: fingerprint,
    boundProfileId: certificate.profile_id || null,
    intentHash,
    routing,
    effect,
  });
  const expiresAt = new Date(now.getTime() + PLAN_TTL_MS);
  const inserted = await client.query(
    `INSERT INTO operator_action_plans
       (workspace_id, ${owner.column}, operation, identity_id, subject_id,
        bound_fingerprint_sha256, bound_profile_id, plan_hash, effect, created_at, expires_at, bound_intent_hash)
     VALUES ($1, $2, 'renew', $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11)
     RETURNING id`,
    [
      workspaceId,
      owner.id,
      identityId,
      record.managedCertificateId,
      fingerprint,
      certificate.profile_id || null,
      planHash,
      JSON.stringify(effect),
      now,
      expiresAt,
      intentHash,
    ],
  );
  return { planId: inserted.rows[0].id, planHash, expiresAt: expiresAt.toISOString(), effect };
}

// The request as the caller sees it. State comes from the job where the job can
// say it, so there is never a second copy of "approved" or "running" to drift.
const JOB_STATE = Object.freeze({
  pending_approval: "pending_approval",
  approved: "approved",
  pending: "approved",
  claimed: "executing",
  running: "executing",
  succeeded: "succeeded",
  failed: "failed",
  rejected: "rejected",
  cancelled: "cancelled",
  blocked: "failed",
  dry_run_complete: "succeeded",
  orphaned_unknown_effect: "unknown_effect",
  awaiting_issuer: "executing",
});

function requestView(row, job, { replayed = false } = {}) {
  let state;
  let reason = row.state_reason || null;
  if (row.state_override) {
    state = row.state_override;
  } else if (job) {
    state = JOB_STATE[job.status] || "failed";
    if (job.status === "pending" && !job.approved_at && !job.approvedAt) state = "pending";
    if (job.status === "pending_approval" && new Date(row.approval_expires_at) <= new Date()) {
      state = "expired";
      reason = reason || "approval_window_ended";
    }
    if (job.status === "orphaned_unknown_effect") reason = "reconciliation_required";
    if (!reason && job.error_code) reason = snake(job.error_code);
  } else {
    state = "failed";
  }
  return {
    requestRecordId: row.id,
    requestId: row.request_id,
    state,
    stateReason: reason,
    jobId: job ? job.id : null,
    replayed,
    approvalExpiresAt: row.approval_expires_at && (job?.status === "pending_approval" || job?.approved_at || job?.approvedAt)
      ? new Date(row.approval_expires_at).toISOString() : null,
  };
}

async function loadRequestRow(client, owner, requestId) {
  const found = await client.query(
    `SELECT * FROM operator_action_requests WHERE ${owner.column} = $1 AND request_id = $2 AND workspace_id = $3`,
    [owner.id, requestId, owner.workspaceId],
  );
  return found.rows[0] || null;
}

async function loadJob(client, workspaceId, jobId) {
  if (!jobId) return null;
  const found = await client.query(
    "SELECT id, status, error_code, approved_at FROM certificate_jobs WHERE workspace_id = $1 AND id = $2",
    [workspaceId, jobId],
  );
  return found.rows[0] || null;
}

async function submitRenewRequest({ client, operator, automationToken, requireEligibleWorkspace, planId, planHash, requestId, now = new Date() }) {
  const owner = renewalOwner(operator, automationToken);
  const { workspaceId } = owner;
  await authorizeRenewal({ client, operator, automationToken, requireEligibleWorkspace });
  if (!UUID.test(String(requestId || "")) || !UUID.test(String(planId || ""))) {
    throw fail(CODES.PLAN_MISMATCH, "The plan does not match");
  }

  // 1. Replay comes first. A lost response must never be answered with
  // "preview expired", and replay never re-executes anything.
  //
  // Two submissions of the same request id can arrive together. Taking a lock
  // keyed on (connection, request id) makes the second one wait for the first
  // to commit, so it then finds the committed request and replays it, instead
  // of both passing the lookup and one failing on the unique constraint.
  await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
    `operator-request:${owner.id}:${requestId}`,
  ]);
  const existing = await loadRequestRow(client, owner, requestId);
  if (existing) {
    if (existing.plan_id !== planId || existing.plan_hash !== planHash) {
      throw fail(CODES.CONFLICT, "This request id was already used for something different");
    }
    const job = await loadJob(client, workspaceId, existing.job_id);
    return requestView(existing, job, { replayed: true });
  }

  // 2. A new submission must match a live plan that belongs to this connection.
  const planRow = await client.query(
    `SELECT * FROM operator_action_plans WHERE workspace_id = $1 AND id = $2 AND ${owner.column} = $3 FOR UPDATE`,
    [workspaceId, planId, owner.id],
  );
  const plan = planRow.rows[0];
  // Another connection's plan and a missing one are indistinguishable.
  if (!plan || plan.plan_hash !== planHash) throw fail(CODES.PLAN_MISMATCH, "The plan does not match");
  if (new Date(plan.expires_at) <= now) throw fail(CODES.PLAN_EXPIRED, "The preview has expired; preview again");
  // The plan row is locked, so a second submission of the same preview waits
  // here and then sees the first. One preview becomes at most one request.
  const spent = await client.query("SELECT 1 FROM operator_action_requests WHERE plan_id = $1", [planId]);
  if (spent.rows[0]) throw fail(CODES.PLAN_USED, "This preview was already submitted; preview again");

  // 3. Bounded bookkeeping: unapproved requests are not free. They count
  // against the same per-CA capacity that real and scheduled renewals use, so
  // one connection that is never approved could otherwise fill it and block
  // everyone else. Assistant requests that are still waiting are therefore
  // limited per connection and, more tightly, across the whole workspace to
  // half the shared cap, which always leaves room for people and the scheduler.
  await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
    `operator-pending:${workspaceId}`,
  ]);
  // Requests whose approval window has closed no longer hold a place. Ending
  // them here, in this transaction, means the limit never depends on a
  // background sweep having run.
  await endLapsedWindows(client, workspaceId);
  if (automationToken) await lockWorkspaceForCertOpsSideEffect({ client, workspaceId });
  const policy = await client.query("SELECT certops_paused, certops_require_approval_always FROM workspaces WHERE id = $1", [workspaceId]);
  const waiting = await client.query(
    `SELECT COUNT(*)::int AS workspace_total,
            COUNT(*) FILTER (WHERE r.${owner.column} = $2)::int AS mine
       FROM certificate_jobs j
       JOIN operator_action_requests r ON r.job_id = j.id AND r.workspace_id = j.workspace_id
      WHERE j.workspace_id = $1 AND j.status = 'pending_approval'`,
    [workspaceId, owner.id],
  );
  const workspaceLimit = assistantPendingLimit(resolveRenewalPerCaCap());
  if (policy.rows[0]?.certops_require_approval_always === true &&
      (waiting.rows[0].mine >= MAX_PENDING_PER_CONNECTION || waiting.rows[0].workspace_total >= workspaceLimit)) {
    throw fail(CODES.PENDING_LIMIT, "Too many automation token or assistant requests are waiting for approval");
  }

  // 4. The workspace must still allow new work. Taking this lock is what makes
  // a pause that commits first visible here.
  if (!automationToken) await lockWorkspaceForCertOpsSideEffect({ client, workspaceId });

  // 5. The world must still be what was previewed.
  await lockRenewalSources(client, workspaceId, plan.subject_id);
  const record = await reads.loadIdentity({ workspaceId, identityId: plan.identity_id, client });
  const certificate = record
    ? await loadManagedCertificateForRenewal({ db: client, workspaceId, certificateId: plan.subject_id })
    : null;
  const stillSame =
    record &&
    certificate &&
    record.managedCertificateId === plan.subject_id &&
    (record.fingerprintSha256 || "").toLowerCase() === (plan.bound_fingerprint_sha256 || "") &&
    (certificate.profile_id || null) === (plan.bound_profile_id || null) &&
    (!record.lifecycleStatus || record.lifecycleStatus === "active");
  if (!stillSame) throw fail(CODES.INTENT_STALE, "The certificate changed since the preview; preview again");
  let currentPayload, routing;
  try {
    currentPayload = await preflightManualRenewalJob({ client, workspaceId, certificateId: plan.subject_id, payload: {} });
    routing = await preflightManualRenewalRouting({
      client, workspaceId, certificateId: plan.subject_id, payload: currentPayload,
    });
  } catch (_error) {
    throw fail(CODES.INTENT_STALE, "The renewal configuration changed; preview again");
  }
  const effect = renewEffect({ certificate, workspacePaused: policy.rows[0]?.certops_paused === true, requireApprovalAlways: policy.rows[0]?.certops_require_approval_always === true });
  if (hashRenewalIntent(currentPayload) !== plan.bound_intent_hash || hashPlan({ operation: "renew", workspaceId, connectionId: owner.id, subjectId: plan.subject_id, boundFingerprint: plan.bound_fingerprint_sha256, boundProfileId: plan.bound_profile_id, intentHash: plan.bound_intent_hash, routing, effect }) !== plan.plan_hash) {
    throw fail(CODES.INTENT_STALE, "The renewal intent changed since the preview; preview again");
  }

  // 6. The job goes through the existing path, so approval, per-CA caps, the
  // lifecycle checks and dispatch guards all apply. The shared job creator
  // enforces workspace approval policy; the requester is the connection's person.
  const requestRecordId = randomUUID();
  let created;
  try {
    created = await manualRenewalJobCreator({ certificateId: plan.subject_id })({
      client,
      workspaceId,
      subjectType: "managed_certificate",
      subjectId: plan.subject_id,
      payload: {},
      source: "api",
      requestedByUserId: owner.userId,
      requestedByConnectionId: owner.connectionId,
      requiresApproval: false,
      idempotencyKey: `${automationToken ? "automation" : "mcp"}-renew:${requestRecordId}`,
      expectedRenewalRouting: routing,
      returnOutcome: true,
    });
  } catch (error) {
    if (error.code === CERTOPS_RENEWAL_ALREADY_IN_PROGRESS) {
      throw await renewalConflictForOwner(client, owner, error.jobId);
    }
    throw error;
  }
  const job = created.job || created;

  // Retain the non-null storage deadline for compatibility with existing rows.
  // Only approval-required jobs use or expose it; queued jobs do not expire here.
  const approvalExpiresAt = new Date(now.getTime() + APPROVAL_TTL_MS);
  const inserted = await client.query(
    `INSERT INTO operator_action_requests
       (id, workspace_id, ${owner.column}, user_id, request_id, plan_id, plan_hash,
        operation, identity_id, subject_id, job_id, approval_expires_at, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'renew', $8, $9, $10, $11, $12, $12)
     RETURNING *`,
    [requestRecordId, workspaceId, owner.id, owner.userId, requestId, planId, planHash, plan.identity_id, plan.subject_id, job.id, approvalExpiresAt, now],
  );
  return requestView(inserted.rows[0], job);
}

// Only a connection's own requests are visible to it. Another connection's
// request and a missing one are the same 404.
async function getRequest({ client, operator, automationToken, requireEligibleWorkspace, requestRecordId }) {
  const owner = renewalOwner(operator, automationToken);
  if (automationToken) await authorizeRenewal({ client, automationToken, requireEligibleWorkspace });
  if (!UUID.test(String(requestRecordId || ""))) throw fail(CODES.NOT_FOUND, "Not found");
  const found = await client.query(
    `SELECT * FROM operator_action_requests WHERE id = $1 AND ${owner.column} = $2 AND workspace_id = $3`,
    [requestRecordId, owner.id, owner.workspaceId],
  );
  const row = found.rows[0];
  if (!row) throw fail(CODES.NOT_FOUND, "Not found");
  return requestView(row, await loadJob(client, owner.workspaceId, row.job_id));
}

async function listRequests({ client, operator, limit = 25, offset = 0 }) {
  const rows = await client.query(
    `SELECT * FROM operator_action_requests
      WHERE connection_id = $1 AND workspace_id = $2
      ORDER BY created_at DESC, id ASC LIMIT $3 OFFSET $4`,
    [operator.connectionId, operator.workspaceId, limit, offset],
  );
  const total = await client.query(
    "SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE connection_id = $1 AND workspace_id = $2",
    [operator.connectionId, operator.workspaceId],
  );
  const items = [];
  for (const row of rows.rows) {
    items.push(requestView(row, await loadJob(client, operator.workspaceId, row.job_id)));
  }
  return { items, total: total.rows[0].n };
}

// Withdraw a request waiting for approval, or queued without requiring approval.
// Authentication, scope and ownership still apply, but the write gates and the
// workspace pause do not: being able to take a request back must not depend on
// new work being allowed. Withdrawal and approval race on the job row, and
// exactly one wins.
async function cancelRequest({ client, operator, requestRecordId }) {
  const locked = await lockConnectionAuthority({ client, connectionId: operator.connectionId });
  if (!locked.valid) throw fail(CODES.UNAUTHORIZED, "Operator connection authentication required");
  const scopes = locked.authority.scopes;
  if (!scopes.includes("mcp:issue:request") && !scopes.includes("mcp:renew:request")) {
    throw fail(CODES.SCOPE_DENIED, "Operator connection scope denied");
  }
  if (!UUID.test(String(requestRecordId || ""))) throw fail(CODES.NOT_FOUND, "Not found");
  const found = await client.query(
    `SELECT * FROM operator_action_requests
      WHERE id = $1 AND connection_id = $2 AND workspace_id = $3 FOR UPDATE`,
    [requestRecordId, operator.connectionId, operator.workspaceId],
  );
  const row = found.rows[0];
  const scope = row?.operation === "issue" ? "mcp:issue:request"
    : row?.operation === "renew" ? "mcp:renew:request" : null;
  if (!scope) throw fail(CODES.NOT_FOUND, "Not found");
  if (!scopes.includes(scope)) {
    throw fail(CODES.SCOPE_DENIED, "Operator connection scope denied");
  }
  if (row.state_override === "cancelled") {
    return requestView(row, await loadJob(client, operator.workspaceId, row.job_id), { replayed: true });
  }
  const cancelled = await client.query(
    `UPDATE certificate_jobs
        SET status = 'cancelled', canceled_at = NOW(), updated_at = NOW(),
            error_code = 'withdrawn_by_requester'
      WHERE workspace_id = $1 AND id = $2
        AND (status = 'pending_approval' OR (status = 'pending' AND approved_at IS NULL
          AND (operation <> 'renew' OR (attempt_count=0 AND claim_id IS NULL
            AND claimed_by_agent_id IS NULL AND started_at IS NULL
            AND lease_expires_at IS NULL AND lease_renewed_at IS NULL))))
      RETURNING workspace_id, id AS job_id`,
    [operator.workspaceId, row.job_id],
  );
  if (!cancelled.rows[0]) {
    // Approval got there first (or the job moved on). Say so; do not claim
    // that anything was prevented.
    throw fail(CODES.NOT_CANCELLABLE, "The request was approved or has already moved beyond the queue");
  }
  await releaseUnclaimedAcmeStoreEnrollmentsTx(client, cancelled.rows);
  const updated = await client.query(
    `UPDATE operator_action_requests
        SET state_override = 'cancelled', state_reason = 'withdrawn_by_requester', updated_at = NOW()
      WHERE id = $1 RETURNING *`,
    [row.id],
  );
  return requestView(updated.rows[0], { id: row.job_id, status: "cancelled", error_code: null });
}

module.exports = {
  assistantPendingLimit,
  createRenewPlan,
  submitRenewRequest,
  getRequest,
  listRequests,
  cancelRequest,
  requestView,
  resolveRenewable,
  _shared: { UUID, randomUUID, untrustedText, lockWorkspaceForCertOpsSideEffect, manualRenewalJobCreator, loadManagedCertificateForRenewal, APPROVAL_TTL_MS, MAX_PENDING_PER_CONNECTION, hashPlan },
};
