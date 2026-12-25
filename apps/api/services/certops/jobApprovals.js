"use strict";

/**
 * CertOps human approval gates (control-plane orchestration).
 *
 * A certificate job created with requiresApproval starts at
 * pending_approval and is invisible to the agent claim path (which only
 * selects status = 'pending'). Three invariants are enforced here:
 *
 * 1. Independent approval normally requires someone other than the recorded
 *    requester. A self-hosted deployment can opt into an explicit solo
 *    confirmation for eligible jobs. The same human actor is recorded with
 *    separate authority metadata. API-token and assistant jobs retain their
 *    existing independent review requirements.
 * 2. Payload-hash binding: every approval records a SHA256 hash of the
 *    canonical job payload at approval time, using the exact same
 *    canonical-JSON module the job-signing service uses
 *    (packages/contracts/certops/canonical-json.cjs), so the bound bytes
 *    can never drift from what the agent would be dispatched.
 * 3. Invalidation on edit: no human route mutates certificate_jobs.payload
 *    after creation today (the only writer is the controller-provisioning
 *    intent service, pre-dispatch, inside its own creation transaction),
 *    but the guard is enforced defensively anyway: the agent claim path
 *    re-hashes the current payload and, on mismatch with the stored
 *    approved_payload_hash, flips the job back to pending_approval and
 *    records an 'invalidated' ledger row instead of dispatching it.
 *
 * Decision history lives in the append-only certops_job_approvals table;
 * the current binding is denormalized onto certificate_jobs
 * (approved_by_user_id / approved_at / approved_payload_hash) so the claim
 * guard needs no join. Zero-custody: only hashes, ids, decisions, and
 * bounded public reasons are stored, never key material.
 */

const crypto = require("node:crypto");
const { pool } = require("../../db/database");
const {
  canonicalizeJobPayload,
} = require("../../../../packages/contracts/certops/canonical-json.cjs");
const {
  assertNoPrivateKeyMaterial,
  containsGenericSecretMaterial,
  containsPrivateKeyMaterial,
  redactGenericSecrets,
} = require("../../utils/secretMaterial");
const { writeAudit } = require("../audit");
const {
  SOLO_CONFIRMATION,
  WORKSPACE_POLICY,
  hasActiveJobApprover,
  isLatestSoloRollout,
  isSoloConfirmationEligible,
  isSoloConfirmationEnabled,
  loadSoloApprovalPolicy,
} = require("./jobApprovalAuthority");
const {
  CERTOPS_JOB_NOT_FOUND,
  appendCertificateJobLog,
  jobFromRow,
  normalizeRequiredId,
  normalizeWorkspaceId,
  serviceError,
  validateRenewalProfileOnPayload,
} = require("./jobs");
const { onTrustJobTerminalTransition } = require("./trustAnchors");
const { isAcmeStoreEnrollmentJob, cancelUnstartedAcmeStoreEnrollmentTx } = require("./acmeStorePersistence");

// --- Frozen error codes ---
// 403-shaped: the requester may not approve their own job.
const CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN =
  "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN";
// 409-shaped: the job is not awaiting approval (already approved/rejected/
// running/terminal). Double-approve is a conflict, not an idempotent no-op,
// because the second decision may bind a different payload hash.
const CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL =
  "CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL";
const CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE = "CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE";
// 400-shaped input errors.
const CERTOPS_APPROVAL_APPROVER_REQUIRED =
  "CERTOPS_APPROVAL_APPROVER_REQUIRED";
const CERTOPS_APPROVAL_REASON_INVALID = "CERTOPS_APPROVAL_REASON_INVALID";

// 409-shaped: the job came from an operator connection that has ended, or its
// approval window passed. The request is no longer something a person should
// approve, and nothing about the job is changed by refusing.
const CERTOPS_APPROVAL_REQUEST_STALE = "CERTOPS_APPROVAL_REQUEST_STALE";
const CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE = "CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE";

const MAX_APPROVAL_REASON_LENGTH = 1024;

/**
 * Runs fn inside a transaction when the caller did not supply a client.
 * Approval decisions write three rows (job status, ledger, job log): they
 * must land atomically, never as independent autocommit statements. Callers
 * that pass options.client own the surrounding transaction themselves.
 */
async function withDecisionTransaction(options, fn) {
  if (options.client) return fn(options.client);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackError) {
      // The original error is more useful to the caller.
    }
    throw error;
  } finally {
    client.release();
  }
}

const SAFE_APPROVAL_SELECT_FIELDS = `
  id,
  workspace_id,
  job_id,
  decision,
  approved_by_user_id,
  approval_authority,
  payload_hash,
  canonical_intent_hash,
  reason,
  created_at
`;

function dateToIso(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function approvalFromRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    jobId: row.job_id,
    decision: row.decision,
    approvedByUserId: row.approved_by_user_id ?? null,
    ...(row.approval_authority ? { approvalAuthority: row.approval_authority } : {}),
    payloadHash: row.payload_hash ?? null,
    canonicalIntentHash: row.canonical_intent_hash ?? null,
    reason: row.reason ?? null,
    createdAt: dateToIso(row.created_at),
  };
}

/**
 * A job created through an operator connection may only be approved while the
 * connection is still good and the approval window is open (ADR-0015).
 * The connection row is locked, so a revocation and an approval
 * cannot both succeed: whichever commits first decides, and the other sees it.
 * Jobs with no connection are untouched.
 */
async function assertOperatorRequestStillApprovable(db, job) {
  if (!job.requestedByConnectionId) {
    if (job.operation !== "renew" || job.source !== "api" || job.requestedByUserId != null) return;
    const { rows: [request] } = await db.query(
      `SELECT 1 FROM operator_action_requests WHERE job_id = $1 AND workspace_id = $2
        AND automation_token_id IS NOT NULL AND (state_override IS NOT NULL OR approval_expires_at <= NOW())`,
      [job.id, job.workspaceId],
    );
    if (request) throw serviceError("This renewal request's approval window ended", CERTOPS_APPROVAL_REQUEST_STALE);
    return;
  }
  const allowed = await require("../operator/jobAuthority").lockOperatorJobAuthority({
    client: db, connectionId: job.requestedByConnectionId,
    workspaceId: job.workspaceId, requesterUserId: job.requestedByUserId,
    operation: job.operation,
  });
  const request = await db.query(
    `SELECT approval_expires_at, state_override FROM operator_action_requests
      WHERE job_id = $1 AND workspace_id = $2`,
    [job.id, job.workspaceId],
  );
  const req = request.rows[0];
  const lapsed = !req || req.state_override || new Date(req.approval_expires_at) <= new Date();
  if (!allowed || lapsed) {
    throw serviceError(
      "This request came from an assistant connection that has ended or whose approval window passed",
      CERTOPS_APPROVAL_REQUEST_STALE,
    );
  }
}

/**
 * SHA256 hex of the canonical serialization of a job payload. This is the
 * exact byte contract the job signer uses (canonical-json.cjs), so the
 * approval binds precisely the bytes an agent would receive.
 */
function computeJobPayloadApprovalHash(payload) {
  const canonical = canonicalizeJobPayload(
    payload && typeof payload === "object" && !Array.isArray(payload)
      ? payload
      : {},
  );
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Canonical execution intent: operation + subject + target + profile snapshot
 * + payload. Bound at approval time and re-checked at claim/dispatch so an
 * approval cannot be silently reinterpreted against a different job.
 */
function buildCanonicalExecutionIntent(job) {
  const payload =
    job.payload && typeof job.payload === "object" && !Array.isArray(job.payload)
      ? job.payload
      : {};
  return {
    operation: job.operation || null,
    subjectType: job.subjectType || null,
    subjectId: job.subjectId || null,
    targetId: payload.targetId || payload.target?.id || null,
    profileId: payload.profileId || payload.profile?.id || null,
    profileSnapshot: payload.profileSnapshot || payload.profile || null,
    commandRef: payload.commandRef || null,
    action: payload.action || null,
    ...(job.requestedByConnectionId ? { operatorRouting: {
      assignedAgentId: job.assignedAgentId ?? null,
      requiredTargetSelector: job.requiredTargetSelector ?? null,
      requiredDnsProvider: job.requiredDnsProvider ?? null,
      requiredCommandProfile: job.requiredCommandProfile ?? null,
    } } : {}),
    payload,
    ...(job.adcsApprovalBinding ? { adcsEnrollment: job.adcsApprovalBinding } : {}),
    ...(job.operation === "execute-deployment-destination" ? {
      destinationRouting: {
        assignedAgentId: job.assignedAgentId ?? null,
        requiredTargetSelector: job.requiredTargetSelector ?? null,
      },
    } : {}),
  };
}

// Read the authority being approved from persisted rows, not from payload
// fields. The enrollment row is locked for the approval transaction; claim
// recomputes the same binding while its own enrollment lock is held.
async function loadStoreApprovalBinding(db, job) {
  if (job.payload?.target?.type !== "windows-cert-store") return null;
  if (!job.enrollmentId && job.id && job.assignedAgentId && job.subjectType === "managed_certificate") {
    const sql = `SELECT e.id,e.agent_id,e.certificate_id,e.request_bytes,e.request_sha256 FROM certops_acme_store_enrollments e
      WHERE e.workspace_id=$1::uuid AND e.current_job_id=$2::uuid AND e.agent_id=$3::uuid AND e.certificate_id::text=$4 AND e.state<>'cancelled_no_effect'`;
    const params = [job.workspaceId, job.id, job.assignedAgentId, job.subjectId];
    const result = await db.query(`${sql} FOR SHARE OF e SKIP LOCKED`, params);
    const row = result.rows[0];
    if (!row) return (await db.query(sql, params)).rows[0] ? undefined : null;
    const bytes = Buffer.from(row.request_bytes), digest = crypto.createHash("sha256").update(bytes).digest("hex");
    if (digest !== row.request_sha256) return null;
    let snapshot;
    try { snapshot = JSON.parse(bytes.toString("utf8")); } catch { return null; }
    const target = job.payload.target;
    if (snapshot.workspaceId !== job.workspaceId || snapshot.certificateId !== String(row.certificate_id) ||
        snapshot.agentId !== String(row.agent_id) || snapshot.target?.type !== "windows-cert-store" ||
        snapshot.target?.reference !== target.reference || snapshot.target?.store !== "My" || target.store !== "My") return null;
    return { kind: "acme", enrollmentId: String(row.id), agentId: String(row.agent_id), snapshotSha256: digest };
  }
  if (!job.enrollmentId || !job.assignedAgentId || job.subjectType !== "managed_certificate") return null;
  const bindingQuery = `SELECT e.id,e.agent_id,e.issuer_id,e.certificate_id,e.snapshot_bytes,e.snapshot_sha256,e.deploy_target,e.state
       FROM certificate_enrollments e
       JOIN certificate_issuers i ON i.workspace_id=e.workspace_id AND i.id=e.issuer_id AND i.kind='adcs'
       JOIN managed_certificates mc ON mc.workspace_id=e.workspace_id AND mc.id=e.certificate_id
      WHERE e.workspace_id=$1 AND e.id=$2::uuid AND e.agent_id=$3::uuid
        AND e.certificate_id::text=$4 AND mc.deployed_agent_id=e.agent_id
        AND e.deploy_target=$5::jsonb`;
  const params = [job.workspaceId, job.enrollmentId, job.assignedAgentId, job.subjectId, JSON.stringify(job.payload.target)];
  const result = await db.query(`${bindingQuery} FOR SHARE OF e SKIP LOCKED`, params);
  const row = result.rows[0];
  if (!row) {
    // A concurrent cancellation or result may own the enrollment before it
    // touches the job. Do not wait in the inverse order, or invalidate a
    // valid approval merely because its row is temporarily locked.
    const visible = await db.query(bindingQuery, params);
    return visible.rows[0] ? undefined : null;
  }
  const bytes = Buffer.from(row.snapshot_bytes);
  const digest = crypto.createHash("sha256").update(bytes).digest("hex");
  if (digest !== row.snapshot_sha256) return null;
  let snapshot;
  try { snapshot = JSON.parse(bytes.toString("utf8")); } catch { return null; }
  const target = row.deploy_target;
  const destination = crypto.createHash("sha256").update(JSON.stringify({ type: "windows-cert-store", reference: target.reference, store: "My" })).digest("hex");
  if (target.type !== "windows-cert-store" || target.store !== "My" || snapshot.destinationType !== target.type ||
      snapshot.destinationSha256 !== destination || String(snapshot.issuerId) !== String(row.issuer_id)) return null;
  return { enrollmentId: String(row.id), agentId: String(row.agent_id), issuerId: String(row.issuer_id), snapshotSha256: digest };
}

function computeCanonicalIntentHash(job) {
  const intent = buildCanonicalExecutionIntent(job);
  const canonical = canonicalizeJobPayload(intent);
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function normalizeApproverUserId(value) {
  if (value === undefined || value === null || value === "") {
    throw serviceError(
      "An authenticated approver user is required",
      CERTOPS_APPROVAL_APPROVER_REQUIRED,
    );
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw serviceError(
        "An authenticated approver user is required",
        CERTOPS_APPROVAL_APPROVER_REQUIRED,
      );
    }
    return value;
  }
  const parsed = Number.parseInt(String(value).trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw serviceError(
      "An authenticated approver user is required",
      CERTOPS_APPROVAL_APPROVER_REQUIRED,
    );
  }
  return parsed;
}

function normalizeReason(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw serviceError(
      "Approval reason is invalid",
      CERTOPS_APPROVAL_REASON_INVALID,
    );
  }
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > MAX_APPROVAL_REASON_LENGTH) {
    throw serviceError(
      "Approval reason is invalid",
      CERTOPS_APPROVAL_REASON_INVALID,
    );
  }
  assertNoPrivateKeyMaterial(trimmed);
  if (containsPrivateKeyMaterial(trimmed) || containsGenericSecretMaterial(trimmed)) {
    throw serviceError(
      "Approval reason must not contain secret material",
      CERTOPS_APPROVAL_REASON_INVALID,
    );
  }
  // Defense in depth: scrub any residual secret-shaped substrings.
  return redactGenericSecrets(trimmed);
}

/**
 * Non-requester rule. requested_by_user_id is the authority: when it is set
 * and equals the approver, the approval is forbidden. Jobs requested via an
 * API token have requested_by_user_id = null and may be approved by any
 * authorized member (the token does not map to a session user in this
 * schema; if a caller resolves such a mapping it must pass the resolved id
 * as requestedByUserId at creation time to get self-approval protection).
 */
function assertNonRequester(job, approverUserId) {
  if (
    job.requestedByUserId !== null &&
    job.requestedByUserId !== undefined &&
    String(job.requestedByUserId) === String(approverUserId)
  ) {
    throw serviceError(
      "The user who requested a CertOps job cannot approve it",
      CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN,
    );
  }
}

async function loadJobForApproval(db, workspaceId, jobId, { lock = false } = {}) {
  const result = await db.query(
    `SELECT id, workspace_id, operation, status, mode, source, payload,
            subject_type, subject_id, enrollment_id, assigned_agent_id, required_target_selector,
            required_dns_provider, required_command_profile,
            requested_by_user_id, requested_by_api_token_id, requested_by_connection_id,
            approved_by_user_id, approval_authority, approved_at, approved_payload_hash,
            approved_canonical_intent_hash
       FROM certificate_jobs
      WHERE workspace_id = $1
        AND id = $2
      LIMIT 1 ${lock ? "FOR UPDATE" : ""}`,
    [workspaceId, jobId],
  );
  const row = result.rows[0];
  if (!row) {
    throw serviceError("Certificate job not found", CERTOPS_JOB_NOT_FOUND);
  }
  const job = jobFromRow(row);
  job.enrollmentId = row.enrollment_id || null;
  return job;
}

async function insertApprovalDecision(db, {
  workspaceId,
  jobId,
  decision,
  approvedByUserId = null,
  approvalAuthority = null,
  payloadHash = null,
  canonicalIntentHash = null,
  reason = null,
}) {
  const result = await db.query(
    `INSERT INTO certops_job_approvals (
       workspace_id,
       job_id,
       decision,
       approved_by_user_id,
       payload_hash,
       canonical_intent_hash,
       reason,
       approval_authority
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
     RETURNING ${SAFE_APPROVAL_SELECT_FIELDS}`,
    [
      workspaceId,
      jobId,
      decision,
      approvedByUserId,
      payloadHash,
      canonicalIntentHash,
      reason,
      approvalAuthority,
    ],
  );
  return approvalFromRow(result.rows[0]);
}

/**
 * Read model for the approval gate of one job: current status, whether the
 * job is awaiting approval, the current binding, and whether that binding
 * still matches the live payload (invalid = void, will be flipped back by
 * the claim guard).
 */
async function requestApprovalState(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);

  const job = await loadJobForApproval(db, workspaceId, jobId);
  if (job.payload?.target?.type === "windows-cert-store") job.adcsApprovalBinding = await loadStoreApprovalBinding(db, job);
  const currentPayloadHash = computeJobPayloadApprovalHash(job.payload);
  const currentCanonicalIntentHash = computeCanonicalIntentHash(job);
  const approvalValid =
    (job.approvalAuthority !== SOLO_CONFIRMATION || isSoloConfirmationEnabled(options.env)) &&
    (job.payload?.target?.type !== "windows-cert-store" || Boolean(job.adcsApprovalBinding && job.approvedCanonicalIntentHash)) &&
    job.approvedPayloadHash !== null &&
    job.approvedPayloadHash === currentPayloadHash &&
    (!job.approvedCanonicalIntentHash ||
      job.approvedCanonicalIntentHash === currentCanonicalIntentHash);

  const history = await db.query(
    `SELECT ${SAFE_APPROVAL_SELECT_FIELDS}
       FROM certops_job_approvals
      WHERE workspace_id = $1
        AND job_id = $2
      ORDER BY created_at DESC, id ASC
      LIMIT 50`,
    [workspaceId, jobId],
  );

  return {
    jobId: job.id,
    workspaceId: job.workspaceId,
    status: job.status,
    awaitingApproval: job.status === "pending_approval",
    approvedByUserId: job.approvedByUserId,
    ...(job.approvalAuthority ? { approvalAuthority: job.approvalAuthority } : {}),
    approvedAt: job.approvedAt,
    approvedPayloadHash: job.approvedPayloadHash,
    approvedCanonicalIntentHash: job.approvedCanonicalIntentHash ?? null,
    currentPayloadHash,
    currentCanonicalIntentHash,
    approvalValid,
    decisions: history.rows.map(approvalFromRow),
  };
}

/**
 * Approve or explicitly confirm a pending_approval job, bind the
 * canonical payload hash, move the job to the claimable 'pending' status,
 * persist the decision ledger row, and append the approval.granted job-log
 * event. The status write is a compare-and-swap on pending_approval so a
 * concurrent approve/reject/cancel loses cleanly with a conflict.
 *
 * The pending_approval -> approved -> pending hops are both legal in
 * JOB_STATUS_TRANSITIONS; approval applies them as one atomic composite
 * because an approved-but-not-yet-claimable intermediate state has no
 * separate meaning in this per-job gate.
 */
function computeSoloReviewHash(job, policyRevision) {
  return crypto.createHash("sha256").update(JSON.stringify([
    SOLO_CONFIRMATION, policyRevision, job.id, job.workspaceId, job.requestedByUserId,
    job.source, job.mode, computeCanonicalIntentHash(job),
  ])).digest("hex");
}

async function requestApprovalReview(options) {
  const db = options.client || pool;
  const job = await loadJobForApproval(db, normalizeWorkspaceId(options.workspaceId), normalizeRequiredId(options.jobId));
  const review = await require("../operator/approvalReview").buildAssistantApprovalReview({ db, job, intentHash: computeCanonicalIntentHash(job) });
  const result = { jobId: job.id, review: review ? { ...review, canApprove: options.viewerUserId == null || String(job.requestedByUserId) !== String(options.viewerUserId) } : null };
  if (!isSoloConfirmationEnabled(options.env)) return result;
  const requiresStoreBinding = job.payload?.target?.type === "windows-cert-store";
  if (requiresStoreBinding) job.adcsApprovalBinding = await loadStoreApprovalBinding(db, job);
  const policyRevision = await loadSoloApprovalPolicy(db, job.workspaceId);
  const canConfirm = policyRevision !== null && job.status === "pending_approval" &&
    isSoloConfirmationEligible(job) && (!requiresStoreBinding || Boolean(job.adcsApprovalBinding)) &&
    await hasActiveJobApprover(db, job.workspaceId, options.viewerUserId) && await isLatestSoloRollout(db, job);
  return { ...result, soloReview: { canConfirm, reviewHash: canConfirm ? computeSoloReviewHash(job, policyRevision) : null } };
}

async function approveJob(options, { newlyCreatedJob = false, workspacePolicy = false } = {}) {
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);
  const approverUserId = normalizeApproverUserId(options.approverUserId);
  const reason = normalizeReason(options.reason);
  const logAppender = options.logAppender || appendCertificateJobLog;
  const solo = options.soloConfirm === true;

  return withDecisionTransaction(options, async (db) => {
  const soloPolicyRevision = solo && isSoloConfirmationEnabled(options.env)
    ? await loadSoloApprovalPolicy(db, workspaceId, { lock: true })
    : null;
  if (solo && (soloPolicyRevision === null ||
      !await hasActiveJobApprover(db, workspaceId, approverUserId, { lock: true }))) {
    throw serviceError("Solo confirmation requires an authorized operator and workspace Job approval off", CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE);
  }
  if (workspacePolicy && (await loadSoloApprovalPolicy(db, workspaceId, { lock: true }) === null ||
      !await hasActiveJobApprover(db, workspaceId, approverUserId, { lock: true }))) {
    throw serviceError("This job requires independent approval", CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN);
  }
  const job = await loadJobForApproval(db, workspaceId, jobId, { lock: true });
  if (job.status !== "pending_approval") {
    throw serviceError(
      "Certificate job is not awaiting approval",
      CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
    );
  }
  if (workspacePolicy && (job.operation !== "execute-deployment-destination" ||
      String(job.requestedByUserId) !== String(approverUserId))) {
    throw serviceError("This job requires independent approval", CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN);
  }
  if (solo && (!isSoloConfirmationEligible(job) || !await isLatestSoloRollout(db, job))) {
    throw serviceError("This job still requires independent approval", CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE);
  }
  if (!solo && !workspacePolicy) assertNonRequester(job, approverUserId);
  if (job.operation === "execute-deployment-destination") {
    const { assertDestinationExecutionSource, UNAVAILABLE } = require("./deploymentDestinations");
    if (!job.requestedByUserId || !job.assignedAgentId || job.mode !== "real") {
      throw serviceError("Destination execution needs a named requester and agent", UNAVAILABLE);
    }
    await assertDestinationExecutionSource({
      client: db, workspaceId, jobId, assignedAgentId: job.assignedAgentId, payload: job.payload,
    });
  }
  await assertOperatorRequestStillApprovable(db, job);
    if (job.requestedByConnectionId) {
      const { buildAssistantApprovalReview, REVIEW_REQUIRED, STALE } = require("../operator/approvalReview");
      const review = await buildAssistantApprovalReview({ db, job, intentHash: computeCanonicalIntentHash(job), lockSources: true });
      if (!review.current) throw serviceError("The assistant request changed or ended. Request a fresh preview.", STALE);
      if (!options.reviewHash || options.reviewHash !== review.reviewHash) {
        throw serviceError("Review the current assistant request before approving it", REVIEW_REQUIRED);
      }
    }


  if (job.payload?.target?.type === "windows-cert-store") {
    job.adcsApprovalBinding = await loadStoreApprovalBinding(db, job);
    if (!job.adcsApprovalBinding) throw serviceError("Machine-store enrollment binding is unavailable or invalid", CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE);
  }
  if (solo && !newlyCreatedJob && options.soloReviewHash !== computeSoloReviewHash(job, soloPolicyRevision)) {
    throw serviceError("Review the current exact job before confirming it", "CERTOPS_APPROVAL_REVIEW_REQUIRED");
  }

  // H6: approval binds against a fully resolved renewal profile snapshot in
  // the job payload, not a mutable certificate_profiles row reference.
  if (job.operation === "renew") {
    validateRenewalProfileOnPayload(job.payload, "renew", { required: true, adcsStoreEnrollment: Boolean(job.adcsApprovalBinding) });
  }

  const payloadHash = computeJobPayloadApprovalHash(job.payload);
  const canonicalIntentHash = computeCanonicalIntentHash(job);
  const approvalAuthority = workspacePolicy ? WORKSPACE_POLICY : solo ? SOLO_CONFIRMATION : null;

  const updated = await db.query(
    `UPDATE certificate_jobs
        SET status = 'pending',
            approved_by_user_id = $3,
            approved_at = NOW(),
            approved_payload_hash = $4,
            approved_canonical_intent_hash = $5,
            approval_authority = $17,
            queued_at = COALESCE(queued_at, NOW()),
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2
        AND status = 'pending_approval' AND payload = $6::jsonb
        AND COALESCE(mode, 'real') = $7 AND operation = $8
        AND subject_type IS NOT DISTINCT FROM $9 AND subject_id IS NOT DISTINCT FROM $10
        AND requested_by_connection_id IS NOT DISTINCT FROM $11
        AND requested_by_user_id IS NOT DISTINCT FROM $12
        AND assigned_agent_id IS NOT DISTINCT FROM $13
        AND required_target_selector IS NOT DISTINCT FROM $14
        AND required_dns_provider IS NOT DISTINCT FROM $15
        AND required_command_profile IS NOT DISTINCT FROM $16
      RETURNING id, status, approved_by_user_id, approved_at,
                approved_payload_hash, approved_canonical_intent_hash, approval_authority`,
    [workspaceId, jobId, approverUserId, payloadHash, canonicalIntentHash, JSON.stringify(job.payload), job.mode || "real", job.operation, job.subjectType, job.subjectId, job.requestedByConnectionId, job.requestedByUserId, job.assignedAgentId ?? null, job.requiredTargetSelector ?? null, job.requiredDnsProvider ?? null, job.requiredCommandProfile ?? null, approvalAuthority],
  );
  const row = updated.rows[0];
  if (!row) {
    // Lost the compare-and-swap race: someone else decided first.
    throw serviceError(
      "Certificate job is not awaiting approval",
      CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
    );
  }

  const approval = await insertApprovalDecision(db, {
    workspaceId,
    jobId,
    decision: "approved",
    approvedByUserId: approverUserId,
    approvalAuthority,
    payloadHash,
    canonicalIntentHash,
    reason,
  });

  if (job.payload?.distributionRollout || job.payload?.distributionPolicyApproval) {
    await require("./outbox").enqueueOutboxEvent({ client:db,workspaceId,
      eventType:"distribution_approval_granted",dedupeKey:jobId,payload:{ jobId } });
    await db.query(`UPDATE operational_notifications SET resolved_at=NOW(),updated_at=NOW()
      WHERE workspace_id=$1 AND dedupe_key=$2 AND resolved_at IS NULL`,[workspaceId,`distribution_approval:${jobId}`]);
  }

  await logAppender({
    client: db,
    workspaceId,
    jobId,
    eventType: "approval.granted",
    status: "pending",
    message: reason,
    metadata: {
      payloadHash,
      canonicalIntentHash,
      approvedByUserId: String(approverUserId),
      ...(approvalAuthority ? { approvalAuthority } : {}),
    },
    createdByUserId: approverUserId,
  });

  await writeAudit({
    client: db,
    actorUserId: approverUserId,
    subjectUserId: approverUserId,
    action: workspacePolicy ? "CERTOPS_JOB_POLICY_AUTHORIZED"
      : solo ? "CERTOPS_JOB_SOLO_CONFIRMED" : "CERTOPS_JOB_APPROVAL_GRANTED",
    targetType: "certificate_job",
    targetId: jobId,
    workspaceId,
    metadata: {
      jobId,
      status: row.status,
      payloadHash: row.approved_payload_hash,
      canonicalIntentHash: row.approved_canonical_intent_hash,
      ...(approvalAuthority ? { approvalAuthority } : {}),
      ...(reason ? { reason } : {}),
    },
  });

  return {
    jobId: String(row.id),
    status: row.status,
    approvedByUserId: row.approved_by_user_id,
    ...(approvalAuthority ? { approvalAuthority } : {}),
    approvedAt: dateToIso(row.approved_at),
    payloadHash: row.approved_payload_hash,
    canonicalIntentHash: row.approved_canonical_intent_hash,
    approval,
  };
  });
}

async function confirmNewJob({ client, job, soloConfirm, actorUserId, env }) {
  if (soloConfirm !== true) return job;
  if (!isSoloConfirmationEnabled(env) || !actorUserId || !client) {
    throw serviceError("Solo confirmation is unavailable for this request", CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE);
  }
  if (job.status !== "pending_approval") return job;
  if (String(job.requestedByUserId) !== String(actorUserId)) {
    throw serviceError("Only the requesting operator may confirm a job in one submission", CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE);
  }
  if (!isSoloConfirmationEligible(job) ||
      await loadSoloApprovalPolicy(client, job.workspaceId, { lock: true }) === null ||
      !await isLatestSoloRollout(client, job)) return job;
  const decision = await approveJob({
    client, workspaceId: job.workspaceId, jobId: job.id,
    approverUserId: actorUserId, soloConfirm: true, env,
  }, { newlyCreatedJob: true });
  return decidedJob(job, decision);
}

// With workspace Job approval off, an appliance deployment needs no second
// person. The job keeps its approval binding, and records that the workspace
// policy authorized it.
async function authorizeNewDestinationJob({ client, job, requireApprovalAlways, actorUserId }) {
  if (requireApprovalAlways !== false || job.operation !== "execute-deployment-destination" ||
      job.status !== "pending_approval" || !actorUserId || String(job.requestedByUserId) !== String(actorUserId) ||
      !await hasActiveJobApprover(client, job.workspaceId, actorUserId)) return job;
  return decidedJob(job, await approveJob({
    client, workspaceId: job.workspaceId, jobId: job.id, approverUserId: actorUserId,
  }, { workspacePolicy: true }));
}

function decidedJob(job, decision) {
  return { ...job, status: decision.status, approvedByUserId: decision.approvedByUserId,
    approvedAt: decision.approvedAt, approvedPayloadHash: decision.payloadHash,
    approvedCanonicalIntentHash: decision.canonicalIntentHash, approvalAuthority: decision.approvalAuthority };
}

/**
 * Reject a pending_approval job: same non-requester-independent guards
 * (any authorized member including the requester may withdraw/reject),
 * terminal 'rejected' status, ledger row, approval.rejected log event.
 */
async function rejectJob(options) {
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);
  const approverUserId = normalizeApproverUserId(options.approverUserId);
  const reason = normalizeReason(options.reason);
  const logAppender = options.logAppender || appendCertificateJobLog;

  return withDecisionTransaction(options, async (db) => {
  const job = await loadJobForApproval(db, workspaceId, jobId);
  if (job.status !== "pending_approval") {
    throw serviceError(
      "Certificate job is not awaiting approval",
      CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
    );
  }

  const updated = await db.query(
    `UPDATE certificate_jobs
        SET status = 'rejected',
            error_code = 'CERTOPS_APPROVAL_REJECTED',
            error_message = $3,
            completed_at = COALESCE(completed_at, NOW()),
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2
        AND status = 'pending_approval'
      RETURNING id, status`,
    [workspaceId, jobId, reason],
  );
  const row = updated.rows[0];
  if (!row) {
    throw serviceError(
      "Certificate job is not awaiting approval",
      CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
    );
  }

  if (isAcmeStoreEnrollmentJob(job) &&
      !await cancelUnstartedAcmeStoreEnrollmentTx({ client: db, workspaceId, jobId })) {
    throw serviceError("ACME Store enrollment has ongoing or uncertain work; reconcile it before retrying",
      CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE);
  }

  // ADR-0012 decision 20b: an approval denial is a terminal-negative
  // transition for a trust-anchor job. Unwinding here, in the same
  // transaction rejectJob already runs in, keeps the job's rejected status
  // and the installation row's unwound state from being observed apart.
  await onTrustJobTerminalTransition({
    client: db,
    job: { ...job, status: row.status },
  });

  const approval = await insertApprovalDecision(db, {
    workspaceId,
    jobId,
    decision: "rejected",
    approvedByUserId: approverUserId,
    payloadHash: null,
    canonicalIntentHash: null,
    reason,
  });

  await logAppender({
    client: db,
    workspaceId,
    jobId,
    eventType: "approval.rejected",
    status: "rejected",
    message: reason,
    metadata: { rejectedByUserId: String(approverUserId) },
    createdByUserId: approverUserId,
  });

  await writeAudit({
    client: db,
    actorUserId: approverUserId,
    subjectUserId: approverUserId,
    action: "CERTOPS_JOB_APPROVAL_REJECTED",
    targetType: "certificate_job",
    targetId: jobId,
    workspaceId,
    metadata: {
      jobId,
      status: row.status,
      ...(reason ? { reason } : {}),
    },
  });

  return {
    jobId: String(row.id),
    status: row.status,
    approval,
  };
  });
}

/**
 * Claim-side invalidation (called by agentDispatch inside the claim
 * transaction, on the same client). The caller already holds the row lock
 * (FOR UPDATE SKIP LOCKED) and has detected that the stored
 * approved_payload_hash no longer matches the current payload: void the
 * approval, flip the job back to pending_approval, record the ledger row
 * and the approval.invalidated log event. Never throws job-not-found; the
 * caller proved the row exists under lock.
 */
async function invalidateApprovalForClaim({
  client,
  workspaceId,
  jobId,
  staleHash,
  currentHash,
  reason = "Job payload changed after approval; the approval hash no longer matches",
  logAppender = appendCertificateJobLog,
}) {
  await client.query(
    `UPDATE certificate_jobs
        SET status = 'pending_approval',
            approved_by_user_id = NULL,
            approved_at = NULL,
            approved_payload_hash = NULL,
            approved_canonical_intent_hash = NULL,
            approval_authority = NULL,
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2`,
    [workspaceId, jobId],
  );

  const approval = await insertApprovalDecision(client, {
    workspaceId,
    jobId,
    decision: "invalidated",
    approvedByUserId: null,
    payloadHash: currentHash,
    canonicalIntentHash: null,
    reason,
  });

  await logAppender({
    client,
    workspaceId,
    jobId,
    eventType: "approval.invalidated",
    status: "pending_approval",
    message: reason === "Job payload changed after approval; the approval hash no longer matches"
      ? "Approval voided: payload hash mismatch detected at claim time" : reason,
    metadata: {
      staleApprovedPayloadHash: staleHash || null,
      currentPayloadHash: currentHash,
    },
  });

  return approval;
}

module.exports = {
  CERTOPS_APPROVAL_APPROVER_REQUIRED,
  CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
  CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE,
  CERTOPS_APPROVAL_REASON_INVALID,
  CERTOPS_APPROVAL_REQUEST_STALE,
  CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN,
  CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE,
  MAX_APPROVAL_REASON_LENGTH,
  approveJob,
  buildCanonicalExecutionIntent,
  computeCanonicalIntentHash,
  computeJobPayloadApprovalHash,
  authorizeNewDestinationJob,
  confirmNewJob,
  loadStoreApprovalBinding,
  invalidateApprovalForClaim,
  rejectJob,
  requestApprovalState,
  requestApprovalReview,
  _test: {
    approvalFromRow,
    assertNonRequester,
    buildCanonicalExecutionIntent,
    computeCanonicalIntentHash,
    normalizeApproverUserId,
    normalizeReason,
  },
};
