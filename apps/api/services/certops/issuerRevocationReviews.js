"use strict";

const { hasActiveJobApprover, isSoloConfirmationEnabled } = require("./jobApprovalAuthority");

const CONFIRMATION_CLEARED = "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_CLEARED";
const CONFIRM_AGAIN = "The person who requested this revocation must confirm it again. A manager can also cancel it.";
const CLEARED_MESSAGES = Object.freeze({
  approval_setting_changed: `The Job approval setting changed. ${CONFIRM_AGAIN}`,
  permission_changed: `A permission of the requester or approver changed. ${CONFIRM_AGAIN}`,
  workspace_policy_changed: `The workspace settings or its managers changed. ${CONFIRM_AGAIN}`,
});

function failure(message, code, statusCode = 409) {
  return Object.assign(new Error(message), { code, statusCode });
}

// lock: "wait" and "skip" need a transaction. "skip" returns null when another
// transaction is changing the workspace.
async function loadPolicy(client, workspaceId, env, { lock = "wait" } = {}) {
  const { rows: [row] } = await client.query(
    `SELECT certops_manual_rollout_revision, certops_require_approval_always, certops_paused
       FROM workspaces WHERE id = $1${lock === "none" ? "" : ` FOR SHARE${lock === "skip" ? " SKIP LOCKED" : ""}`}`,
    [workspaceId],
  );
  if (!row) return null;
  return {
    revision: String(row.certops_manual_rollout_revision),
    independent: row.certops_require_approval_always === true || !isSoloConfirmationEnabled(env),
    paused: row.certops_paused === true,
  };
}

// The job row lock orders every change of its reviews.
async function loadLiveReview(client, workspaceId, jobId) {
  const { rows: [review] } = await client.query(
    `SELECT sequence, confirmed_by_user_id, confirmed_at, policy_revision, requires_independent_approval,
            approved_by_user_id, approved_at, cleared_at, cleared_reason
       FROM certops_issuer_revocation_reviews
      WHERE workspace_id = $1 AND job_id = $2 AND cleared_at IS NULL`,
    [workspaceId, jobId],
  );
  return review || null;
}

// Null while the review still authorizes the request. The revision only
// increases, so restoring an earlier setting never restores a review.
async function clearedReason(client, workspaceId, review, policy) {
  if (!review) return "workspace_policy_changed";
  if (review.requires_independent_approval !== policy.independent) return "approval_setting_changed";
  for (const userId of [review.confirmed_by_user_id, review.approved_by_user_id]) {
    if (userId != null && !await hasActiveJobApprover(client, workspaceId, userId)) return "permission_changed";
  }
  return String(review.policy_revision) === policy.revision ? null : "workspace_policy_changed";
}

async function openReview({ client, workspaceId, jobId, userId, policy }) {
  await client.query(
    `INSERT INTO certops_issuer_revocation_reviews
       (workspace_id, job_id, sequence, confirmed_by_user_id, policy_revision, requires_independent_approval)
     SELECT $1, $2, COALESCE(MAX(sequence), 0) + 1, $3, $4, $5
       FROM certops_issuer_revocation_reviews WHERE workspace_id = $1 AND job_id = $2`,
    [workspaceId, jobId, userId, policy.revision, policy.independent],
  );
}

// Caller holds the row lock of a job that is waiting for approval or dispatch.
async function clearReview({ client, job, reason }) {
  const { computeJobPayloadApprovalHash, invalidateApprovalForClaim } = require("./jobApprovals");
  await client.query(
    `UPDATE certops_issuer_revocation_reviews SET cleared_at = NOW(), cleared_reason = $3
      WHERE workspace_id = $1 AND job_id = $2 AND cleared_at IS NULL`,
    [job.workspace_id, job.id, reason],
  );
  await invalidateApprovalForClaim({
    client, workspaceId: job.workspace_id, jobId: job.id,
    staleHash: job.approved_payload_hash, currentHash: computeJobPayloadApprovalHash(job.payload),
    reason: CLEARED_MESSAGES[reason],
  });
  await client.query(
    "UPDATE certificate_jobs SET error_code = $3, error_message = $4 WHERE workspace_id = $1 AND id = $2",
    [job.workspace_id, job.id, CONFIRMATION_CLEARED, CLEARED_MESSAGES[reason]],
  );
}

// Called by approveJob in its transaction, so the job approval and the review
// it answers are recorded together. An earlier approval never covers a new review.
async function approveReview({ client, workspaceId, jobId, approverUserId, env }) {
  const policy = await loadPolicy(client, workspaceId, env, { lock: "skip" });
  if (!policy) {
    throw failure("The workspace settings are being changed. Try again.", "CERTOPS_ISSUER_REVOCATION_BUSY");
  }
  const review = await loadLiveReview(client, workspaceId, jobId);
  const reason = policy.paused ? "workspace_policy_changed" : await clearedReason(client, workspaceId, review, policy);
  if (reason) throw failure(CLEARED_MESSAGES[reason], CONFIRMATION_CLEARED);
  if (!review.requires_independent_approval || !await hasActiveJobApprover(client, workspaceId, approverUserId)) {
    throw failure("This revocation cannot be approved by this user.", "CERTOPS_ISSUER_REVOCATION_APPROVER_INVALID", 403);
  }
  await client.query(
    `UPDATE certops_issuer_revocation_reviews SET approved_by_user_id = $3, approved_at = NOW()
      WHERE workspace_id = $1 AND job_id = $2 AND cleared_at IS NULL`,
    [workspaceId, jobId, approverUserId],
  );
}

module.exports = {
  CLEARED_MESSAGES,
  CONFIRMATION_CLEARED,
  approveReview,
  clearReview,
  clearedReason,
  failure,
  loadLiveReview,
  loadPolicy,
  openReview,
};
