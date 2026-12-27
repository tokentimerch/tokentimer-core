"use strict";

const { randomUUID } = require("node:crypto");
const { writeAudit } = require("../audit");
const { redactGenericSecrets, redactPrivateKeyMaterial } = require("../../utils/secretMaterial");
const { appendCertificateJobLog, createCertificateJob, getCertificateJobById } = require("./jobs");
const { createManualCertificateJob } = require("./workspaceKillSwitch");
const { clearedReason, clearReview, failure, loadLiveReview, loadPolicy } = require("./issuerRevocationReviews");
const { inTransaction, isCoreIssuerRevocationDeployment, OPERATION: REQUEST_OPERATION, settleUnauthorizedRequest } = require("./issuerRevocationJobs");

// This service only reads OCSP and CRL status through the issuing agent. It must
// never create, retry or resend a revocation request.
const OPERATION = "verify-issuer-revocation";
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const DEFINITE = new Set(["revoked", "good", "issuer_revoked"]);

const START_SQL = `
  INSERT INTO certops_issuer_revocation_verifications
    (workspace_id, job_id, issuance_job_id, fingerprint_sha256, issuer_fingerprint_sha256, basis, deadline_at, next_check_at)
  SELECT j.workspace_id, j.id, r.job_id, r.fingerprint_sha256, r.issuer_fingerprint_sha256,
         CASE WHEN s.submission_state = 'accepted' THEN 'accepted' ELSE 'unknown' END,
         GREATEST(NOW(), LEAST(NOW() + INTERVAL '7 days', i.not_after)), NOW() + INTERVAL '5 minutes'
    FROM certificate_jobs j
    JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = j.workspace_id
     AND r.job_id::text = j.payload->>'issuerRevocationReceiptJobId'
     AND r.fingerprint_sha256 = j.payload->'issuerRevocation'->>'certificateSha256'
    JOIN certops_certificate_identities i ON i.workspace_id = r.workspace_id AND i.id = r.certificate_identity_id
    LEFT JOIN certops_issuer_revocation_submissions s ON s.workspace_id = j.workspace_id AND s.job_id = j.id
   WHERE j.operation = '${REQUEST_OPERATION}' AND j.issuer_revocation_release IS NULL`;

// Caller recorded the submission of a request that may have reached the CA.
async function startVerification({ client, workspaceId, jobId }) {
  await client.query(`${START_SQL} AND j.workspace_id = $1 AND j.id = $2
    ON CONFLICT (workspace_id, job_id) DO NOTHING`, [workspaceId, jobId]);
}

// A definite verdict is stored only for current evidence with a valid chain.
// Anything else is kept as "unknown" and proves nothing.
function usableStatus(status, now) {
  const checkedAt = new Date(status.checkedAt);
  const validUntil = status.validUntil ? new Date(status.validUntil) : null;
  const current = checkedAt.getTime() <= now + CLOCK_SKEW_MS && validUntil !== null &&
    validUntil.getTime() > Math.max(checkedAt.getTime(), now);
  const usable = !DEFINITE.has(status.verdict) || (current && status.chainStatus === "valid");
  return {
    verdict: usable ? status.verdict : "unknown", chainStatus: status.chainStatus, checkedAt, validUntil,
    detail: usable ? status.detail ?? null : "The status evidence was not current or its chain was not valid.",
  };
}

// Caller authenticated the agent and holds the row lock of the claimed source job.
async function recordObservation({ client, workspaceId, agentId, sourceJob, requestJobId, status }) {
  const { rows: [target] } = await client.query(
    `SELECT v.state, v.fingerprint_sha256, v.issuer_fingerprint_sha256, clock_timestamp() AS now
       FROM certops_issuer_revocation_verifications v
       JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = v.workspace_id AND r.job_id = v.issuance_job_id
      WHERE v.workspace_id = $1 AND v.job_id = $2 AND r.agent_id = $3 FOR UPDATE OF v`,
    [workspaceId, requestJobId, agentId],
  );
  if (!target || status.certificateSha256 !== target.fingerprint_sha256 ||
      status.issuerSha256 !== target.issuer_fingerprint_sha256) {
    throw failure("The status evidence is not for the certificate and issuer of this request",
      "CERTOPS_AGENT_RESULT_STATUS_INVALID");
  }
  const observed = usableStatus(status, target.now.getTime());
  const detail = typeof observed.detail === "string"
    ? redactGenericSecrets(redactPrivateKeyMaterial(observed.detail)).slice(0, 256) : null;
  const { rows: [observation] } = await client.query(
    `INSERT INTO certops_issuer_revocation_observations
       (workspace_id, request_job_id, fingerprint_sha256, issuer_fingerprint_sha256, source_job_id, claim_id,
        attempt_count, agent_id, verdict, chain_status, checked_at, valid_until, detail, revoked_issuer_fingerprint_sha256)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id`,
    [workspaceId, requestJobId, target.fingerprint_sha256, target.issuer_fingerprint_sha256, sourceJob.id, sourceJob.claim_id,
      sourceJob.attempt_count, agentId, observed.verdict, observed.chainStatus, observed.checkedAt, observed.validUntil,
      detail, status.revokedIssuerSha256 ?? null],
  );
  if (observed.verdict !== "revoked" || target.state === "confirmed") return { verdict: observed.verdict, confirmed: false };
  await client.query(
    `UPDATE certops_issuer_revocation_verifications
        SET state = 'confirmed', next_check_at = NULL, confirmed_observation_id = $3, confirmed_verdict = 'revoked', confirmed_at = NOW()
      WHERE workspace_id = $1 AND job_id = $2`, [workspaceId, requestJobId, observation.id]);
  // The proof also settles a request whose reply was lost.
  await client.query(
    `UPDATE certificate_jobs SET needs_operator_reconciliation = FALSE, reconciliation_reason = NULL, updated_at = NOW()
      WHERE workspace_id = $1 AND id = $2 AND needs_operator_reconciliation`, [workspaceId, requestJobId]);
  await appendCertificateJobLog({
    client, workspaceId, jobId: requestJobId, eventType: "evidence.attached",
    message: "Signed CA status evidence confirms that the certificate is revoked.",
    metadata: { observationId: String(observation.id), sourceJobId: String(sourceJob.id), checkedAt: observed.checkedAt.toISOString() },
  });
  await writeAudit({
    client, workspaceId, actorUserId: null, subjectUserId: null, action: "CERTOPS_ISSUER_REVOCATION_VERIFIED",
    targetType: "certificate_job", targetId: null,
    metadata: { jobId: String(requestJobId), fingerprintSha256: target.fingerprint_sha256, sourceJobId: String(sourceJob.id),
      checkedAt: observed.checkedAt.toISOString() },
  });
  return { verdict: observed.verdict, confirmed: true };
}

// The original leaf and issuer come from the immutable issuance receipt, so a
// renewed, replaced or retired registration does not change what is checked.
async function loadStatusCheck(client, job, agent, env = process.env) {
  if (!isCoreIssuerRevocationDeployment(env) || job.source !== "control-plane" || job.subject_type !== "external" ||
      String(job.assigned_agent_id) !== String(agent.id)) return null;
  const { rows: [row] } = await client.query(
    `SELECT a.agent_id, r.certificate_pem, r.issuer_pem, v.fingerprint_sha256, v.issuer_fingerprint_sha256
       FROM certops_issuer_revocation_verifications v
       JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = v.workspace_id AND r.job_id = v.issuance_job_id
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
      WHERE v.workspace_id = $1 AND v.job_id = $2 AND a.id = $3`,
    [job.workspace_id, job.subject_id, agent.id],
  );
  return row ? {
    workspaceId: String(job.workspace_id), agentId: row.agent_id, requestJobId: String(job.subject_id),
    certificatePem: row.certificate_pem, certificateSha256: row.fingerprint_sha256,
    issuerPem: row.issuer_pem, issuerSha256: row.issuer_fingerprint_sha256,
  } : null;
}

// Agent row first, then the verification: result ingestion uses the same order.
async function createStatusCheck({ client, workspaceId, requestJobId, registrationId = null, userId = null, skipLocked = false }) {
  const skip = skipLocked ? " SKIP LOCKED" : "";
  const { rows: [target] } = await client.query(
    `SELECT v.job_id, a.id AS agent_id, a.status AS agent_status
       FROM certops_issuer_revocation_verifications v
       JOIN certificate_jobs j ON j.workspace_id = v.workspace_id AND j.id = v.job_id
       JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = v.workspace_id AND r.job_id = v.issuance_job_id
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
      WHERE v.workspace_id = $1 AND v.job_id = $2 AND ($3::text IS NULL OR j.subject_id = $3) FOR SHARE OF a${skip}`,
    [workspaceId, requestJobId, registrationId],
  );
  if (!target) {
    if (skipLocked) return null;
    throw failure("This revocation request has no status to check yet.", "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE");
  }
  const { rows: [verification] } = await client.query(
    `SELECT state FROM certops_issuer_revocation_verifications WHERE workspace_id = $1 AND job_id = $2 FOR UPDATE${skip}`,
    [workspaceId, requestJobId],
  );
  if (!verification) return null;
  if (verification.state === "confirmed") {
    throw failure("The revocation is already confirmed.", "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE");
  }
  if (target.agent_status === "retired") {
    throw failure("The agent that issued this certificate is retired, so TokenTimer cannot check its status.",
      "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE");
  }
  // PostgreSQL accepts either UUID case. The job subject is text, so use the database spelling.
  const { rows: [live] } = await client.query(
    `SELECT id FROM certificate_jobs WHERE workspace_id = $1 AND subject_id = $2 AND operation = $3
        AND status IN ('pending', 'claimed', 'running')`, [workspaceId, target.job_id, OPERATION],
  );
  if (live) return { job: await getCertificateJobById({ client, workspaceId, jobId: live.id }), created: false };
  return createCertificateJob({
    client, workspaceId, returnOutcome: true, allowIssuerRevocationCheck: true, operation: OPERATION, mode: "real",
    source: "control-plane", executorKind: "agent", subjectType: "external", subjectId: target.job_id,
    assignedAgentId: target.agent_id, requestedByUserId: userId, idempotencyKey: randomUUID(), payload: {},
  });
}

async function requestStatusCheck({ workspaceId, registrationId, jobId, userId, env = process.env } = {}) {
  if (!isCoreIssuerRevocationDeployment(env)) {
    throw failure("Issuer revocation is unavailable for this deployment.", "CERTOPS_ISSUER_REVOCATION_UNAVAILABLE", 404);
  }
  return createManualCertificateJob({
    workspaceId, actorUserId: userId, env,
    jobCreator: ({ client, workspaceId: lockedWorkspace }) => createStatusCheck({
      client, workspaceId: lockedWorkspace, requestJobId: jobId, registrationId, userId,
    }),
  });
}

// An unapproved request never reaches dispatch, and a retired agent never polls.
// A check reads the original receipt and remains valid across certificate replacement.
async function closeUnavailableJobs(client, batchSize) {
  const { rows } = await client.query(
    `SELECT j.id, j.workspace_id, j.operation
       FROM certificate_jobs j
       JOIN certops_agents a ON a.workspace_id = j.workspace_id AND a.id = j.assigned_agent_id
      WHERE j.operation IN ($1, $2) AND j.status IN ('pending', 'pending_approval')
        AND j.issuer_revocation_started_at IS NULL
        AND (a.status = 'retired' OR (j.operation = $1 AND NOT EXISTS (
          SELECT 1 FROM certops_acme_file_issuance_receipts r
            JOIN managed_certificates mc ON mc.workspace_id = r.workspace_id AND mc.id = r.managed_certificate_id
            JOIN certops_management_periods p ON p.workspace_id = mc.workspace_id
             AND p.managed_certificate_id = mc.id AND p.ended_at IS NULL
           WHERE r.workspace_id = j.workspace_id AND r.job_id::text = j.payload->>'issuerRevocationReceiptJobId'
             AND mc.status = 'active' AND mc.fingerprint_sha256 = r.fingerprint_sha256
             AND p.current_identity_id = j.certificate_identity_id
        )))
      ORDER BY j.id LIMIT $3 FOR UPDATE OF j SKIP LOCKED`,
    [REQUEST_OPERATION, OPERATION, batchSize],
  );
  for (const job of rows) await settleUnauthorizedRequest(client, job, { state: "target_changed" });
  return rows.length;
}

/**
 * Maintenance: start a verification for a request that ended without a usable
 * reply, clear reviews that a policy change made obsolete, create due status
 * checks and close verifications at their deadline.
 */
async function sweepIssuerRevocations({ dbPool, env = process.env, batchSize = 100 } = {}) {
  const summary = { adopted: 0, closed: 0, cleared: 0, checks: 0, deadlines: 0 };
  if (!isCoreIssuerRevocationDeployment(env)) return summary;

  const adopted = await dbPool.query(`${START_SQL}
     AND j.status NOT IN ('pending_approval', 'pending', 'claimed', 'running')
     AND (j.issuer_revocation_started_at IS NOT NULL OR j.status = 'orphaned_unknown_effect')
     AND NOT EXISTS (SELECT 1 FROM certops_issuer_revocation_verifications v
                      WHERE v.workspace_id = j.workspace_id AND v.job_id = j.id)
   LIMIT ${Number(batchSize)}
    ON CONFLICT (workspace_id, job_id) DO NOTHING`);
  summary.adopted = adopted.rowCount;
  summary.closed = await inTransaction(dbPool, client => closeUnavailableJobs(client, batchSize));

  const waiting = await dbPool.query(
    `SELECT j.id, j.workspace_id FROM certificate_jobs j
       JOIN certops_issuer_revocation_reviews v ON v.workspace_id = j.workspace_id AND v.job_id = j.id AND v.cleared_at IS NULL
       JOIN workspaces w ON w.id = j.workspace_id
      WHERE j.operation = $1 AND j.status IN ('pending', 'pending_approval')
        AND v.policy_revision <> w.certops_manual_rollout_revision LIMIT $2`, [REQUEST_OPERATION, batchSize]);
  for (const row of waiting.rows) {
    summary.cleared += await inTransaction(dbPool, async client => {
      const policy = await loadPolicy(client, row.workspace_id, { lock: "skip" });
      const { rows: [job] } = await client.query(
        `SELECT id, workspace_id, payload, approved_payload_hash FROM certificate_jobs
          WHERE workspace_id = $1 AND id = $2 AND status IN ('pending', 'pending_approval') FOR UPDATE SKIP LOCKED`,
        [row.workspace_id, row.id]);
      const review = policy && job && await loadLiveReview(client, row.workspace_id, row.id);
      const reason = review && await clearedReason(client, row.workspace_id, review, policy);
      if (!reason) return 0;
      await clearReview({ client, job, reason });
      return 1;
    });
  }

  const expired = await dbPool.query(
    `UPDATE certops_issuer_revocation_verifications SET state = 'deadline_passed', next_check_at = NULL
      WHERE state = 'checking' AND deadline_at <= NOW()`);
  summary.deadlines = expired.rowCount;

  const due = await dbPool.query(
    `SELECT v.workspace_id, v.job_id FROM certops_issuer_revocation_verifications v
       JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = v.workspace_id AND r.job_id = v.issuance_job_id
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id AND a.status <> 'retired'
       JOIN workspaces w ON w.id = v.workspace_id AND w.certops_paused = FALSE
      WHERE v.state = 'checking' AND v.next_check_at <= NOW() ORDER BY v.next_check_at LIMIT $1`, [batchSize]);
  let failed = null;
  for (const row of due.rows) {
    // One request that cannot be checked must not hold back the others.
    summary.checks += await inTransaction(dbPool, async client => {
      let outcome = null;
      try {
        outcome = await createStatusCheck({ client, workspaceId: row.workspace_id, requestJobId: row.job_id, skipLocked: true });
        if (!outcome) return 0;
      } catch (error) {
        // The issuing agent is gone. Keep the deadline, stop looking every minute.
        if (error.code !== "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE") throw error;
      }
      await client.query(
        `UPDATE certops_issuer_revocation_verifications
            SET next_check_at = LEAST(deadline_at, CASE
              WHEN NOW() < started_at + INTERVAL '30 minutes' THEN started_at + INTERVAL '30 minutes'
              WHEN NOW() < started_at + INTERVAL '2 hours' THEN started_at + INTERVAL '2 hours'
              ELSE NOW() + INTERVAL '12 hours' END)
          WHERE workspace_id = $1 AND job_id = $2 AND state = 'checking'`, [row.workspace_id, row.job_id]);
      return outcome?.created ? 1 : 0;
    }).catch(error => { failed ??= error; return 0; });
  }
  if (failed) throw failed;
  return summary;
}

module.exports = {
  OPERATION,
  loadStatusCheck,
  recordObservation,
  requestStatusCheck,
  startVerification,
  sweepIssuerRevocations,
};
