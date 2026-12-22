"use strict";

const STATES = new Set(["accepted", "rejected", "unknown", "refused_before_send"]);

// Caller owns the transaction and has authenticated the agent result. This
// additionally binds the immutable submission to the current job claim and
// original issuance receipt; no CA response is evidence of revocation status.
async function recordSubmission({ client, workspaceId, jobId, agentId, claimId, attemptCount, state }) {
  if (!client || !workspaceId || !jobId || !agentId || !claimId || !Number.isSafeInteger(attemptCount) || attemptCount < 1 || !STATES.has(state)) {
    throw new Error("Invalid issuer revocation submission");
  }
  const values = [workspaceId, jobId, claimId, attemptCount, agentId, state];
  const inserted = await client.query(`
    INSERT INTO certops_issuer_revocation_submissions
      (workspace_id, job_id, claim_id, attempt_count, agent_id, issuance_job_id,
       certificate_identity_id, fingerprint_sha256, approved_by_user_id, approved_at,
       approved_payload_hash, submission_state)
    SELECT j.workspace_id, j.id, j.claim_id, j.attempt_count, j.claimed_by_agent_id,
           r.job_id, r.certificate_identity_id, r.fingerprint_sha256,
           j.approved_by_user_id, j.approved_at, j.approved_payload_hash, $6
      FROM certificate_jobs j
      JOIN certops_acme_file_issuance_receipts r
        ON r.workspace_id = j.workspace_id
       AND r.job_id::text = j.payload->>'issuerRevocationReceiptJobId'
       AND r.certificate_identity_id = j.certificate_identity_id
       AND r.fingerprint_sha256 = j.payload->'issuerRevocation'->>'certificateSha256'
     WHERE j.workspace_id = $1 AND j.id = $2 AND j.claim_id = $3
       AND j.attempt_count = $4 AND j.claimed_by_agent_id = $5
       AND j.assigned_agent_id = $5 AND j.operation = 'revoke-from-issuer'
    ON CONFLICT (workspace_id, job_id) DO NOTHING
    RETURNING submission_state`, values);
  if (inserted.rows.length === 1) return { state, duplicate: false };
  const existing = await client.query(`
    SELECT submission_state FROM certops_issuer_revocation_submissions
     WHERE workspace_id = $1 AND job_id = $2 AND claim_id = $3
       AND attempt_count = $4 AND agent_id = $5 AND submission_state = $6`, values);
  if (existing.rows.length !== 1) throw new Error("Issuer revocation submission conflicts or claim is unavailable");
  return { state, duplicate: true };
}

// Runs after the job has its terminal status, in the same transaction. Only a
// proven non-send or an authenticated CA rejection allows another request.
async function settleSubmission({ client, workspaceId, jobId }) {
  const { rows: [submission] } = await client.query(
    "SELECT submission_state FROM certops_issuer_revocation_submissions WHERE workspace_id = $1 AND job_id = $2",
    [workspaceId, jobId],
  );
  const release = { rejected: "ca_rejected", refused_before_send: "not_sent" }[submission.submission_state];
  if (!release) {
    await require("./issuerRevocationVerification").startVerification({ client, workspaceId, jobId });
    return;
  }
  // A request that ended before its first lease confirmation needs no release.
  await client.query(
    `UPDATE certificate_jobs SET issuer_revocation_release = $3
      WHERE workspace_id = $1 AND id = $2 AND status = 'blocked' AND issuer_revocation_release IS NULL`,
    [workspaceId, jobId, release],
  );
}

module.exports = { recordSubmission, settleSubmission };
