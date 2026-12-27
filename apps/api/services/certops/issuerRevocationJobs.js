"use strict";

const { createHash } = require("node:crypto");
const { installedVariant, normalizeMode } = require("../../config/runtime-labels");
const { writeAudit } = require("../audit");
const { hasActiveJobApprover } = require("./jobApprovalAuthority");
const { appendCertificateJobLog, createCertificateJob, getCertificateJobById } = require("./jobs");
const { createManualCertificateJob, lockWorkspaceForCertOpsSideEffect } = require("./workspaceKillSwitch");
const { clearReview, clearedReason, failure: reviewFailure, loadLiveReview, loadPolicy, openReview } = require("./issuerRevocationReviews");
const { hasFreshCapability, EVIDENCE_CLAIM_BINDING_CAPABILITY } = require("./agentJobEligibility");

const OPERATION = "revoke-from-issuer";
const CAPABILITY = "issuer-acme-revocation-v1";
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const FINGERPRINT = /^[a-f0-9]{64}$/;
const REASONS = new Set([0, 1, 3, 4, 5]);
const TARGET_CHANGED = "CERTOPS_ISSUER_REVOCATION_TARGET_CHANGED";
const TARGET_CHANGED_MESSAGE = "The certificate, its issuing agent or its issuance receipt changed before the request was sent. Nothing was sent to the CA.";

function failure(message, code = "CERTOPS_ISSUER_REVOCATION_INELIGIBLE", statusCode = 409) {
  return reviewFailure(message, code, statusCode);
}

function isCoreIssuerRevocationDeployment(env = process.env) {
  const labels = [normalizeMode(env), env.TT_MODE, env.TT_VARIANT, installedVariant()];
  const deployment = String(env.TT_DEPLOYMENT || "").trim().toLowerCase();
  return labels.filter(Boolean).every(label => ["core", "oss"].includes(String(label).toLowerCase())) &&
    ["", "self-hosted", "self_hosted", "selfhosted"].includes(deployment);
}

function confirmation(input) {
  if (!input || typeof input !== "object" || Array.isArray(input) ||
      Object.keys(input).some(field => !["confirmed", "expectedFingerprintSha256", "reason", "idempotencyKey"].includes(field)) ||
      input.confirmed !== true || typeof input.expectedFingerprintSha256 !== "string" ||
      !FINGERPRINT.test(input.expectedFingerprintSha256) || !REASONS.has(input.reason) ||
      typeof input.idempotencyKey !== "string" || !UUID.test(input.idempotencyKey)) {
    throw failure("Confirm the exact certificate and provide a revocation reason and request ID.",
      "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_INVALID", 400);
  }
  return input;
}

// lock: "none" for a read, "wait" or "skip" inside a transaction.
async function loadIssuance(client, workspaceId, registrationId, fingerprint, { lock = "wait" } = {}) {
  const { rows } = await client.query(
    `SELECT r.job_id, r.certificate_identity_id, r.agent_id, a.agent_id AS wire_agent_id,
            r.fingerprint_sha256, r.issuer_fingerprint_sha256, r.certificate_pem, r.issuer_pem,
            r.directory_url, r.account_id, r.account_uri
       FROM certops_acme_file_issuance_receipts r
       JOIN certificate_jobs source ON source.workspace_id = r.workspace_id
        AND source.id = r.job_id AND source.status = 'succeeded'
       JOIN managed_certificates mc ON mc.workspace_id = r.workspace_id
        AND mc.id = r.managed_certificate_id AND mc.fingerprint_sha256 = r.fingerprint_sha256
       JOIN certops_management_periods p ON p.workspace_id = mc.workspace_id
        AND p.managed_certificate_id = mc.id AND p.ended_at IS NULL
        AND p.current_identity_id = r.certificate_identity_id
       JOIN certops_certificate_identities i ON i.workspace_id = p.workspace_id
        AND i.id = p.current_identity_id AND i.fingerprint_sha256 = r.fingerprint_sha256
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
      WHERE r.workspace_id = $1 AND r.managed_certificate_id = $2 AND r.fingerprint_sha256 = $3
        AND mc.status = 'active' AND i.lifecycle_status = 'active'
        AND a.platform = 'linux' AND a.status <> 'retired'
        AND NOT EXISTS (
          SELECT 1 FROM certops_acme_file_issuance_receipts other
           WHERE other.workspace_id = r.workspace_id
             AND other.managed_certificate_id = r.managed_certificate_id
             AND other.fingerprint_sha256 = r.fingerprint_sha256 AND other.job_id <> r.job_id
        )
      ${lock === "none" ? "" : `FOR SHARE OF r, source, mc, p, i, a${lock === "skip" ? " SKIP LOCKED" : ""}`}`,
    [workspaceId, registrationId, fingerprint],
  );
  // Two independent receipts for the same leaf leave issuing authority ambiguous.
  return rows.length === 1 ? rows[0] : null;
}

// Never waits for a row that a renewal or a retirement owns: the caller already
// holds the job, which they may need next.
async function resolveIssuance(client, workspaceId, registrationId, fingerprint) {
  const issuance = await loadIssuance(client, workspaceId, registrationId, fingerprint, { lock: "skip" });
  if (issuance) return { state: "current", issuance };
  return { state: await loadIssuance(client, workspaceId, registrationId, fingerprint, { lock: "none" }) ? "busy" : "changed" };
}

function snapshot(workspaceId, registrationId, issuance, operationId, reason) {
  return {
    workspaceId: String(workspaceId),
    registrationId: String(registrationId),
    agentId: issuance.wire_agent_id,
    operationId,
    accountId: issuance.account_id,
    accountUri: issuance.account_uri,
    directoryUrl: issuance.directory_url,
    certificateSha256: issuance.fingerprint_sha256,
    issuerSha256: issuance.issuer_fingerprint_sha256,
    reason,
  };
}

async function requestIssuerRevocation({ workspaceId, registrationId, userId, body, env = process.env } = {}) {
  if (!isCoreIssuerRevocationDeployment(env)) {
    throw failure("Issuer revocation is unavailable for this deployment.", "CERTOPS_ISSUER_REVOCATION_UNAVAILABLE", 404);
  }
  if (!userId || typeof registrationId !== "string" || !UUID.test(registrationId)) {
    throw failure("A signed-in workspace user and registration are required.", "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_INVALID", 400);
  }
  const confirmed = confirmation(body);
  return createManualCertificateJob({
    workspaceId, actorUserId: userId, env,
    jobCreator: async ({ client, workspaceId: lockedWorkspace, returnOutcome }) => {
      if (!await hasActiveJobApprover(client, lockedWorkspace, userId)) {
        throw failure("Issuer revocation requires workspace write permission.", "INSUFFICIENT_ROLE", 403);
      }
      // The same request ID returns the same request, whatever changed since:
      // its approval setting, its certificate or the agent's capabilities.
      const { rows: [existing] } = await client.query(
        "SELECT id, operation, requested_by_user_id, subject_id, payload FROM certificate_jobs WHERE workspace_id = $1 AND idempotency_key = $2",
        [lockedWorkspace, confirmed.idempotencyKey],
      );
      if (existing) {
        const stored = existing.payload?.issuerRevocation;
        if (existing.operation !== OPERATION || String(existing.requested_by_user_id) !== String(userId) ||
            existing.subject_id !== registrationId || stored.reason !== confirmed.reason ||
            stored.certificateSha256 !== confirmed.expectedFingerprintSha256) {
          throw failure("The request ID was used for a different job.", "CERTOPS_JOB_IDEMPOTENCY_CONFLICT");
        }
        return { job: await getCertificateJobById({ client, workspaceId: lockedWorkspace, jobId: existing.id, env }), created: false };
      }
      // Result ingestion holds the agent before it updates the certificate.
      // Lock in that order, then revalidate the receipt against the current leaf.
      const { rows: agents } = await client.query(
        `SELECT a.id, a.declared_capabilities, a.capabilities_updated_at
           FROM certops_acme_file_issuance_receipts r
           JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
          WHERE r.workspace_id = $1 AND r.managed_certificate_id = $2 AND r.fingerprint_sha256 = $3
          ORDER BY a.id LIMIT 2 FOR SHARE OF a`,
        [lockedWorkspace, registrationId, confirmed.expectedFingerprintSha256],
      );
      const [agent] = agents;
      const issuance = agents.length === 1 && await loadIssuance(client, lockedWorkspace, registrationId, confirmed.expectedFingerprintSha256);
      if (!issuance || issuance.agent_id !== agent.id) {
        const { rowCount } = await client.query(
          "SELECT 1 FROM managed_certificates WHERE workspace_id = $1 AND id = $2", [lockedWorkspace, registrationId]);
        if (!rowCount) throw failure("Certificate not found", "CERTOPS_CERTIFICATE_NOT_FOUND", 404);
        throw failure("No current, uniquely bound Certbot issuance receipt is available.");
      }
      const policy = await loadPolicy(client, lockedWorkspace);
      if (![CAPABILITY, EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability => hasFreshCapability({
        declaredCapabilities: agent.declared_capabilities,
        capabilitiesUpdatedAt: agent.capabilities_updated_at,
        capability,
        env,
      }))) throw failure("The issuing agent does not currently advertise the required revocation capabilities.",
        "CERTOPS_ISSUER_REVOCATION_CAPABILITY_UNAVAILABLE");
      const operationId = createHash("sha256").update(JSON.stringify([
        lockedWorkspace, registrationId, userId, confirmed.idempotencyKey,
      ])).digest("hex");
      const outcome = await createCertificateJob({
        client, workspaceId: lockedWorkspace, returnOutcome, source: "api", executorKind: "agent",
        operation: OPERATION, mode: "real", subjectType: "managed_certificate", subjectId: registrationId,
        requestedByUserId: userId, assignedAgentId: issuance.agent_id,
        idempotencyKey: confirmed.idempotencyKey, requiresApproval: policy.independent,
        allowIssuerRevocation: true,
        payload: {
          issuerRevocation: snapshot(lockedWorkspace, registrationId, issuance, operationId, confirmed.reason),
          issuerRevocationReceiptJobId: String(issuance.job_id),
        },
      });
      if (outcome.created) {
        await openReview({ client, workspaceId: lockedWorkspace, jobId: outcome.job.id, userId, policy });
      }
      return outcome;
    },
  });
}

function currentPayload(job, issuance, wireAgentRowId) {
  const { issuerRevocation: stored, issuerRevocationReceiptJobId } = job.payload;
  if (String(issuance.agent_id) !== String(wireAgentRowId) || String(issuance.job_id) !== issuerRevocationReceiptJobId ||
      String(issuance.certificate_identity_id) !== String(job.certificate_identity_id)) return null;
  const current = snapshot(job.workspace_id, job.subject_id, issuance, stored.operationId, stored.reason);
  return Object.keys(stored).length === Object.keys(current).length &&
    Object.keys(current).every(field => stored[field] === current[field]) ? current : null;
}

// Caller holds the job row lock in a transaction. Only "authorized" lets the
// agent send the request. "busy" and "unavailable" leave the job untouched.
async function authorizeIssuerRevocation(client, job, agent, env = process.env) {
  const stored = job.payload?.issuerRevocation;
  if (!isCoreIssuerRevocationDeployment(env) || !job.requested_by_user_id || job.source !== "api" ||
      job.requested_by_connection_id || job.requested_by_api_token_id ||
      !job.assigned_agent_id || String(job.assigned_agent_id) !== String(agent.id) ||
      !stored || !REASONS.has(stored.reason) || !UUID.test(job.subject_id || "") ||
      !FINGERPRINT.test(stored.certificateSha256 || "")) return { state: "unavailable" };
  const policy = await loadPolicy(client, job.workspace_id, { lock: "skip" });
  if (!policy) return { state: "busy" };
  if (policy.paused) return { state: "unavailable" };
  const review = await loadLiveReview(client, job.workspace_id, job.id);
  let reason = await clearedReason(client, job.workspace_id, review, policy);
  if (!reason && review.requires_independent_approval &&
      (!review.approved_at || !job.approved_at || !job.approved_canonical_intent_hash ||
       String(review.approved_by_user_id) !== String(job.approved_by_user_id) ||
       require("./jobApprovals").computeJobPayloadApprovalHash(job.payload) !== job.approved_payload_hash)) {
    reason = "workspace_policy_changed";
  }
  if (reason) return { state: "authority_changed", reason };
  const { state, issuance } = await resolveIssuance(client, job.workspace_id, job.subject_id, stored.certificateSha256);
  if (state === "busy") return { state };
  const current = issuance && currentPayload(job, issuance, agent.id);
  if (!current) return { state: "target_changed" };
  return { state: "authorized", issuerRevocation: { ...current, certificatePem: issuance.certificate_pem, issuerPem: issuance.issuer_pem } };
}

// A request that has not been claimed never waits on an authority that is gone:
// it either needs a new confirmation or ends without having been sent.
async function settleUnauthorizedRequest(client, job, authority) {
  if (authority.state === "authority_changed") return clearReview({ client, job, reason: authority.reason });
  if (authority.state !== "target_changed") return undefined;
  const isRequest = job.operation === OPERATION;
  const errorCode = isRequest ? TARGET_CHANGED : "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE";
  const message = isRequest ? TARGET_CHANGED_MESSAGE : "The issuing agent is retired. Check the original certificate with the CA directly.";
  await client.query(
    `UPDATE certificate_jobs SET status = 'rejected', error_code = $3, error_message = $4,
            completed_at = COALESCE(completed_at, NOW()), updated_at = NOW()
      WHERE workspace_id = $1 AND id = $2`,
    [job.workspace_id, job.id, errorCode, message],
  );
  return appendCertificateJobLog({
    client, workspaceId: job.workspace_id, jobId: job.id, eventType: "job.rejected", status: "rejected",
    message, metadata: { errorCode },
  });
}

async function inTransaction(dbPool, work) {
  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

// The requester reviews the same request again after a policy or permission
// change. It keeps its certificate, reason and request ID; only the review is new.
async function confirmIssuerRevocationAgain({ workspaceId, registrationId, jobId, userId, body, env = process.env,
  dbPool = require("../../db/database").pool } = {}) {
  if (!isCoreIssuerRevocationDeployment(env)) {
    throw failure("Issuer revocation is unavailable for this deployment.", "CERTOPS_ISSUER_REVOCATION_UNAVAILABLE", 404);
  }
  if (!userId || !body || typeof body !== "object" || Array.isArray(body) || body.confirmed !== true ||
      Object.keys(body).some(field => !["confirmed", "expectedFingerprintSha256"].includes(field)) ||
      !FINGERPRINT.test(body.expectedFingerprintSha256 || "")) {
    throw failure("Confirm the exact certificate.", "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_INVALID", 400);
  }
  return inTransaction(dbPool, async client => {
    await lockWorkspaceForCertOpsSideEffect({ client, workspaceId, env });
    const { rows: [job] } = await client.query(
      `SELECT id, workspace_id, status, subject_id, payload, requested_by_user_id, assigned_agent_id,
              certificate_identity_id, approved_payload_hash
         FROM certificate_jobs
        WHERE workspace_id = $1 AND id = $2 AND operation = $3 AND subject_id = $4 FOR UPDATE`,
      [workspaceId, jobId, OPERATION, registrationId],
    );
    if (!job) throw failure("Revocation request not found.", "CERTOPS_ISSUER_REVOCATION_NOT_FOUND", 404);
    if (String(job.requested_by_user_id) !== String(userId) || !await hasActiveJobApprover(client, workspaceId, userId)) {
      throw failure("Only the person who requested this revocation can confirm it again, with workspace write permission.",
        "INSUFFICIENT_ROLE", 403);
    }
    if (!["pending", "pending_approval"].includes(job.status) ||
        job.payload.issuerRevocation.certificateSha256 !== body.expectedFingerprintSha256) {
      throw failure("This request is no longer waiting for a confirmation of that certificate.");
    }
    const policy = await loadPolicy(client, workspaceId);
    const review = await loadLiveReview(client, workspaceId, job.id);
    const reason = await clearedReason(client, workspaceId, review, policy);
    if (reason) {
      const { state, issuance } = await resolveIssuance(client, workspaceId, registrationId, body.expectedFingerprintSha256);
      if (state === "busy") throw failure("The certificate is being updated. Try again.", "CERTOPS_ISSUER_REVOCATION_BUSY");
      if (!issuance || !currentPayload(job, issuance, job.assigned_agent_id)) throw failure(TARGET_CHANGED_MESSAGE, TARGET_CHANGED);
      if (review) await clearReview({ client, job, reason });
      await openReview({ client, workspaceId, jobId: job.id, userId, policy });
      const status = policy.independent ? "pending_approval" : "pending";
      await client.query(
        `UPDATE certificate_jobs SET status = $3, error_code = NULL, error_message = NULL, updated_at = NOW()
          WHERE workspace_id = $1 AND id = $2`, [workspaceId, job.id, status]);
      await appendCertificateJobLog({
        client, workspaceId, jobId: job.id, eventType: "job.status_updated", status,
        message: "The requester confirmed this revocation again.", createdByUserId: userId,
      });
      await writeAudit({
        client, workspaceId, actorUserId: userId, subjectUserId: userId, action: "CERTOPS_ISSUER_REVOCATION_RECONFIRMED",
        targetType: "certificate_job", targetId: job.id,
        metadata: { jobId: String(job.id), certificateId: String(registrationId), status },
      });
    }
    return getCertificateJobById({ client, workspaceId, jobId: job.id, env });
  });
}

module.exports = {
  OPERATION,
  CAPABILITY,
  TARGET_CHANGED,
  authorizeIssuerRevocation,
  confirmIssuerRevocationAgain,
  inTransaction,
  isCoreIssuerRevocationDeployment,
  loadIssuance,
  requestIssuerRevocation,
  settleUnauthorizedRequest,
};
