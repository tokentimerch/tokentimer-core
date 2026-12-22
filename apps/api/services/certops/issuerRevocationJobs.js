"use strict";

const { createHash } = require("node:crypto");
const { installedVariant, normalizeMode } = require("../../config/runtime-labels");
const { hasActiveJobApprover, isSoloConfirmationEnabled } = require("./jobApprovalAuthority");
const { createCertificateJob } = require("./jobs");
const { createManualCertificateJob } = require("./workspaceKillSwitch");
const { hasFreshCapability, EVIDENCE_CLAIM_BINDING_CAPABILITY } = require("./agentJobEligibility");

const OPERATION = "revoke-from-issuer";
const CAPABILITY = "issuer-acme-revocation-v1";
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const FINGERPRINT = /^[a-f0-9]{64}$/;
const REASONS = new Set([0, 1, 3, 4, 5]);

function failure(message, code = "CERTOPS_ISSUER_REVOCATION_INELIGIBLE", statusCode = 409) {
  return Object.assign(new Error(message), { code, statusCode });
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

async function loadIssuance(client, workspaceId, registrationId, fingerprint, { skipLocked = false } = {}) {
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
      FOR SHARE OF r, source, mc, p, i, a${skipLocked ? " SKIP LOCKED" : ""}`,
    [workspaceId, registrationId, fingerprint],
  );
  // Two independent receipts for the same leaf leave issuing authority ambiguous.
  return rows.length === 1 ? rows[0] : null;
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

async function approvalPolicy(client, workspaceId, env, { skipLocked = false } = {}) {
  const { rows: [row] } = await client.query(
    `SELECT certops_manual_rollout_revision, certops_require_approval_always, certops_paused
       FROM workspaces WHERE id = $1 FOR SHARE${skipLocked ? " SKIP LOCKED" : ""}`,
    [workspaceId],
  );
  if (!row || row.certops_paused) return null;
  return {
    revision: String(row.certops_manual_rollout_revision),
    independent: row.certops_require_approval_always === true || !isSoloConfirmationEnabled(env),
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
      const issuance = await loadIssuance(client, lockedWorkspace, registrationId, confirmed.expectedFingerprintSha256);
      const policy = await approvalPolicy(client, lockedWorkspace, env);
      if (!issuance || !policy) throw failure("No current, uniquely bound Certbot issuance receipt is available.");
      // A replay of an existing key is checked by createCertificateJob below.
      // Only a new request needs a currently capable assigned executor.
      const existing = await client.query(
        "SELECT 1 FROM certificate_jobs WHERE workspace_id = $1 AND idempotency_key = $2 LIMIT 1",
        [lockedWorkspace, confirmed.idempotencyKey],
      );
      if (!existing.rows.length) {
        const { rows: [agent] } = await client.query(
          "SELECT declared_capabilities, capabilities_updated_at FROM certops_agents WHERE workspace_id = $1 AND id = $2 FOR SHARE",
          [lockedWorkspace, issuance.agent_id],
        );
        if (!agent || ![CAPABILITY, EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability => hasFreshCapability({
          declaredCapabilities: agent.declared_capabilities,
          capabilitiesUpdatedAt: agent.capabilities_updated_at,
          capability,
          env,
        }))) throw failure("The issuing agent does not currently advertise the required revocation capabilities.",
          "CERTOPS_ISSUER_REVOCATION_CAPABILITY_UNAVAILABLE");
      }
      const operationId = createHash("sha256").update(JSON.stringify([
        lockedWorkspace, registrationId, userId, confirmed.idempotencyKey,
      ])).digest("hex");
      return createCertificateJob({
        client, workspaceId: lockedWorkspace, returnOutcome, source: "api", executorKind: "agent",
        operation: OPERATION, mode: "real", subjectType: "managed_certificate", subjectId: registrationId,
        requestedByUserId: userId, assignedAgentId: issuance.agent_id,
        idempotencyKey: confirmed.idempotencyKey, requiresApproval: policy.independent,
        allowIssuerRevocation: true,
        payload: {
          issuerRevocation: snapshot(lockedWorkspace, registrationId, issuance, operationId, confirmed.reason),
          issuerRevocationReceiptJobId: String(issuance.job_id),
          issuerRevocationPolicyRevision: policy.revision,
          issuerRevocationRequiresIndependentApproval: policy.independent,
        },
      });
    },
  });
}

async function loadAuthorizedIssuerRevocation(client, job, agent, env = process.env) {
  if (!isCoreIssuerRevocationDeployment(env) || !job.requested_by_user_id || job.source !== "api" ||
      job.requested_by_connection_id || job.requested_by_api_token_id ||
      !job.assigned_agent_id || String(job.assigned_agent_id) !== String(agent.id)) return null;
  const { issuerRevocation: stored, issuerRevocationReceiptJobId, issuerRevocationPolicyRevision,
    issuerRevocationRequiresIndependentApproval } = job.payload || {};
  if (!stored || !REASONS.has(stored.reason) || !UUID.test(job.subject_id || "") ||
      !FINGERPRINT.test(stored.certificateSha256 || "")) return null;
  const policy = await approvalPolicy(client, job.workspace_id, env, { skipLocked: true });
  if (!policy || policy.revision !== issuerRevocationPolicyRevision ||
      policy.independent !== issuerRevocationRequiresIndependentApproval ||
      !await hasActiveJobApprover(client, job.workspace_id, job.requested_by_user_id)) return null;
  if (policy.independent &&
      (!job.approved_at || !job.approved_payload_hash || !job.approved_canonical_intent_hash || !job.approved_by_user_id ||
       String(job.approved_by_user_id) === String(job.requested_by_user_id) ||
       require("./jobApprovals").computeJobPayloadApprovalHash(job.payload) !== job.approved_payload_hash ||
       !await hasActiveJobApprover(client, job.workspace_id, job.approved_by_user_id))) return null;
  const issuance = await loadIssuance(client, job.workspace_id, job.subject_id, stored.certificateSha256, { skipLocked: true });
  if (!issuance || String(issuance.agent_id) !== String(agent.id) ||
      String(issuance.job_id) !== issuerRevocationReceiptJobId ||
      String(issuance.certificate_identity_id) !== String(job.certificate_identity_id)) return null;
  const current = snapshot(job.workspace_id, job.subject_id, issuance, stored.operationId, stored.reason);
  if (Object.keys(stored).length !== Object.keys(current).length ||
      !Object.keys(current).every(field => stored[field] === current[field])) return null;
  return { ...current, certificatePem: issuance.certificate_pem, issuerPem: issuance.issuer_pem };
}

module.exports = { OPERATION, CAPABILITY, isCoreIssuerRevocationDeployment, loadAuthorizedIssuerRevocation, requestIssuerRevocation };
