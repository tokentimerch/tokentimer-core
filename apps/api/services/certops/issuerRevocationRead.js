"use strict";

const { X509Certificate } = require("node:crypto");
const { hasActiveJobApprover } = require("./jobApprovalAuthority");
const { EVIDENCE_CLAIM_BINDING_CAPABILITY, hasFreshCapability } = require("./agentJobEligibility");
const { dateToIso } = require("./jobs");
const { displayNameForUserId, lookupUserDisplayNames } = require("./userDisplayNames");
const { CLEARED_MESSAGES, clearedReason, failure, loadPolicy } = require("./issuerRevocationReviews");
const { CAPABILITY, OPERATION, TARGET_CHANGED, isCoreIssuerRevocationDeployment, loadIssuance } = require("./issuerRevocationJobs");

const REASONS = Object.freeze({
  workspace_paused: "Certificate Operations is paused for this workspace.",
  role_required: "Only a workspace admin or manager can request a revocation.",
  certificate_not_active: "Only an active certificate can be revoked from here.",
  receipt_missing: "No issuance receipt is available. The packaged agent does not yet support CA revocation. Contact the CA directly to revoke this certificate.",
  receipt_ambiguous: "Several issuance records exist for this certificate, so the issuing account is not certain.",
  agent_unavailable: "The Linux agent that issued this certificate is no longer available.",
  agent_capability_missing: "The agent that issued this certificate has not recently declared support for CA revocation.",
  request_exists: "A revocation request already exists for this certificate.",
});
const WAITING = new Set(["pending", "pending_approval"]);
const RUNNING = new Set(["claimed", "running"]);
const SUBMISSION_STATES = { accepted: "accepted", rejected: "rejected", unknown: "no_reply", refused_before_send: "not_sent" };
const REFUSAL_CODES = new Map([
  ["refused", new Set(["issuer_policy_unavailable", "issuer_identity_mismatch", "issuer_account_unavailable", "issuer_origin_denied"])],
  ["pre_send_failure", new Set(["issuer_account_unavailable", "issuer_ca_unreachable", "issuer_pre_send_failure"])],
  ["ca_rejected", new Set(["issuer_ca_rejected"])],
]);

function describeCertificate(pem, fingerprintSha256) {
  const none = { fingerprintSha256, commonName: null, serialNumber: null, issuer: null, notAfter: null };
  try {
    const parsed = new X509Certificate(pem);
    const value = (name, key) => name?.split("\n").find(line => line.startsWith(`${key}=`))?.slice(key.length + 1) ?? null;
    return {
      ...none,
      commonName: value(parsed.subject, "CN") ?? parsed.subjectAltName?.split(", ")[0].replace(/^[^:]+:/, "") ?? null,
      serialNumber: parsed.serialNumber,
      issuer: value(parsed.issuer, "CN") ?? value(parsed.issuer, "O"),
      notAfter: new Date(parsed.validTo).toISOString(),
    };
  } catch {
    return none;
  }
}

// The request route applies the same loadIssuance and capability checks. The
// other codes only explain why they fail.
async function explainMissingIssuance(db, workspaceId, registration) {
  const { rows: receipts } = await db.query(
    `SELECT a.platform, a.status FROM certops_acme_file_issuance_receipts r
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
      WHERE r.workspace_id = $1 AND r.managed_certificate_id = $2 AND r.fingerprint_sha256 = $3`,
    [workspaceId, registration.id, registration.fingerprint_sha256],
  );
  // Most certificates have none. The dashboard then hides the section, so this
  // answer comes before every other one.
  if (!receipts.length) return "receipt_missing";
  if (registration.status === "active" && registration.lifecycle_status === "active") {
    if (receipts.length > 1) return "receipt_ambiguous";
    if (receipts[0].status === "retired" || receipts[0].platform !== "linux") return "agent_unavailable";
  }
  // Retired, or no longer managed here.
  return "certificate_not_active";
}

async function loadDeployments(db, workspaceId, registration) {
  // Not proof of completeness: only what an agent or a rollout reported.
  const { rows } = await db.query(
    `SELECT *, COUNT(*) OVER()::int AS total FROM (
       SELECT ci.id, COALESCE(t.name, t.hostname, ci.deployment_reference) AS label, ci.status, ci.observed_at
         FROM certificate_instances ci
         LEFT JOIN certificate_targets t ON t.workspace_id = ci.workspace_id AND t.id = ci.target_id
        WHERE ci.workspace_id = $1 AND ci.managed_certificate_id = $2
          AND (ci.observed_fingerprint_sha256 IS NULL OR certops_normalize_fingerprint(ci.observed_fingerprint_sha256) = $3)
       UNION ALL
       SELECT d.id, a.agent_id || ' / ' || d.deployment_profile_ref, d.stage, d.observed_at
         FROM certops_consumer_deployments d
         JOIN certops_agents a ON a.workspace_id = d.workspace_id AND a.id = d.assigned_agent_id
        WHERE d.workspace_id = $1 AND d.observed_fingerprint_sha256 = $3
     ) known ORDER BY observed_at DESC NULLS LAST, id LIMIT 50`,
    [workspaceId, registration.id, registration.fingerprint_sha256],
  );
  return {
    items: rows.map(row => ({ id: String(row.id), label: row.label, status: row.status, lastSeenAt: dateToIso(row.observed_at) })),
    total: rows[0]?.total ?? 0,
  };
}

async function loadRequests(db, workspaceId, registrationId) {
  const { rows } = await db.query(
    `SELECT j.id, j.status, j.payload, j.requested_by_user_id, j.created_at, j.completed_at, j.error_code, j.error_message,
            j.issuer_revocation_started_at, j.issuer_revocation_release,
            j.result_metadata->>'issuerRevocationSubmissionOutcome' AS submission_outcome,
            r.certificate_pem, r.fingerprint_sha256, a.status AS agent_status,
            s.submission_state, s.recorded_at,
            to_jsonb(review) AS review, review.confirmed_at, review.approved_at, review.cleared_at,
            v.state AS verification_state, v.started_at AS verification_started_at, v.deadline_at, v.next_check_at, v.confirmed_at AS revocation_confirmed_at,
            o.verdict, o.chain_status, o.checked_at, o.valid_until, o.detail,
            EXISTS (SELECT 1 FROM certificate_jobs live WHERE live.workspace_id = j.workspace_id AND live.subject_id = j.id::text
                      AND live.operation = 'verify-issuer-revocation' AND live.status IN ('pending', 'claimed', 'running')) AS check_in_progress
       FROM certificate_jobs j
       JOIN certops_acme_file_issuance_receipts r ON r.workspace_id = j.workspace_id AND r.job_id::text = j.payload->>'issuerRevocationReceiptJobId'
       JOIN certops_agents a ON a.workspace_id = r.workspace_id AND a.id = r.agent_id
       LEFT JOIN certops_issuer_revocation_submissions s ON s.workspace_id = j.workspace_id AND s.job_id = j.id
       LEFT JOIN certops_issuer_revocation_verifications v ON v.workspace_id = j.workspace_id AND v.job_id = j.id
       LEFT JOIN LATERAL (SELECT * FROM certops_issuer_revocation_reviews x
         WHERE x.workspace_id = j.workspace_id AND x.job_id = j.id ORDER BY x.sequence DESC LIMIT 1) review ON TRUE
       LEFT JOIN LATERAL (SELECT * FROM certops_issuer_revocation_observations x
         WHERE x.workspace_id = j.workspace_id AND x.request_job_id = j.id ORDER BY x.received_at DESC, x.id LIMIT 1) o ON TRUE
      WHERE j.workspace_id = $1 AND j.subject_type = 'managed_certificate' AND j.subject_id = $2 AND j.operation = $3
      ORDER BY j.created_at DESC, j.id LIMIT 20`,
    [workspaceId, registrationId, OPERATION],
  );
  return rows;
}

function requestState(row, cleared) {
  if (WAITING.has(row.status)) return cleared ? "cleared" : "waiting";
  if (RUNNING.has(row.status)) return "in_progress";
  return !row.issuer_revocation_started_at && ["cancelled", "rejected"].includes(row.status) ? "cancelled" : "done";
}

function approvalOf(row, cleared, names) {
  const { review } = row;
  if (row.status === "rejected" && row.error_code === "CERTOPS_APPROVAL_REJECTED") {
    return { state: "rejected", by: null, at: dateToIso(row.completed_at) };
  }
  if (!review?.requires_independent_approval) return { state: "not_required", by: null, at: null };
  if (requestState(row, cleared) === "cancelled" && (!row.approved_at || row.cleared_at)) return { state: "not_given", by: null, at: null };
  if (cleared) return { state: "cleared", by: null, at: null };
  return row.approved_at
    ? { state: "approved", by: displayNameForUserId(names, review.approved_by_user_id), at: dateToIso(row.approved_at) }
    : { state: "pending", by: null, at: null };
}

// A finished request without a recorded answer may have reached the CA as soon
// as the agent confirmed its first lease.
function caResponseOf(row) {
  if (row.submission_state) {
    // A generic agent error can contain host or account details. Only expose a known code for this outcome.
    const reasonCode = REFUSAL_CODES.get(row.submission_outcome)?.has(row.error_message) ? row.error_message : null;
    return { state: SUBMISSION_STATES[row.submission_state], at: dateToIso(row.recorded_at), reasonCode };
  }
  if (row.status === "failed" && !row.issuer_revocation_started_at) {
    return { state: "not_sent", at: dateToIso(row.completed_at), reasonCode: null };
  }
  const finished = !WAITING.has(row.status) && !RUNNING.has(row.status);
  const uncertain = finished && (row.issuer_revocation_started_at || row.status === "orphaned_unknown_effect");
  return { state: uncertain ? "no_reply" : "none", at: uncertain ? dateToIso(row.completed_at) : null, reasonCode: null };
}

async function readIssuerRevocation({ workspaceId, registrationId, viewerUserId, env = process.env,
  db = require("../../db/database").pool } = {}) {
  if (!isCoreIssuerRevocationDeployment(env)) {
    throw failure("Issuer revocation is unavailable for this deployment.", "CERTOPS_ISSUER_REVOCATION_UNAVAILABLE", 404);
  }
  const { rows: [registration] } = await db.query(
    `SELECT mc.id, mc.status, certops_normalize_fingerprint(mc.fingerprint_sha256) AS fingerprint_sha256, i.lifecycle_status
       FROM managed_certificates mc
       LEFT JOIN certops_certificate_identities i ON i.workspace_id = mc.workspace_id
        AND i.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
      WHERE mc.workspace_id = $1 AND mc.id = $2`,
    [workspaceId, registrationId],
  );
  if (!registration) throw failure("Certificate not found", "CERTOPS_CERTIFICATE_NOT_FOUND", 404);

  const policy = await loadPolicy(db, workspaceId, { lock: "none" });
  const canWrite = await hasActiveJobApprover(db, workspaceId, viewerUserId);
  const issuance = registration.fingerprint_sha256 && await loadIssuance(
    db, workspaceId, registrationId, registration.fingerprint_sha256, { lock: "none" });
  const rows = await loadRequests(db, workspaceId, registrationId);

  const codes = [];
  if (policy.paused) codes.push("workspace_paused");
  if (!canWrite) codes.push("role_required");
  let agent = null;
  if (issuance) {
    ({ rows: [agent] } = await db.query(
      "SELECT agent_id, declared_capabilities, capabilities_updated_at FROM certops_agents WHERE workspace_id = $1 AND id = $2",
      [workspaceId, issuance.agent_id]));
    if (![CAPABILITY, EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability => hasFreshCapability({
      declaredCapabilities: agent.declared_capabilities, capabilitiesUpdatedAt: agent.capabilities_updated_at, capability, env,
    }))) codes.push("agent_capability_missing");
  } else {
    codes.push(await explainMissingIssuance(db, workspaceId, registration));
  }
  // Same rule as the unique index that protects the certificate.
  if (rows.some(row => row.fingerprint_sha256 === registration.fingerprint_sha256 && !row.issuer_revocation_release &&
      (row.issuer_revocation_started_at || !["cancelled", "rejected", "failed", "blocked"].includes(row.status)))) {
    codes.push("request_exists");
  }

  const names = await lookupUserDisplayNames(db, rows.flatMap(row => [row.requested_by_user_id, row.review?.approved_by_user_id]));
  const requests = [];
  for (const row of rows) {
    const { review } = row;
    const reason = !WAITING.has(row.status) ? null : review?.cleared_at ? review.cleared_reason
      : policy.paused ? "workspace_policy_changed" : await clearedReason(db, workspaceId, review, policy);
    const state = requestState(row, reason);
    const manage = canWrite && !policy.paused;
    requests.push({
      jobId: String(row.id),
      jobStatus: row.status,
      reason: row.payload.issuerRevocation.reason,
      replaced: row.fingerprint_sha256 !== registration.fingerprint_sha256,
      certificate: describeCertificate(row.certificate_pem, row.fingerprint_sha256),
      request: {
        state, by: displayNameForUserId(names, row.requested_by_user_id), at: dateToIso(row.created_at),
        clearedAt: reason ? dateToIso(row.cleared_at) : null, clearedMessage: reason ? CLEARED_MESSAGES[reason] : row.error_code === TARGET_CHANGED ? row.error_message : null,
      },
      approval: approvalOf(row, reason, names),
      caResponse: caResponseOf(row),
      confirmation: {
        state: row.verification_state ?? "not_started",
        startedAt: dateToIso(row.verification_started_at), deadlineAt: dateToIso(row.deadline_at),
        // Automatic checks stop at the deadline, so none runs at that moment.
        agentRetired: row.agent_status === "retired",
        nextCheckAt: row.agent_status !== "retired" && row.next_check_at < row.deadline_at ? dateToIso(row.next_check_at) : null,
        checkInProgress: row.check_in_progress,
        confirmedAt: dateToIso(row.revocation_confirmed_at),
        lastObservation: row.verdict ? {
          verdict: row.verdict, chainStatus: row.chain_status, checkedAt: dateToIso(row.checked_at),
          validUntil: dateToIso(row.valid_until), detail: row.detail,
        } : null,
      },
      actions: {
        reconfirm: manage && state === "cleared" && String(row.requested_by_user_id) === String(viewerUserId) &&
          issuance?.fingerprint_sha256 === row.fingerprint_sha256,
        cancel: canWrite && WAITING.has(row.status),
        checkNow: manage && ["checking", "deadline_passed"].includes(row.verification_state) && !row.check_in_progress &&
          row.agent_status !== "retired",
      },
    });
  }

  return {
    eligibility: {
      eligible: codes.length === 0, approvalRequired: policy.independent,
      reasons: codes.map(code => ({ code, message: REASONS[code] })),
    },
    certificate: issuance ? {
      ...describeCertificate(issuance.certificate_pem, issuance.fingerprint_sha256),
      directoryOrigin: new URL(issuance.directory_url).origin, agentName: agent.agent_id,
    } : null,
    deployments: await loadDeployments(db, workspaceId, registration),
    requests,
  };
}

module.exports = { readIssuerRevocation };
