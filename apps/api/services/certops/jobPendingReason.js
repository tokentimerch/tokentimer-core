"use strict";

/**
 * Advisory explanation for a certificate job that is waiting to be claimed
 * or to make progress. Never written to the job row: computed on list/get
 * from the assigned/claiming agent's current eligibility and liveness, the
 * same way trust-anchor installations attach pendingReason.
 *
 * Lives in its own module so jobs.js can decorate list/get without importing
 * trustAnchors.js (jobs <-> trustAnchors would cycle).
 */

const { HTTP01_CAPABILITY_REASON } = require("./acmeChallenge");
const { getAgentsByIds } = require("./agentRegistry");
const { AUTOMATIC_RENEWAL_ON_HOLD_SQL } = require("./managementClaim");
const { IIS_STORE_OWNERSHIP_CHANGED } = require("./windowsRenewalOwnership");
const {
  ADCS_ENROLL_CAPABILITY_REASON,
  explainAgentJobEligibility,
} = require("./agentJobEligibility");

const AWAITING_EXECUTION_STATUSES = new Set(["pending", "claimed"]);
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function declaredOperations(agent) {
  return Array.isArray(agent?.supportedOperations)
    ? agent.supportedOperations.filter((entry) => typeof entry === "string")
    : [];
}

function messageForEligibility({ job, agent, reason }) {
  if (reason === "iis_explicit_ip_capability_unavailable") {
    return "The assigned agent needs a qualified Windows build with a fresh declaration for explicit-IP IIS bindings.";
  }
  if (reason === "agent_retired") {
    return "This agent has been retired and can no longer claim any job.";
  }
  if (reason === "compatibility_blocked") {
    return (
      "This agent's build or protocol version is outside what this " +
      "control plane accepts. It cannot claim any job until it is upgraded."
    );
  }
  if (reason === "operation_unsupported") {
    const declared = declaredOperations(agent);
    if (declared.length > 0) {
      return (
        `The assigned agent has declared support for ${declared.join(", ")}, ` +
        `but not for ${job.operation}. It is not idle; it simply has not ` +
        `been configured (or does not support) this job.`
      );
    }
    return (
      "The assigned agent has not declared any executable action the last " +
      "time it claimed a job. Most often this means it is running " +
      "observe-only (no execution block, or execution.enabled is not true, " +
      "in its config.json), though a brand-new agent that has not polled " +
      "for a job yet looks identical here."
    );
  }
  if (reason === ADCS_ENROLL_CAPABILITY_REASON) {
    return (
      "This agent has not declared (or recently re-declared) support for " +
      "AD CS enrollment. Confirm the agent is running a build that supports " +
      "adcs-enroll-v1 and has heartbeated recently."
    );
  }
  if (reason === "issuer_revocation_capability_unavailable") {
    return (
      "This agent has not declared (or recently re-declared) support for " +
      "requesting revocation from the certificate authority. Confirm that the " +
      "assigned Linux agent runs a qualified build and has heartbeated recently."
    );
  }
  if (reason === "certbot_account_evidence_capability_unavailable") {
    return (
      "This agent has not declared (or recently re-declared) support for " +
      "recording the Certbot account that issues a certificate. Confirm that the " +
      "assigned Linux agent runs a qualified build and has heartbeated recently."
    );
  }
  if (reason === HTTP01_CAPABILITY_REASON) {
    return (
      "This agent has not declared (or recently re-declared) support for ACME " +
      "HTTP-01. Confirm that the assigned Linux agent runs a qualified build with execution.enabled set to true, has a " +
      "webroot in acmeWebroots and policy.allowedWebroots, and has heartbeated recently."
    );
  }
  if (reason === "trust_anchor_deploy_capability_unavailable") {
    return (
      "This agent has not declared (or recently re-declared) support for " +
      "trust-anchor distribution. Confirm the agent is running a build that " +
      "supports distribute-trust/revoke-trust and has heartbeated recently."
    );
  }
  return `The assigned agent cannot currently claim this job (${reason}).`;
}

function isAgentOffline(agent) {
  if (!agent) return false;
  if (agent.livenessState === "stale") return true;
  const status = String(agent.status || "").toLowerCase();
  return status === "offline" || status === "stale";
}

function pendingReasonForJob(job, agent) {
  if (job?.status === "pending_approval" && job.errorCode === "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_CLEARED") {
    return { code: "issuer_revocation_confirmation_required", message: job.errorMessage };
  }
  if (job?.automaticRenewalOnHold) {
    return {
      code: "auto_renew_disabled",
      message:
        "Automatic renewal is off for this certificate, so no agent can take this job. " +
        "Switch it back on to let the job run." +
        // An AD CS enrollment has its own cancellation controls.
        (job.issuerKind === "adcs" ? "" : " To renew now, cancel this job, then start a renewal yourself."),
    };
  }
  if (!job || !AWAITING_EXECUTION_STATUSES.has(job.status)) return null;

  if (job.errorCode === IIS_STORE_OWNERSHIP_CHANGED) {
    return { code: "iis_store_ownership_changed", message: job.errorMessage };
  }

  if (job.status === "claimed") {
    return {
      code: "awaiting_progress",
      message:
        "This job has been claimed and is waiting for the agent to start or report progress.",
    };
  }

  if (!agent) {
    if (job.assignedAgentId) {
      return {
        code: "assigned_agent_missing",
        message:
          "The assigned agent is no longer registered, so this job cannot be claimed.",
      };
    }
    return {
      code: "awaiting_claim",
      message: "Waiting for an eligible agent to poll and claim this job.",
    };
  }

  const evaluation = explainAgentJobEligibility({
    offline: isAgentOffline(agent),
    agent,
    job: {
      operation: job.operation,
      executorKind: job.executorKind || "agent",
      assignedAgentId: job.assignedAgentId || agent.id,
      requiredTargetSelector: job.requiredTargetSelector,
      requiredDnsProvider: job.requiredDnsProvider,
      requiredCommandProfile: job.requiredCommandProfile,
      payload: job.payload || {},
      issuerKind: job.issuerKind || null,
    },
    compatibility: { compatibilityState: agent.compatibilityState },
  });
  if (evaluation.determinate === true && !evaluation.eligible) {
    return {
      code: evaluation.reason,
      message: messageForEligibility({
        job,
        agent,
        reason: evaluation.reason,
      }),
    };
  }

  if (isAgentOffline(agent)) {
    return {
      code: "agent_offline",
      message:
        "The assigned agent is offline and cannot claim this job until it heartbeats again.",
    };
  }

  return {
    code: "awaiting_claim",
    message: "Waiting for the assigned agent to poll and claim this job.",
  };
}

// Optional same-object mark from jobFromRow. Authoritative AD CS detection for
// list/get is the workspace-scoped enrollment_id lookup in
// loadAdcsEnrollmentJobIds (survives clones, no cross-request shared Set).
// The Symbol survives enrichment via object spread and is omitted by JSON
// serialization. API responses do not expose the internal marker.
const ADCS_JOB_MARK = Symbol("tokentimer.certops.adcsJob");

function markAdcsJob(job) {
  if (!job || typeof job !== "object") return;
  Object.defineProperty(job, ADCS_JOB_MARK, {
    value: true,
    enumerable: true,
    configurable: true,
    writable: false,
  });
}

function isMarkedAdcsJob(job) {
  return Boolean(job && job[ADCS_JOB_MARK]);
}

function collectAgentIds(jobs) {
  const ids = [];
  for (const job of jobs) {
    if (!AWAITING_EXECUTION_STATUSES.has(job.status)) continue;
    if (typeof job.assignedAgentId === "string" && UUID_RE.test(job.assignedAgentId)) {
      ids.push(job.assignedAgentId);
    }
    if (typeof job.claimedByAgentId === "string" && UUID_RE.test(job.claimedByAgentId)) {
      ids.push(job.claimedByAgentId);
    }
  }
  return ids;
}

function collectAwaitingJobIds(jobs) {
  const ids = [];
  for (const job of jobs) {
    if (!AWAITING_EXECUTION_STATUSES.has(job.status)) continue;
    if (typeof job?.id === "string" && UUID_RE.test(job.id)) {
      ids.push(job.id);
    }
  }
  return ids;
}

async function loadAdcsEnrollmentJobIds({ db, workspaceId, jobs }) {
  const ids = collectAwaitingJobIds(jobs);
  if (ids.length === 0) return new Set();
  const result = await db.query(
    `SELECT id
       FROM certificate_jobs
      WHERE workspace_id = $1
        AND id = ANY($2::uuid[])
        AND enrollment_id IS NOT NULL`,
    [workspaceId, ids],
  );
  return new Set(result.rows.map((row) => String(row.id)));
}

async function loadJobIdsOnHold({ db, workspaceId, jobs }) {
  const ids = jobs
    .filter((job) => job.source === "automation" && job.operation === "renew" &&
      ["pending_approval", "approved", "pending"].includes(job.status) && UUID_RE.test(job.id))
    .map((job) => job.id);
  if (ids.length === 0) return new Set();
  const result = await db.query(
    `SELECT cj.id FROM certificate_jobs cj
      WHERE cj.workspace_id = $1 AND cj.id = ANY($2::uuid[])
        AND ${AUTOMATIC_RENEWAL_ON_HOLD_SQL}`,
    [workspaceId, ids],
  );
  return new Set(result.rows.map((row) => String(row.id)));
}

async function attachJobPendingReasons({ db, workspaceId, jobs, env }) {
  if (!Array.isArray(jobs) || jobs.length === 0) return jobs || [];
  const ids = collectAgentIds(jobs);
  const [agentsById, adcsJobIds, onHoldJobIds] = await Promise.all([
    ids.length === 0
      ? Promise.resolve(new Map())
      : getAgentsByIds({
          client: db,
          workspaceId,
          ids,
          env,
        }),
    loadAdcsEnrollmentJobIds({ db, workspaceId, jobs }),
    loadJobIdsOnHold({ db, workspaceId, jobs }),
  ]);
  return jobs.map((job) => {
    const agentId = job.assignedAgentId || job.claimedByAgentId || null;
    const agent = agentId ? agentsById.get(String(agentId)) || null : null;
    // Preserve the internal mark on each new object without exposing an
    // enrollment identity or issuer kind in the API representation.
    const issuerKind =
      isMarkedAdcsJob(job) || adcsJobIds.has(String(job.id)) ? "adcs" : null;
    const enrichedJob = {
      ...job,
      pendingReason: pendingReasonForJob({
        ...job,
        issuerKind,
        automaticRenewalOnHold: onHoldJobIds.has(String(job.id)),
      }, agent),
    };
    if (issuerKind === "adcs") markAdcsJob(enrichedJob);
    return enrichedJob;
  });
}

module.exports = {
  AWAITING_EXECUTION_STATUSES,
  attachJobPendingReasons,
  isMarkedAdcsJob,
  markAdcsJob,
  pendingReasonForJob,
};
