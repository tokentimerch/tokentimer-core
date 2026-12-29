"use strict";

const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const tokenPattern = /^ttauto_[a-f0-9]{16}_[a-f0-9]{64}$/;
const hashPattern = /^[a-f0-9]{64}$/;
const activeStates = new Set(["pending", "pending_approval", "approved", "executing"]);
const failedStates = new Set(["failed", "rejected", "expired", "cancelled", "stale", "unknown_effect"]);
const submitRecovery = " Replay the same reviewed plan and request ID with the same token if the result is unknown.";
const conflictGuidance = {
  CERTOPS_WORKSPACE_PAUSED: "Check whether certificate operations should resume before retrying.",
  CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED: "Wait for in-progress renewals to finish.",
  CERTOPS_RENEWAL_ALREADY_IN_PROGRESS: "This certificate already has a renewal in progress.",
  OPERATOR_PENDING_LIMIT: "Review automation token and assistant requests waiting for approval.",
  OPERATOR_CERTIFICATE_NOT_MANAGED: "Select a managed certificate with a renewal profile in TokenTimer.",
  OPERATOR_CERTIFICATE_RETIRED: "Select an active certificate. Retired certificates cannot be renewed.",
  CERTOPS_ACME_STORE_ORDER_UNCERTAIN: "Resolve the existing Windows store enrollment before requesting another renewal.",
  CERTOPS_PUBLICATION_UNRESOLVED: "Resolve the previous publication before requesting another renewal.",
  CERTOPS_WINDOWS_CONSENT_REFUSED: "Review the Windows IIS binding and consent before requesting another renewal.",
  CERTOPS_ACME_STORE_INVALID: "Check the Windows store certificate, profile and original agent capabilities.",
  OPERATOR_PLAN_EXPIRED: "Create and review a new preview.",
  OPERATOR_INTENT_STALE: "The renewal intent changed. Create and review a new preview.",
  OPERATOR_PLAN_USED: "Replay the original submission with the same token, plan ID, plan hash and request ID. Use the returned request record ID for status.",
  OPERATOR_IDEMPOTENCY_CONFLICT: "Recover the original inputs for this request ID. Do not use a new ID to retry an unknown submission.",
  OPERATOR_RENEWAL_NOT_POSSIBLE: "Check the certificate's renewal profile and agent in TokenTimer.",
};

function requireFormat(value, pattern, label) {
  if (typeof value !== "string" || !pattern.test(value)) throw new Error(`Invalid or missing ${label}.`);
  return value;
}

function requireUuid(value, label) {
  return requireFormat(value, uuidPattern, label).toLowerCase();
}

function httpsOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Set TOKENTIMER_URL to the HTTPS origin of the TokenTimer API.");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Set TOKENTIMER_URL to the HTTPS origin of the TokenTimer API.");
  }
  return url.origin;
}

async function run(mode, env, request = fetch) {
  if (!["preview", "submit", "status"].includes(mode)) throw new Error("Specify preview, submit, or status.");
  const origin = httpsOrigin(env.TOKENTIMER_URL);
  const workspaceId = requireUuid(env.TOKENTIMER_WORKSPACE_ID, "TOKENTIMER_WORKSPACE_ID");
  const credential = env.TOKENTIMER_AUTOMATION_TOKEN;
  if (!tokenPattern.test(credential || "")) throw new Error("Set TOKENTIMER_AUTOMATION_TOKEN in CI secrets.");
  const renewalsPath = `/api/v1/workspaces/${workspaceId}/automation-renewals`;

  async function call(label, path, expected, body) {
    const recoveryAfterSubmit = label === "Submit" ? submitRecovery : "";
    let response;
    try {
      response = await request(origin + renewalsPath + path, {
        method: body ? "POST" : "GET",
        headers: {
          Authorization: `Bearer ${credential}`,
          Accept: "application/json",
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        redirect: "error",
        signal: AbortSignal.timeout(15000),
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw new Error(`${label} could not reach the API or received a redirect.${recoveryAfterSubmit}`);
    }
    if (!expected.includes(response.status)) {
      let conflict;
      if (response.status === 400 || response.status === 409) {
        const details = await response.json().catch(() => null);
        if (typeof details?.code === "string" && Object.hasOwn(conflictGuidance, details.code)) {
          conflict = conflictGuidance[details.code];
          if (details.code === "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS" &&
              typeof details.jobId === "string" && uuidPattern.test(details.jobId)) {
            conflict += ` Job reference: ${details.jobId}.`;
          }
        }
      }
      const recovery = {
        400: conflict || "Check the renewal request fields.",
        401: "Check the credential.",
        403: "Check the renewal scope, token workspace and edition eligibility.",
        404: label === "Preview"
          ? "Copy the Certificate identity UUID from Advanced certificate diagnostics. Check the workspace and API origin."
          : "Check the API origin, feature availability and requested record.",
        409: conflict || "Review the plan, request ID and workspace renewal policy in TokenTimer.",
        429: "Wait before retrying. Keep the same inputs for a submission.",
      }[response.status] || "Check TokenTimer without printing the response body.";
      const retry = response.status >= 500 ? recoveryAfterSubmit : "";
      throw new Error(`${label} returned HTTP ${response.status}. ${recovery}${retry}`);
    }
    try {
      return await response.json();
    } catch {
      throw new Error(`${label} returned invalid JSON.${recoveryAfterSubmit}`);
    }
  }

  if (mode === "preview") {
    const identityId = requireUuid(env.TOKENTIMER_IDENTITY_ID, "TOKENTIMER_IDENTITY_ID");
    const plan = await call("Preview", "/preview", [201], { identityId });
    const effect = plan?.effect;
    if (effect?.operation !== "renew" || effect.lifecycleEffect !== "renews_certificate" ||
        effect.issuerEffect !== "contacts_issuer" || !["none", "other_manager_or_admin"].includes(effect.approvalAuthority) ||
        effect.standingRenewal?.createsAutomaticRenewal !== false ||
        typeof effect.standingRenewal.futureRenewalsNeedApproval !== "boolean" ||
        typeof plan.expiresAt !== "string" || !Number.isFinite(Date.parse(plan.expiresAt))) {
      throw new Error("The API returned an invalid renewal preview.");
    }
    return {
      operation: "renew",
      workspaceId,
      identityId,
      planId: requireUuid(plan.planId, "preview plan ID"),
      planHash: requireFormat(plan.planHash, hashPattern, "preview plan hash"),
      expiresAt: new Date(plan.expiresAt).toISOString(),
      approvalAuthority: effect.approvalAuthority,
      lifecycleEffect: effect.lifecycleEffect,
      issuerEffect: effect.issuerEffect,
      createsAutomaticRenewal: false,
      futureRenewalsNeedApproval: effect.standingRenewal.futureRenewalsNeedApproval,
      hasWarnings: Array.isArray(effect.warnings) && effect.warnings.length > 0,
    };
  }

  let record;
  if (mode === "submit") {
    const planId = requireUuid(env.TOKENTIMER_PLAN_ID, "TOKENTIMER_PLAN_ID");
    const planHash = requireFormat(env.TOKENTIMER_PLAN_HASH, hashPattern, "TOKENTIMER_PLAN_HASH");
    const requestId = requireUuid(env.TOKENTIMER_REQUEST_ID, "TOKENTIMER_REQUEST_ID");
    record = await call("Submit", "/requests", [200, 201], { planId, planHash, requestId });
    if (record?.requestId !== requestId) throw new Error(`The API returned a different request ID.${submitRecovery}`);
  } else {
    const recordId = requireUuid(env.TOKENTIMER_REQUEST_RECORD_ID, "TOKENTIMER_REQUEST_RECORD_ID");
    record = await call("Status", `/requests/${recordId}`, [200]);
    if (record?.requestRecordId !== recordId) throw new Error("The API returned a different request record.");
  }
  const state = record.state;
  if (!activeStates.has(state) && state !== "succeeded" && !failedStates.has(state)) {
    throw new Error("The API returned an unknown renewal request state.");
  }
  const approvalDeadline = state === "pending_approval" ? record.approvalExpiresAt : null;
  if (approvalDeadline != null && (typeof approvalDeadline !== "string" || !Number.isFinite(Date.parse(approvalDeadline)))) {
    throw new Error("The API returned an invalid approval deadline.");
  }
  return {
    workspaceId,
    requestRecordId: requireUuid(record.requestRecordId, "request record ID"),
    jobId: record.jobId == null ? null : requireUuid(record.jobId, "job ID"),
    state,
    final: !activeStates.has(state),
    waitingForHumanApproval: state === "pending_approval",
    approvalExpiresAt: approvalDeadline == null ? null : new Date(approvalDeadline).toISOString(),
    reconciliationRequired: state === "unknown_effect",
    replayed: record.replayed === true,
  };
}

if (require.main === module) {
  run(process.argv[2], process.env).then(result => {
    console.log(JSON.stringify(result));
    if (failedStates.has(result.state)) process.exitCode = 2;
  }).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { run };
