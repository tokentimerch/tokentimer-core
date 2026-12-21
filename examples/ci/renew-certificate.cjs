"use strict";

const operatorPath = "/api/v1/operator";
const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const hashPattern = /^[a-f0-9]{64}$/;
const activeStates = new Set(["pending", "pending_approval", "approved", "executing"]);
const failedStates = new Set(["failed", "rejected", "expired", "cancelled", "stale", "unknown_effect"]);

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
  const credential = env.TOKENTIMER_OPERATOR_CREDENTIAL;
  if (!credential || /\s/.test(credential)) throw new Error("Set a scoped TokenTimer operator credential in CI secrets.");

  async function call(label, path, expected, body) {
    let response;
    try {
      response = await request(origin + operatorPath + path, {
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
      const recovery = label === "Submit" ? " Replay the same reviewed plan and request ID if the result is unknown." : "";
      throw new Error(`${label} could not reach the API or received a redirect.${recovery}`);
    }
    if (!expected.includes(response.status)) {
      const recovery = {
        401: "Check the credential.",
        403: "Check the delegated scopes, workspace settings and edition eligibility.",
        404: "Check the API origin, feature availability and requested record.",
        409: "Check for a stale preview or a request ID already bound to different input.",
        429: "Wait before retrying. Keep the same inputs for a submission.",
      }[response.status] || "Check TokenTimer without printing the response body.";
      throw new Error(`${label} returned HTTP ${response.status}. ${recovery}`);
    }
    try {
      return await response.json();
    } catch {
      throw new Error(`${label} returned invalid JSON.`);
    }
  }

  const who = await call("Workspace check", "/whoami", [200]);
  if (typeof who?.workspace?.id !== "string" || who.workspace.id.toLowerCase() !== workspaceId) {
    throw new Error("The credential belongs to a different workspace.");
  }

  if (mode === "preview") {
    const identityId = requireUuid(env.TOKENTIMER_IDENTITY_ID, "TOKENTIMER_IDENTITY_ID");
    const plan = await call("Preview", "/renewals/preview", [201], { identityId });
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
    record = await call("Submit", "/renewals/requests", [200, 201], { planId, planHash, requestId });
    if (record?.requestId !== requestId) throw new Error("The API returned a different request ID.");
  } else {
    const recordId = requireUuid(env.TOKENTIMER_REQUEST_RECORD_ID, "TOKENTIMER_REQUEST_RECORD_ID");
    record = await call("Status", `/requests/${recordId}`, [200]);
    if (record?.requestRecordId !== recordId) throw new Error("The API returned a different request record.");
  }
  const state = record.state;
  if (!activeStates.has(state) && state !== "succeeded" && !failedStates.has(state)) {
    throw new Error("The API returned an unknown renewal request state.");
  }
  return {
    workspaceId,
    requestRecordId: requireUuid(record.requestRecordId, "request record ID"),
    jobId: record.jobId == null ? null : requireUuid(record.jobId, "job ID"),
    state,
    final: !activeStates.has(state),
    waitingForHumanApproval: state === "pending_approval",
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
