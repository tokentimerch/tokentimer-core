"use strict";

const router = require("express").Router();
const { getApiLimiter } = require("../middleware/rateLimit");
const { requireCertOpsEnabled } = require("../middleware/require-certops-enabled");
const { allowAutomationToken } = require("../middleware/automation-token-auth");
const { WORKSPACE_RENEWALS } = require("../middleware/automation-token-boundary");
const { UUID, automationTokenUseAuditMetadata, transaction } = require("../services/automationTokens");
const { writeAudit } = require("../services/audit");
const { _deps: { lockHostedWorkspace: requireEligibleWorkspace } } = require("../services/operator/actionRequests");
const { createRenewPlan, submitRenewRequest, getRequest } = require("../services/operator/renewRequests");

const guard = [getApiLimiter(), allowAutomationToken("renew", { tokenOnly: true }), requireCertOpsEnabled];
const failures = {
  AUTOMATION_TOKEN_UNAUTHORIZED: [401, "Invalid automation token"],
  AUTOMATION_SCOPE_DENIED: [403, "Automation token scope denied"],
  PLAN_FEATURE_REQUIRED: [403, "Certificate operations require an eligible workspace plan"],
  WORKSPACE_FROZEN: [403, "This workspace is frozen"],
  CERTOPS_DISABLED: [404, "Endpoint not found"],
  NOT_FOUND: [404, "Not found"],
  CERTOPS_WORKSPACE_PAUSED: [409, "Certificate operations are paused"],
  OPERATOR_CERTIFICATE_NOT_MANAGED: [409, "The certificate is not managed"],
  OPERATOR_CERTIFICATE_RETIRED: [409, "The certificate is retired"],
  OPERATOR_RENEWAL_NOT_POSSIBLE: [409, "A renewal cannot be requested for this certificate"],
  OPERATOR_PLAN_EXPIRED: [409, "The preview expired; preview again"],
  OPERATOR_PLAN_USED: [409, "The preview was already submitted"],
  OPERATOR_PLAN_MISMATCH: [409, "The plan does not match"],
  OPERATOR_INTENT_STALE: [409, "The renewal intent changed; preview again"],
  OPERATOR_IDEMPOTENCY_CONFLICT: [409, "The request ID was already used for different input"],
  OPERATOR_PENDING_LIMIT: [409, "Too many automation token or assistant requests are waiting for approval"],
  CERTOPS_ACME_STORE_INVALID: [400, "Check the Windows store certificate, its renewal profile and the original agent's capabilities."],
  CERTOPS_ACME_STORE_ORDER_UNCERTAIN: [409, "Resolve the existing Windows store enrollment before requesting another renewal."],
  CERTOPS_PUBLICATION_UNRESOLVED: [409, "Resolve the previous publication before requesting another renewal."],
  CERTOPS_RENEWAL_ALREADY_IN_PROGRESS: [409, "A renewal is already in progress for this certificate."],
  CERTOPS_WINDOWS_CONSENT_REFUSED: [409, "Review the Windows IIS binding and consent before requesting another renewal."],
  CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED: [409, "The certificate authority has too many renewals in progress"],
  CERTOPS_RENEWAL_QUOTA_EXCEEDED: [429, "The workspace has reached its renewal-job limit"],
};
const hash = /^[a-f0-9]{64}$/;

function run(action, operation, validate, successStatus) {
  return async (req, res, next) => {
    res.set("Cache-Control", "no-store");
    const fields = validate(req);
    if (!fields) return res.status(400).json({ error: "Invalid renewal request", code: "AUTOMATION_RENEWAL_INVALID" });
    const automationToken = req.automationToken;
    try {
      const result = await transaction(async (client) => {
        const response = await operation({ client, automationToken, requireEligibleWorkspace, ...fields });
        if (action && !response.replayed) {
          await writeAudit({
            client, workspaceId: automationToken.workspace_id, action,
            targetType: action === "AUTOMATION_RENEWAL_PREVIEWED" ? "automation_renewal_plan" : "automation_renewal_request",
            metadata: {
              ...automationTokenUseAuditMetadata(automationToken),
              ...(response.planId
                ? { plan_id: response.planId }
                : { request_record_id: response.requestRecordId, request_id: response.requestId, state: response.state, job_id: response.jobId }),
            },
          });
        }
        return response;
      });
      return res.status(result.replayed ? 200 : successStatus).json(result);
    } catch (error) {
      if (!Object.hasOwn(failures, error.code)) return next(error);
      const [status, message] = failures[error.code];
      const body = { error: message, code: error.code };
      if (error.code === "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS" && error.jobId) body.jobId = error.jobId;
      return res.status(status).json(body);
    }
  };
}

function body(req, schema) {
  const value = req.body;
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(req.query).length || Object.keys(value).length !== Object.keys(schema).length) return null;
  if (!Object.entries(schema).every(([key, pattern]) =>
    Object.hasOwn(value, key) && typeof value[key] === "string" && pattern.test(value[key]))) return null;
  return Object.fromEntries(Object.keys(schema).map(key => [key, value[key].toLowerCase()]));
}

router.post(`${WORKSPACE_RENEWALS}/preview`, ...guard,
  run("AUTOMATION_RENEWAL_PREVIEWED", createRenewPlan, req => body(req, { identityId: UUID }), 201));
router.post(`${WORKSPACE_RENEWALS}/requests`, ...guard,
  run("AUTOMATION_RENEWAL_REQUESTED", submitRenewRequest, req => body(req, { planId: UUID, planHash: hash, requestId: UUID }), 201));
router.get(`${WORKSPACE_RENEWALS}/requests/:requestRecordId`, ...guard,
  run(null, getRequest, req => !Object.keys(req.query).length && UUID.test(req.params.requestRecordId)
    ? { requestRecordId: req.params.requestRecordId.toLowerCase() } : null, 200));

module.exports = router;
