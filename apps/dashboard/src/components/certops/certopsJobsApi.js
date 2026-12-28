import apiClient from '../../utils/apiClient';

/**
 * CertOps jobs API helpers (read-only job / log / evidence surface).
 *
 * Additive module scoped to `/api/v1/workspaces/:id/certops/jobs/*`.
 * Returns 404 when `certops.enabled` is off.
 */

// Keep in lockstep with apps/api/services/certops/jobs.js JOB_STATUSES /
// JOB_OPERATIONS (asserted by tests/unit/certops-jobs-filter-vocab.test.js).
export const CERTOPS_JOB_STATUSES = [
  'pending_approval',
  'approved',
  'rejected',
  'pending',
  'claimed',
  'running',
  'succeeded',
  'failed',
  'blocked',
  'cancelled',
  'dry_run_complete',
  'orphaned_unknown_effect',
  'awaiting_issuer',
];

export const CERTOPS_JOB_OPERATIONS = [
  'issue',
  'renew',
  'deploy',
  'deploy-from-store',
  'cleanup-from-store',
  'reconcile-from-store',
  'reload',
  'revoke',
  'revoke-from-issuer',
  'verify-issuer-revocation',
  'noop',
  'protocol_smoke',
  'distribute-trust',
  'revoke-trust',
  'continue-enrollment',
  'adcs-preflight',
  'adcs-installation-proof',
  'validate-deployment-destination',
  'execute-deployment-destination',
  'observe-deployment-destination',
];

export const CERTOPS_JOB_CREATED_SINCE = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
];

export const CERTOPS_SUBJECT_TYPES = [
  'managed_certificate',
  'certificate_instance',
  'certificate_target',
  'token',
  'domain',
  'endpoint',
  'external',
  'trust_anchor',
];

export const CERTOPS_JOB_LOG_EVENT_TYPES = [
  'job.created',
  'job.accepted',
  'job.started',
  'job.progress',
  'job.completed',
  'job.failed',
  'job.rejected',
  'job.cancelled',
  'job.status_updated',
  'evidence.attached',
];

export const CERTOPS_EVIDENCE_TYPES = [
  'certificate.observed',
  'deployment.checked',
  'deployment.updated',
  'validation.passed',
  'validation.failed',
  'policy.checked',
];

function workspaceBase(workspaceId) {
  return `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/certops`;
}

/**
 * List CertOps jobs for a workspace.
 * Only defined filter values are sent as query params.
 * @returns {Promise<{ items: object[], pagination: { limit: number, offset: number } }>}
 */
export async function listJobs(
  workspaceId,
  {
    limit = 20,
    offset = 0,
    status,
    subjectType,
    subjectId,
    operation,
    source,
    q,
    createdSince,
    signal,
  } = {}
) {
  const params = { limit, offset };
  if (status !== undefined) params.status = status;
  if (subjectType !== undefined) params.subjectType = subjectType;
  if (subjectId !== undefined) params.subjectId = subjectId;
  if (operation !== undefined) params.operation = operation;
  if (source !== undefined) params.source = source;
  if (q !== undefined) params.q = q;
  if (createdSince !== undefined) params.createdSince = createdSince;

  const res = await apiClient.get(`${workspaceBase(workspaceId)}/jobs`, {
    params,
    signal,
  });
  return res.data;
}

/**
 * Fetch a single CertOps job by id.
 * @returns {Promise<{ job: object }>}
 */
export async function getJob(workspaceId, jobId, { signal } = {}) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}`,
    { signal }
  );
  return res.data;
}

/**
 * Fetch timeline log entries for a job.
 * @returns {Promise<{ items: object[], pagination: { limit: number, offset: number } }>}
 */
export async function listJobLog(
  workspaceId,
  jobId,
  { limit = 100, offset = 0, signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/log`,
    {
      params: { limit, offset },
      signal,
    }
  );
  return res.data;
}

/**
 * Fetch evidence items attached to a job.
 * @returns {Promise<{ items: object[], pagination: { limit: number, offset: number } }>}
 */
export async function listAgentJobLog(
  workspaceId,
  jobId,
  { cursor, limit = 200, signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/agent-log`,
    { params: { cursor, limit }, signal }
  );
  return res.data;
}

export async function listAgentFleetLog(
  workspaceId,
  agentId,
  { limit = 20, signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/agents/${encodeURIComponent(agentId)}/agent-log`,
    { params: { limit }, signal }
  );
  return res.data;
}

export async function listJobEvidence(
  workspaceId,
  jobId,
  { limit = 100, offset = 0, signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/evidence`,
    {
      params: { limit, offset },
      signal,
    }
  );
  return res.data;
}

/**
 * Create a manual CertOps job through the session-authenticated workspace
 * surface. source is always forced to "api" by the server. Requires
 * workspace_manager role or above (distribute-trust/revoke-trust require
 * the stricter certops.trust_anchor.manage admin bar, checked server-side).
 *
 * `agentId` and `assignedAgentId` are distinct wire fields, not aliases:
 * `agentId` targets a trust-anchor job's specific agent (required for
 * distribute-trust/revoke-trust, read directly by the route handler),
 * while `assignedAgentId` is the optional pin-to-agent override every other
 * operation accepts. A trust-op request supplies only `agentId`.
 * @returns {Promise<{ job: object }|{ ownershipReleased: boolean, installation: object }>}
 */
export async function createJob(
  workspaceId,
  {
    operation,
    subjectType,
    subjectId,
    payload,
    idempotencyKey,
    requiresApproval,
    soloConfirm,
    assignedAgentId,
    changeTicketReference,
    agentId,
    owner,
    mode,
  } = {},
  { signal } = {}
) {
  const body = { operation };
  if (mode !== undefined) body.mode = mode;
  if (subjectType !== undefined) body.subjectType = subjectType;
  if (subjectId !== undefined) body.subjectId = subjectId;
  if (payload !== undefined) body.payload = payload;
  if (idempotencyKey !== undefined) body.idempotencyKey = idempotencyKey;
  if (requiresApproval !== undefined) body.requiresApproval = requiresApproval;
  if (soloConfirm === true) body.soloConfirm = true;
  if (assignedAgentId !== undefined) body.assignedAgentId = assignedAgentId;
  if (changeTicketReference !== undefined)
    body.changeTicketReference = changeTicketReference;
  if (agentId !== undefined) body.agentId = agentId;
  if (owner !== undefined) body.owner = owner;

  const res = await apiClient.post(`${workspaceBase(workspaceId)}/jobs`, body, {
    signal,
  });
  return res.data;
}

/**
 * Approve a job sitting at `pending_approval`, moving it to `pending`
 * (claimable). Requires workspace_manager role or above; the requester of
 * the job cannot approve their own job
 * (403 CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN).
 * @returns {Promise<{ job: object }>}
 */
export async function getApprovalReview(workspaceId, jobId, { signal } = {}) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/approval-review`,
    { signal }
  );
  return res.data;
}

export async function approveJob(
  workspaceId,
  jobId,
  { reason, reviewHash, soloReviewHash } = {}
) {
  const body = {};
  if (reviewHash !== undefined) body.reviewHash = reviewHash;
  if (soloReviewHash !== undefined) {
    body.soloConfirm = true;
    body.soloReviewHash = soloReviewHash;
  }
  if (reason !== undefined) body.reason = reason;
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/approve`,
    body
  );
  return res.data;
}

/**
 * Reject a job sitting at `pending_approval`, moving it directly to the
 * terminal `rejected` status. Unlike approve, any authorized member
 * (including the original requester) can reject a job.
 * @returns {Promise<{ job: object }>}
 */
export async function rejectJob(workspaceId, jobId, { reason } = {}) {
  const body = {};
  if (reason !== undefined) body.reason = reason;
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/reject`,
    body
  );
  return res.data;
}

export async function cancelJob(workspaceId, jobId) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/jobs/${encodeURIComponent(jobId)}/cancel`
  );
  return res.data;
}

export function canIssueAcmeToWindowsStore(agent) {
  return (
    agent.status === 'active' &&
    agent.platform === 'win32' &&
    agent.declaredCapabilities?.includes('windows-store-only-acme-v1') &&
    agent.declaredCapabilities?.includes('evidence-claim-binding-v1')
  );
}
