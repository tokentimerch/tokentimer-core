import apiClient from '../../utils/apiClient';

function workspaceBase(workspaceId) {
  return `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/certops`;
}

export async function listIssuers(
  workspaceId,
  { signal, limit, includeUnconfigured, offset } = {}
) {
  const params = {};
  if (limit) params.limit = limit;
  if (includeUnconfigured) params.includeUnconfigured = 'true';
  if (offset) params.offset = offset;
  const res = await apiClient.get(`${workspaceBase(workspaceId)}/issuers`, {
    signal,
    params,
  });
  return res.data;
}

export async function discardIssuer(workspaceId, issuerId) {
  await apiClient.delete(
    `${workspaceBase(workspaceId)}/issuers/${encodeURIComponent(issuerId)}`
  );
}

export async function createIssuer(workspaceId, body) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/issuers`,
    body
  );
  return res.data;
}

export async function dispatchIssuerPreflight(workspaceId, issuerId, body) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/issuers/${encodeURIComponent(issuerId)}/preflight`,
    body
  );
  return res.data;
}

export async function confirmIssuerKey(workspaceId, issuerId, body) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/issuers/${encodeURIComponent(issuerId)}/confirm`,
    body
  );
  return res.data;
}

/**
 * The ACME Windows store enrollment created by an issue job, read from the
 * server. Rejects with the HTTP error (404 when no enrollment exists yet).
 */
export async function getAcmeStoreEnrollmentByJob(
  workspaceId,
  jobId,
  { signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/acme-store-enrollments/by-job/${encodeURIComponent(jobId)}`,
    { signal }
  );
  return res.data;
}

export async function listEnrollments(
  workspaceId,
  { signal, limit, offset } = {}
) {
  const res = await apiClient.get(`${workspaceBase(workspaceId)}/enrollments`, {
    signal,
    params: { limit, offset },
  });
  return res.data;
}

export async function proposeEnrollmentRequestId(
  workspaceId,
  enrollmentId,
  requestId
) {
  await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/reconcile`,
    { requestId }
  );
}

export async function cancelEnrollment(workspaceId, enrollmentId) {
  await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/cancel`
  );
}

export async function abandonEnrollment(workspaceId, enrollmentId) {
  await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/abandon`
  );
}

// Installation retry takes an empty JSON object; the server rejects a missing
// or non-empty body.
export async function retryEnrollmentInstallation(workspaceId, enrollmentId) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/retry-installation`,
    {}
  );
  return res.data;
}

// Proof-only inspection on the original agent. Does not reinstall.
export async function recoverEnrollmentInstallationProof(
  workspaceId,
  enrollmentId,
  { orphanedJobId, reason }
) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/recover-installation-proof`,
    { orphanedJobId, reason }
  );
  return res.data;
}

// Continuation that retrieves and installs on the original agent after an
// unknown-effect job. Requires explicit acknowledgement.
export async function recoverEnrollment(
  workspaceId,
  enrollmentId,
  { orphanedJobId, reason, acknowledgeUnknownEffect }
) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/enrollments/${encodeURIComponent(enrollmentId)}/recover`,
    { orphanedJobId, reason, acknowledgeUnknownEffect }
  );
  return res.data;
}

export const ENROLLMENT_STATE_LABELS = {
  pending_issuance: 'Awaiting CA approval',
  submission_uncertain: 'Submission uncertain',
  validation_deferred: 'Validation deferred',
  requested: 'Requested',
  prepared: 'Prepared',
  submitting: 'Submitting',
  issued: 'Issued',
  validated: 'Validated',
  installing: 'Installing',
  install_failed: 'Install failed',
  denied: 'Denied',
  rejected_invalid: 'Rejected',
  validation_expired: 'Validation expired',
  refused: 'Refused',
  installed: 'Installed',
  abandoned: 'Abandoned',
  cancelled: 'Cancelled',
  expired: 'Expired',
};

export function enrollmentStateLabel(state) {
  return ENROLLMENT_STATE_LABELS[state] || state || 'Unknown';
}
