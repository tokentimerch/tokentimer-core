import apiClient from '../../utils/apiClient';

/**
 * CA revocation API for one managed certificate. The same path serves the
 * read and the request; confirm and check are sub-resources of one request job.
 */

function revocationBase(workspaceId, certificateId) {
  return `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/certops/certificates/${encodeURIComponent(certificateId)}/issuer-revocation`;
}

function requestBase(workspaceId, certificateId, jobId) {
  return `${revocationBase(workspaceId, certificateId)}/${encodeURIComponent(jobId)}`;
}

/** Eligibility, exact certificate, deployments and every request for the certificate. */
export async function getIssuerRevocation(
  workspaceId,
  certificateId,
  { signal } = {}
) {
  const res = await apiClient.get(revocationBase(workspaceId, certificateId), {
    signal,
  });
  return res.data;
}

/**
 * Ask the CA to revoke the exact certificate. Reuse the same idempotencyKey on
 * retry so a repeated submit cannot create a second request.
 * @returns {Promise<{ job: object }>}
 */
export async function requestIssuerRevocation(
  workspaceId,
  certificateId,
  { expectedFingerprintSha256, reason, idempotencyKey }
) {
  const res = await apiClient.post(revocationBase(workspaceId, certificateId), {
    confirmed: true,
    expectedFingerprintSha256,
    reason,
    idempotencyKey,
  });
  return res.data;
}

/** Second confirmation after the request was cleared. Never changes the reason. */
export async function confirmIssuerRevocation(
  workspaceId,
  certificateId,
  jobId,
  { expectedFingerprintSha256 }
) {
  const res = await apiClient.post(
    `${requestBase(workspaceId, certificateId, jobId)}/confirm`,
    { confirmed: true, expectedFingerprintSha256 }
  );
  return res.data;
}

/** Read the published CA status now. Never contacts the ACME API. */
export async function checkIssuerRevocation(workspaceId, certificateId, jobId) {
  const res = await apiClient.post(
    `${requestBase(workspaceId, certificateId, jobId)}/check`,
    {}
  );
  return res.data;
}

export function issuerRevocationErrorMessage(error, fallback) {
  return error?.response?.data?.error || fallback;
}
