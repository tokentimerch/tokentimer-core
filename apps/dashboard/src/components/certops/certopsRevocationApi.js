import apiClient from '../../utils/apiClient';

/**
 * Lists, for each agent, the CRL and OCSP origins that its certificates
 * advertise and whether the agent approves them (manager-only, read-only).
 * @returns {Promise<{ items: object[], truncated: boolean }>}
 */
export async function listRevocationOrigins(
  workspaceId,
  { fingerprintSha256, signal } = {}
) {
  const res = await apiClient.get(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/certops/revocation-origins`,
    { params: fingerprintSha256 ? { fingerprintSha256 } : {}, signal }
  );
  return res.data;
}
