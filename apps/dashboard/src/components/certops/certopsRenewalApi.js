import apiClient from '../../utils/apiClient';

/**
 * CertOps renewal-profile API helpers.
 *
 * A renewal profile is the execution contract the renewal scheduler hands to an
 * agent: SAN policy, key parameters, CA endpoint, ACME command, DNS provider,
 * and deployment paths. Profiles are normally derived automatically from a
 * successful issuance, so this surface is mostly about inspecting and
 * constraining what already runs, not authoring new configuration.
 *
 * Only the fields the server reports in `editableFields` may be patched. The
 * server rejects anything else, so the UI never needs to guess which fields are
 * safe.
 */

// Only offer the shortcut for a single unambiguous IIS destination. Use the
// stored issuance profile, never a site discovered by fingerprint alone.
export function iisRenewalDestination(profile) {
  const plan = profile?.renewalProfile;
  if (profile?.issuerId || !plan || plan.publicationDestination) return null;
  const destinations = plan.deploymentTargets;
  if (!Array.isArray(destinations) || destinations.length !== 1) return null;
  const target = destinations[0];
  const binding = target?.binding;
  if (
    target?.type !== 'windows-iis' ||
    !binding?.site ||
    !Number.isInteger(binding.port) ||
    binding.port < 1 ||
    binding.port > 65535
  )
    return null;
  const identity = t =>
    JSON.stringify([
      t.type,
      t.store,
      t.reference,
      t.binding?.site,
      t.binding?.port,
      t.binding?.address,
      t.binding?.sniHost,
    ]);
  const key = identity(target);
  if (plan.target && identity(plan.target) !== key) return null;
  return { binding, key };
}

function workspaceBase(workspaceId) {
  return `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/certops`;
}

/**
 * List renewal profiles for a workspace.
 * @returns {Promise<{ items: object[], total: number, limit: number, offset: number }>}
 */
export async function listRenewalProfiles(
  workspaceId,
  { limit = 50, offset = 0, sort, direction, signal } = {}
) {
  const params = { limit, offset };
  if (sort) params.sort = sort;
  if (direction) params.direction = direction;
  const res = await apiClient.get(`${workspaceBase(workspaceId)}/profiles`, {
    params,
    signal,
  });
  return res.data;
}

/**
 * Fetch a single renewal profile, including its full stored execution contract.
 * @returns {Promise<object>}
 */
export async function getRenewalProfile(
  workspaceId,
  profileId,
  { signal } = {}
) {
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/profiles/${encodeURIComponent(profileId)}`,
    { signal }
  );
  return res.data;
}

/**
 * Update a renewal profile.
 *
 * Requires the workspace admin role server-side. Only send fields listed in the
 * profile's `editableFields`; host-affecting fields (deployment paths, reload
 * service, ACME command, CA endpoint, DNS provider) are immutable after
 * issuance and are refused with CERTOPS_PROFILE_FIELD_IMMUTABLE.
 *
 * @param {object} changes - Any of autoRenewEnabled, renewBeforeDays,
 *   description, renewalProfile (partial patch of editable fields).
 * @returns {Promise<object>} The updated profile.
 */
export async function createAdcsRenewalProfile(
  workspaceId,
  body,
  { signal } = {}
) {
  const res = await apiClient.post(
    `${workspaceBase(workspaceId)}/profiles`,
    body,
    { signal }
  );
  return res.data;
}

export async function updateRenewalProfile(
  workspaceId,
  profileId,
  changes,
  { signal } = {}
) {
  const res = await apiClient.patch(
    `${workspaceBase(workspaceId)}/profiles/${encodeURIComponent(profileId)}`,
    changes,
    { signal }
  );
  return res.data;
}

/**
 * List certificates the renewal scheduler is expected to act on next.
 *
 * Includes certificates whose automatic renewal is switched off, because an
 * operator needs to see that a certificate is expiring AND that renewal was
 * deliberately disabled. Omitting them would make a switched-off certificate
 * indistinguishable from nothing being due.
 *
 * @returns {Promise<{ items: object[], total: number, limit: number, offset: number }>}
 */
export async function listUpcomingRenewals(
  workspaceId,
  { limit = 50, offset = 0, sort, direction, signal } = {}
) {
  const params = { limit, offset };
  if (sort) params.sort = sort;
  if (direction) params.direction = direction;
  const res = await apiClient.get(
    `${workspaceBase(workspaceId)}/renewals/upcoming`,
    {
      params,
      signal,
    }
  );
  return res.data;
}
