import { ADCS_RECHECK_ACTION } from '../components/certops/adcsIssuerLink.js';

/**
 * Turns the page name of a readiness action into a link. The API names a page
 * instead of a URL because editions mount their pages differently.
 */
const PAGES = {
  imports: () => ['/dashboard', { import: 'file' }],
  // A search opens the workspace's events instead of only the viewer's own.
  audit: params => ['/audit', { q: params.auditAction }],
  // Without a connection, open a source that offers auto-sync after a scan.
  auto_sync: params =>
    params.provider
      ? [
          '/dashboard',
          {
            import: params.provider,
            autoSyncConfigId: params.autoSyncConfigId,
            autoSyncManage: '1',
          },
        ]
      : ['/dashboard', { import: 'github' }],
  agents: params => ['/certops/agents', { agentId: params.agentId }],
  jobs: params => ['/certops/jobs', { job: params.jobId }],
  // The issuer section stays closed unless the link names an issuer.
  renewals: params => [
    '/certops/renewals',
    params.issuerId
      ? { action: ADCS_RECHECK_ACTION, issuerId: params.issuerId }
      : {},
  ],
  certificates: params => [
    '/certops/certificates',
    { certificateId: params.certificateId },
  ],
  certops_settings: () => ['/certops/settings', {}],
  // Not /alert-preferences: that redirect drops the workspace.
  alert_preferences: () => ['/workspace-preferences', {}],
  system_settings: () => ['/system-settings', {}],
};

function buildPath(path, params, workspaceId) {
  const search = new URLSearchParams();
  if (workspaceId) search.set('workspace', workspaceId);
  for (const [key, value] of Object.entries(params)) {
    if (value) search.set(key, value);
  }
  const query = search.toString();
  return query ? `${path}?${query}` : path;
}

/** @returns {string|null} null when this version has no page of that name. */
export function readinessActionPath(action, workspaceId) {
  if (!action || !Object.hasOwn(PAGES, action.page)) return null;
  const [path, params] = PAGES[action.page](action.params || {});
  return buildPath(path, params, workspaceId);
}

/** Certificate list limited to one coverage gap. */
export function coverageGapPath(filter, workspaceId) {
  return buildPath('/certops/certificates', { coverage: filter }, workspaceId);
}
