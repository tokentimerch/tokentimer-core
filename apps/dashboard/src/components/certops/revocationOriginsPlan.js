/** The agent refuses a configuration with more approved origins than this. */
export const MAX_APPROVED_ORIGINS = 128;

const KIND_LABELS = { ocsp: 'OCSP', crl: 'CRL', delta_crl: 'Delta CRL' };

export function endpointKindLabel(kind) {
  return KIND_LABELS[kind] || 'Unknown type';
}

export function approvedOrigins(agent) {
  return (agent?.origins || [])
    .filter(item => item.approval === 'approved')
    .map(item => item.origin);
}

/**
 * Approved origins that the agent counts but no observed certificate
 * advertises. The console knows how many there are, never which ones.
 */
export function unlistedApprovedCount(agent) {
  const count = agent?.approvedOriginCount;
  return Number.isInteger(count)
    ? Math.max(0, count - approvedOrigins(agent).length)
    : 0;
}

/**
 * Prepares the change an operator applies on the agent host. Nothing is sent
 * to the agent: approval exists only in its own configuration file.
 */
export function planRevocationChange(agent, { enabled, selected }) {
  const before = new Set(approvedOrigins(agent));
  const after = [...new Set(selected)].sort();
  const added = after.filter(origin => !before.has(origin));
  const removed = [...before].filter(origin => !after.includes(origin)).sort();
  const wasEnabled = agent?.monitoring !== 'disabled';
  return {
    added,
    removed,
    turnsOn: enabled && !wasEnabled,
    turnsOff: !enabled && wasEnabled,
    changed: added.length > 0 || removed.length > 0 || enabled !== wasEnabled,
    leavesUnchecked:
      enabled && after.length === 0 && unlistedApprovedCount(agent) === 0,
    tooMany: after.length + unlistedApprovedCount(agent) > MAX_APPROVED_ORIGINS,
    json: JSON.stringify(
      { observedRevocation: { enabled, allowedOrigins: after } },
      null,
      2
    ),
  };
}
