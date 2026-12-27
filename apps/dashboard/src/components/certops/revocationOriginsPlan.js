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

/** The operator has not touched this agent's settings. */
export const NO_DRAFT = { enabled: null, origins: {} };

/**
 * Applies the operator's choices to what the agent reports now. Choices are
 * kept apart from the report, so a new report never hides or repeats them.
 * Approving an address turns monitoring on: an approval has no effect without it.
 */
export function applyRevocationDraft(agent, draft) {
  const before = approvedOrigins(agent);
  const selected = (agent?.origins || [])
    .map(item => item.origin)
    .filter(origin => draft.origins[origin] ?? before.includes(origin));
  const approves = selected.some(origin => !before.includes(origin));
  return {
    enabled: draft.enabled ?? (agent?.monitoring !== 'disabled' || approves),
    selected,
  };
}

/**
 * The setting as it is pasted into config.json, right after the first brace.
 * The file always has other settings, so the final comma belongs there.
 */
function configSetting(enabled, allowedOrigins) {
  const file = { observedRevocation: { enabled, allowedOrigins } };
  return `${JSON.stringify(file, null, 2).slice(2, -2)},`;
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
    // Approved addresses stay in the file but are not used.
    uncontacted: !enabled && after.length + unlistedApprovedCount(agent) > 0,
    tooMany: after.length + unlistedApprovedCount(agent) > MAX_APPROVED_ORIGINS,
    setting: configSetting(enabled, after),
  };
}

/**
 * What a refresh found out about the change the operator is applying: null when
 * there was none. The selection is compared with the new report, never reset by
 * it, because an agent also reports without having read the file again.
 */
export function refreshOutcome(before, after, draft) {
  const pending = report =>
    planRevocationChange(report, applyRevocationDraft(report, draft)).changed;
  if (before.reportedAt === after.reportedAt) return 'waiting';
  const current = new Set(after.origins.map(item => item.origin));
  if (Object.keys(draft.origins).some(origin => !current.has(origin)))
    return 'unconfirmed';
  if (pending(after)) return 'missing';
  return pending(before) ? 'applied' : null;
}
