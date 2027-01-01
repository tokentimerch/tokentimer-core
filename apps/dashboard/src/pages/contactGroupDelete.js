const hasEmail = group => (group.email_contact_ids || []).length > 0;
const hasWhatsApp = group => (group.whatsapp_contact_ids || []).length > 0;

function webhookNamesOf(group) {
  if (Array.isArray(group.webhook_names)) {
    return group.webhook_names.filter(Boolean).map(name => String(name).trim());
  }
  return group.webhook_name ? [String(group.webhook_name).trim()] : [];
}

// Same rule as selectDefaultContactGroupId in apps/api/routes/alerts.js.
const takesOverDefault = group =>
  hasEmail(group) || hasWhatsApp(group) || webhookNamesOf(group).length > 0;

/**
 * Assets and websites can also use WhatsApp. Agent health alerts and failed
 * certificate renewals use email and webhooks only. When `webhookNames` (the
 * workspace webhooks) is not given, any webhook name on a group counts.
 */
function makeReach(webhookNames) {
  const known = webhookNames
    ? new Set(webhookNames.map(name => String(name).trim()))
    : null;
  const hasWebhook = group =>
    webhookNamesOf(group).some(name => !known || known.has(name));
  const reachesAgents = group => hasEmail(group) || hasWebhook(group);
  const reachesAssets = group => reachesAgents(group) || hasWhatsApp(group);
  return { reachesAgents, reachesAssets };
}

/**
 * What deleting a contact group does, in the words of the confirmation dialog.
 * When the default group goes, the server picks the first remaining group that
 * has a recipient (selectDefaultContactGroupId in apps/api/routes/alerts.js).
 */
export function describeGroupDelete({
  groupId,
  groups,
  defaultId,
  webhookNames = null,
}) {
  const list = Array.isArray(groups) ? groups : [];
  const same = (a, b) => Boolean(a) && String(a) === String(b);
  const group = list.find(item => same(item.id, groupId));
  const remaining = list.filter(item => !same(item.id, groupId));
  const isDefault = same(groupId, defaultId);
  const next = isDefault
    ? remaining.find(takesOverDefault)
    : remaining.find(item => same(item.id, defaultId));
  const { reachesAgents, reachesAssets } = makeReach(webhookNames);
  let effect;
  if (!next) {
    effect =
      'No other group can take over: assets, websites and agents that use this group will alert nobody.';
  } else if (isDefault) {
    const lead = `"${next.name}" becomes the default.`;
    if (reachesAgents(next)) {
      effect = `${lead} Assets, websites and agents that relied on this group will alert "${next.name}".`;
    } else if (reachesAssets(next)) {
      effect = `${lead} Assets and websites that relied on this group will alert "${next.name}". Agents and failed renewals will alert nobody: "${next.name}" has no email or webhook.`;
    } else {
      effect = `${lead} Assets, websites and agents that relied on this group will alert nobody: "${next.name}" has no usable recipient.`;
    }
  } else if (reachesAgents(next)) {
    effect = `Assets, websites and agents that use only this group will alert the default group "${next.name}".`;
  } else if (reachesAssets(next)) {
    effect = `Assets and websites that use only this group will alert the default group "${next.name}". Agents and failed renewals will alert nobody: "${next.name}" has no email or webhook.`;
  } else {
    effect = `Assets, websites and agents that use only this group will alert nobody: "${next.name}" has no usable recipient.`;
  }
  return { name: group?.name || 'this contact group', isDefault, effect };
}
