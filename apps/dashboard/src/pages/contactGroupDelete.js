const reaches = group =>
  (group.email_contact_ids || []).length > 0 ||
  (group.whatsapp_contact_ids || []).length > 0 ||
  (group.webhook_names || []).length > 0;

/**
 * What deleting a contact group does, in the words of the confirmation dialog.
 * When the default group goes, the server picks the first remaining group that
 * has a recipient (selectDefaultContactGroupId in apps/api/routes/alerts.js).
 */
export function describeGroupDelete({ groupId, groups, defaultId }) {
  const list = Array.isArray(groups) ? groups : [];
  const same = (a, b) => Boolean(a) && String(a) === String(b);
  const group = list.find(item => same(item.id, groupId));
  const remaining = list.filter(item => !same(item.id, groupId));
  const isDefault = same(groupId, defaultId);
  const next = isDefault
    ? remaining.find(reaches)
    : remaining.find(item => same(item.id, defaultId));
  let effect;
  if (!next) {
    effect =
      'No other group can take over: assets, websites and agents that use this group will alert nobody.';
  } else if (isDefault) {
    effect = `"${next.name}" becomes the default. Assets, websites and agents that relied on this group will alert "${next.name}".`;
  } else {
    effect = `Assets, websites and agents that use only this group will alert the default group "${next.name}".`;
  }
  return { name: group?.name || 'this contact group', isDefault, effect };
}
