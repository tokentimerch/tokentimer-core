"use strict";

const {
  unreachableContactGroups,
} = require("../../../packages/recipient-verification/groupReach");

/**
 * Contact groups that a removal leaves without anybody to alert, with the
 * assets and agents that have no other working group. Read-only: the caller
 * shows it before a contact or a webhook is deleted.
 */
async function contactGroupRemovalImpact(
  queryable,
  { workspaceId, contactId = null, webhookName = null },
) {
  const { rows } = await queryable.query(
    `SELECT contact_groups, default_contact_group_id, webhook_urls,
            email_alerts_enabled
       FROM workspace_settings WHERE workspace_id = $1`,
    [workspaceId],
  );
  const settings = rows[0] || {};
  const list = (value) => (Array.isArray(value) ? value : []);
  const groups = list(settings.contact_groups).filter((g) => g?.id != null);
  const webhooks = list(settings.webhook_urls);
  const without = (ids) =>
    list(ids).filter(
      (id) => String(id).toLowerCase() !== String(contactId).toLowerCase(),
    );
  const check = (contactGroups, webhookUrls) =>
    unreachableContactGroups(queryable, {
      workspaceId,
      contactGroups,
      webhookUrls,
      email: settings.email_alerts_enabled !== false,
    });

  const before = await check(groups, webhooks);
  const after = await check(
    contactId
      ? groups.map((group) => ({
          ...group,
          email_contact_ids: without(group.email_contact_ids),
          whatsapp_contact_ids: without(group.whatsapp_contact_ids),
        }))
      : groups,
    webhookName
      ? webhooks.filter(
          (webhook) => String(webhook?.name || "").trim() !== webhookName,
        )
      : webhooks,
  );

  const defaultId = String(settings.default_contact_group_id || "");
  const defaultGroup = groups.find((group) => String(group.id) === defaultId);
  const groupIds = groups.map((group) => String(group.id));
  const working = groupIds.filter((id) => !after.has(id));
  const lost = groups.filter((group) => {
    const id = String(group.id);
    return after.has(id) && !before.has(id);
  });

  const items = [];
  for (const group of lost) {
    const id = String(group.id);
    // The default group also serves everything without a group of its own.
    const counts = await queryable.query(
      `WITH assigned AS (
         SELECT 'asset' AS kind, t.id::text AS id,
                ARRAY(SELECT contact_group_id FROM token_contact_groups
                       WHERE token_id = t.id AND workspace_id = $1) AS group_ids
           FROM tokens t WHERE t.workspace_id = $1
         UNION ALL
         SELECT 'agent', a.id::text,
                ARRAY(SELECT contact_group_id FROM certops_agent_contact_groups
                       WHERE agent_id = a.id AND workspace_id = $1)
           FROM certops_agents a
          WHERE a.workspace_id = $1 AND a.status <> 'retired'
            AND a.downtime_alerts_enabled
       )
       SELECT COUNT(*) FILTER (WHERE kind = 'asset')::int AS assets,
              COUNT(*) FILTER (WHERE kind = 'agent')::int AS agents
         FROM assigned
        WHERE ($2 = ANY(group_ids) OR ($3 AND NOT group_ids && $4::text[]))
          AND NOT group_ids && $5::text[]`,
      [workspaceId, id, id === defaultId, groupIds, working],
    );
    items.push({
      id,
      name: String(group.name || id),
      is_default: id === defaultId,
      assets: counts.rows[0].assets,
      agents: counts.rows[0].agents,
    });
  }
  return {
    groups: items,
    default_group:
      defaultGroup && !after.has(defaultId)
        ? { id: defaultId, name: String(defaultGroup.name || defaultId) }
        : null,
  };
}

module.exports = { contactGroupRemovalImpact };
