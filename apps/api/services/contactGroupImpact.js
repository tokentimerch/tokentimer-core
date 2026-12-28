"use strict";

const {
  unreachableContactGroups,
} = require("../../../packages/recipient-verification/groupReach");
const { planAllowsWebhooks } = require("./planLimits");
const { RETIRED_CERT_LIFECYCLE_STATUSES } = require("@tokentimer/alert-eligibility");

/**
 * Contact groups that a removal leaves without anybody to alert, with the
 * assets, agents and certificate distributions that have no other working
 * group. Read-only: the caller
 * shows it before a contact or a webhook is deleted.
 */
async function contactGroupRemovalImpact(
  queryable,
  { workspaceId, contactId = null, webhookName = null },
) {
  const { rows } = await queryable.query(
    `SELECT ws.contact_groups, ws.default_contact_group_id, ws.webhook_urls,
            ws.email_alerts_enabled, w.plan
       FROM workspace_settings ws
       JOIN workspaces w ON w.id = ws.workspace_id
      WHERE ws.workspace_id = $1`,
    [workspaceId],
  );
  const settings = rows[0] || {};
  const list = (value) => (Array.isArray(value) ? value : []);
  const groups = list(settings.contact_groups).filter((g) => g?.id != null);
  const webhooks = planAllowsWebhooks(settings.plan) ? list(settings.webhook_urls) : [];
  const without = (ids) =>
    list(ids).filter(
      (id) => String(id).toLowerCase() !== String(contactId).toLowerCase(),
    );
  const check = (contactGroups, webhookUrls, whatsapp = true) =>
    unreachableContactGroups(queryable, {
      workspaceId,
      contactGroups,
      webhookUrls,
      whatsapp,
      email: settings.email_alerts_enabled !== false,
    });

  const remainingGroups = contactId
    ? groups.map((group) => ({
        ...group,
        email_contact_ids: without(group.email_contact_ids),
        whatsapp_contact_ids: without(group.whatsapp_contact_ids),
      }))
    : groups;
  const remainingWebhooks = webhookName
    ? webhooks.filter((webhook) => String(webhook?.name || "").trim() !== webhookName)
    : webhooks;
  const before = await check(groups, webhooks);
  const after = await check(remainingGroups, remainingWebhooks);
  const phones = groups.some((group) => list(group.whatsapp_contact_ids).length > 0);
  const agentBefore = phones ? await check(groups, webhooks, false) : before;
  const agentAfter = phones ? await check(remainingGroups, remainingWebhooks, false) : after;

  const defaultId = String(settings.default_contact_group_id || "");
  const defaultGroup = groups.find((group) => String(group.id) === defaultId);
  const groupIds = groups.map((group) => String(group.id));
  const workingNow = groupIds.filter((id) => !before.has(id));
  const working = groupIds.filter((id) => !after.has(id));
  const agentNow = groupIds.filter((id) => !agentBefore.has(id));
  const agentWorking = groupIds.filter((id) => !agentAfter.has(id));
  const lost = groups.filter((group) => {
    const id = String(group.id);
    return (after.has(id) && !before.has(id)) ||
      (agentAfter.has(id) && !agentBefore.has(id));
  });

  const items = [];
  for (const group of lost) {
    const id = String(group.id);
    // The default group also serves everything without a working group.
    const counts = await queryable.query(
      `WITH assigned AS (
         SELECT 'asset' AS kind, t.id::text AS id,
                ARRAY(SELECT contact_group_id FROM token_contact_groups
                       WHERE token_id = t.id AND workspace_id = $1) AS group_ids
           FROM tokens t WHERE t.workspace_id = $1 AND t.expiration IS NOT NULL
            AND (t.source_dimensions->>'kvDeadline') IS DISTINCT FROM 'needed'
            AND NOT (COALESCE(t.cert_lifecycle_status, '') = ANY($8::text[]))
         UNION ALL
         SELECT CASE WHEN a.downtime_alerts_enabled THEN 'agent' ELSE 'discovery' END, a.id::text,
                ARRAY(SELECT contact_group_id FROM certops_agent_contact_groups
                       WHERE agent_id = a.id AND workspace_id = $1)
           FROM certops_agents a
          WHERE a.workspace_id = $1 AND a.status <> 'retired'
            AND (a.downtime_alerts_enabled OR EXISTS (
                 SELECT 1 FROM certops_agent_contact_groups g
                  WHERE g.agent_id = a.id AND g.workspace_id = a.workspace_id))
         UNION ALL
         SELECT 'distribution', d.id::text,
                ARRAY(SELECT jsonb_array_elements_text(
                               p.policy->'alerts'->'contactGroupIds'))
           FROM certops_distribution_policies p
           JOIN certops_distribution_groups d
             ON d.id = p.group_id AND d.workspace_id = p.workspace_id
          WHERE p.workspace_id = $1 AND d.state = 'active'
            AND p.policy->'alerts'->'enabled' = 'true'
       ), reach AS (
         SELECT *, CASE WHEN kind = 'agent' THEN $6::text[] ELSE $4::text[] END AS usable_before,
                   CASE WHEN kind = 'agent' THEN $7::text[] ELSE $5::text[] END AS usable_after
           FROM assigned
       )
       SELECT COUNT(*) FILTER (WHERE kind = 'asset')::int AS assets,
              COUNT(*) FILTER (WHERE kind IN ('agent', 'discovery'))::int AS agents,
              COUNT(*) FILTER (WHERE kind = 'distribution')::int AS distributions
         FROM reach
        WHERE $2 = ANY(usable_before) AND NOT ($2 = ANY(usable_after))
          AND ($2 = ANY(group_ids) OR ($3 AND NOT group_ids && usable_before))
          AND NOT group_ids && usable_after`,
      [workspaceId, id, id === defaultId, workingNow, working, agentNow, agentWorking,
        RETIRED_CERT_LIFECYCLE_STATUSES],
    );
    // Losing only the agent route matters only when an agent depends on it.
    if (!after.has(id) && counts.rows[0].agents === 0) continue;
    items.push({
      id,
      name: String(group.name || id),
      is_default: id === defaultId,
      assets: counts.rows[0].assets,
      agents: counts.rows[0].agents,
      distributions: counts.rows[0].distributions,
    });
  }
  return {
    groups: items,
    default_group:
      defaultGroup && !after.has(defaultId) &&
        (!items.some((item) => item.agents > 0) || !agentAfter.has(defaultId))
        ? { id: defaultId, name: String(defaultGroup.name || defaultId) }
        : null,
  };
}

module.exports = { contactGroupRemovalImpact };
