import groupReach from "../../../../packages/recipient-verification/groupReach.js";
import { raiseOperationalNotification } from "./opNotifications.js";
import { normalizeAssignedGroupIds } from "./contactGroups.js";

export const CONTACT_GROUP_WARNING_TYPE = "contact_group_unreachable";

const REASON_TEXT = {
  no_recipient: "has no contact or webhook that can receive alerts.",
  whatsapp_unavailable:
    "has no usable destination for this alert. Check the WhatsApp sender and message template.",
  recipients_not_confirmed:
    "has only contacts who have not confirmed their address or who declined alerts.",
};

/**
 * Agents and certificate distributions that send alerts. Same shape as the asset
 * rows, so that a warning also covers a group that only these use.
 */
export async function loadOtherAlertSources(client) {
  const { rows } = await client.query(
    `SELECT ws.workspace_id, ws.contact_groups, ws.default_contact_group_id,
            ws.webhook_urls, ws.email_alerts_enabled AS ws_email_alerts_enabled,
            source.assigned_ids, source.alert_kind
       FROM (
         SELECT a.workspace_id,
                CASE WHEN a.downtime_alerts_enabled THEN 'agent' ELSE 'discovery' END AS alert_kind,
                ARRAY(SELECT g.contact_group_id
                        FROM certops_agent_contact_groups g
                       WHERE g.agent_id = a.id
                         AND g.workspace_id = a.workspace_id) AS assigned_ids
           FROM certops_agents a
          WHERE a.status <> 'retired' AND (a.downtime_alerts_enabled OR EXISTS (
                SELECT 1 FROM certops_agent_contact_groups g
                 WHERE g.agent_id = a.id AND g.workspace_id = a.workspace_id))
         UNION
         SELECT p.workspace_id, 'distribution' AS alert_kind,
                ARRAY(SELECT jsonb_array_elements_text(
                               p.policy->'alerts'->'contactGroupIds'))
           FROM certops_distribution_policies p
           JOIN certops_distribution_groups d
             ON d.id = p.group_id AND d.workspace_id = p.workspace_id
          WHERE d.state = 'active' AND p.policy->'alerts'->'enabled' = 'true'
       ) source
       JOIN workspace_settings ws ON ws.workspace_id = source.workspace_id`,
  );
  return rows;
}

// A phone can receive expiry alerts with the matching template, but never
// agent health alerts. Keep these decisions separate within a workspace.
export function routingKey(row) {
  return `${row.workspace_id}:${row.alert_kind || groupReach.expiryTemplate(row.expiration)}`;
}

export async function loadUnreachableGroups(client, rows) {
  const workspaces = new Map();
  for (const row of rows) {
    if (!row.workspace_id) continue;
    const key = routingKey(row);
    if (!workspaces.has(key)) {
      workspaces.set(key, { row, groupIds: new Set() });
    }
    const { groupIds } = workspaces.get(key);
    normalizeAssignedGroupIds(row.assigned_ids).forEach((id) =>
      groupIds.add(id),
    );
    if (row.default_contact_group_id) {
      groupIds.add(String(row.default_contact_group_id));
    }
  }
  const unreachable = new Map();
  for (const [key, { row, groupIds }] of workspaces) {
    unreachable.set(
      key,
      await groupReach.unreachableContactGroups(client, {
        workspaceId: row.workspace_id,
        whatsapp: row.alert_kind !== "agent",
        whatsappTemplate: row.alert_kind ? null : groupReach.expiryTemplate(row.expiration),
        contactGroups: row.contact_groups,
        webhookUrls: row.webhook_urls,
        groupIds: [...groupIds],
        email: row.ws_email_alerts_enabled !== false,
      }),
    );
  }
  return unreachable;
}

/**
 * One open warning per group that cannot alert anybody, closed as soon as the
 * group is repaired, removed or no longer used.
 */
export async function syncContactGroupWarnings(client, rows, unreachable) {
  const settings = new Map(
    rows
      .filter((row) => row.workspace_id)
      .map((row) => [routingKey(row), row]),
  );
  const open = new Set();
  for (const [key, groups] of unreachable) {
    const row = settings.get(key);
    const workspaceId = row.workspace_id;
    const groupOf = (id) =>
      (row.contact_groups || []).find((group) => String(group?.id) === id);
    const nameOf = (id) => String(groupOf(id)?.name || id);
    // A default that no longer exists is no default.
    const savedDefault = String(row.default_contact_group_id || "");
    const defaultId = groupOf(savedDefault) ? savedDefault : "";
    for (const [groupId, reason] of groups) {
      // Email alerts are off because somebody chose it: nothing to repair.
      if (reason === "email_disabled") continue;
      const dedupeKey = `${CONTACT_GROUP_WARNING_TYPE}:${groupId}`;
      const warningKey = `${workspaceId} ${dedupeKey}`;
      if (open.has(warningKey)) continue;
      open.add(warningKey);
      // First in the message: the notification list shows two lines.
      let effect = "The workspace has no working fallback for these alerts.";
      if (defaultId && !groups.has(defaultId)) {
        effect = `Alerts go to the default contact group, ${nameOf(defaultId)}.`;
      } else if (!defaultId) {
        effect = "Nobody is alerted: the workspace has no default contact group.";
      } else if (groupId !== defaultId) {
        effect =
          "Nobody is alerted: the default contact group cannot receive alerts either.";
      }
      const reasonText = row.alert_kind === "agent" && reason === "whatsapp_unavailable"
        ? "needs email or a webhook for agent alerts. Agents cannot use WhatsApp."
        : REASON_TEXT[reason];
      await raiseOperationalNotification(client, {
        workspaceId,
        category: "delivery",
        type: CONTACT_GROUP_WARNING_TYPE,
        severity: "warning",
        dedupeKey,
        title: `Contact group cannot receive alerts: ${nameOf(groupId)}`,
        message: `${effect} ${nameOf(groupId)} ${reasonText} Assets and agents with another working group use that group.`,
        metadata: { contact_group_id: groupId, reason },
      });
    }
  }
  await client.query(
    `UPDATE operational_notifications
        SET resolved_at = NOW(), updated_at = NOW()
      WHERE type = $1 AND resolved_at IS NULL
        AND NOT (workspace_id::text || ' ' || dedupe_key = ANY($2::text[]))`,
    [CONTACT_GROUP_WARNING_TYPE, [...open]],
  );
}

/**
 * Sends a blocked alert to the default group, once, when nobody received it.
 * The mark in the metadata keeps a delivery problem of the default group on the
 * normal retries: without it, every discovery run would start them again.
 */
export async function retryBlockedAlertWithDefaultGroup(
  client,
  alertId,
  channels,
) {
  const { rowCount } = await client.query(
    `UPDATE alert_queue aq
        SET status = 'pending', channels = $2, error_message = NULL,
            attempts = 0, attempts_email = 0, attempts_webhooks = 0,
            attempts_whatsapp = 0, next_attempt_at = NOW(), updated_at = NOW(),
            metadata = COALESCE(aq.metadata, '{}'::jsonb)
                       || '{"default_group_retry": true}'::jsonb
      WHERE aq.id = $1 AND aq.status = 'blocked'
        AND aq.delivery_claim_id IS NULL
        AND NOT COALESCE(aq.metadata, '{}'::jsonb) ? 'default_group_retry'
        AND COALESCE(aq.error_message, '') NOT ILIKE '%PLAN_LIMIT%'
        AND NOT jsonb_path_exists(aq.channels, '$.** ? (@ == "sent")')
        AND NOT EXISTS (
          SELECT 1 FROM alert_delivery_log d
           WHERE d.alert_queue_id = aq.id AND d.status = 'success'
        )`,
    [alertId, JSON.stringify(channels)],
  );
  return rowCount > 0;
}
