"use strict";

const { computeDaysLeft, getWebhookNames } = require("../alert-eligibility");
const { canDeliverToRecipient, normalizeDestination } = require("./index");

const TEMPORARY_VERIFICATION_CODE = "RECIPIENT_VERIFICATION_UNAVAILABLE";

/**
 * Whether this deployment can send WhatsApp messages at all: Twilio settings in
 * the environment or in System Settings. Mirrors sendWhatsApp in the worker,
 * which does not contact Twilio in tests and in dry-run mode.
 */
async function whatsAppConfigured(client, env = process.env, template = null) {
  if (env.NODE_ENV === "test" || env.WHATSAPP_DRY_RUN === "true") return true;
  const envAuth = Boolean(env.TWILIO_ACCOUNT_SID && env.TWILIO_AUTH_TOKEN);
  const hasTemplate = !template ||
    Boolean(env[`TWILIO_WHATSAPP_ALERT_CONTENT_SID_${template.toUpperCase()}`]?.trim());
  if (envAuth && env.TWILIO_WHATSAPP_FROM && hasTemplate) return true;
  // A deployment without System Settings only uses the environment. Checked
  // first, because a failed query would abort the caller's transaction.
  const table = await client.query(
    "SELECT to_regclass('system_settings') IS NOT NULL AS present",
  );
  if (table.rows[0]?.present !== true) return false;
  const { rows } = await client.query(
    `SELECT COALESCE(twilio_account_sid, '') <> ''
              AND COALESCE(twilio_auth_token_encrypted, '') <> '' AS auth,
            COALESCE(twilio_whatsapp_from, '') <> '' AS sender,
            COALESCE(TRIM(twilio_whatsapp_alert_content_sid_expires), '') <> '' AS expires,
            COALESCE(TRIM(twilio_whatsapp_alert_content_sid_expired), '') <> '' AS expired
       FROM system_settings WHERE id = 1`,
  );
  return (
    (envAuth || rows[0]?.auth === true) &&
    (Boolean(env.TWILIO_WHATSAPP_FROM) || rows[0]?.sender === true) &&
    (hasTemplate || rows[0]?.[template] === true)
  );
}

// Match the template selected at delivery, including the day of expiry.
function expiryTemplate(expiration, referenceDate) {
  const days = computeDaysLeft(expiration, referenceDate);
  return typeof days === "number" && days <= 0 ? "expired" : "expires";
}

/**
 * Contact groups that cannot alert anybody now, as a Map of group id to reason:
 * - no_recipient: no contact with an address and no webhook of the workspace
 * - whatsapp_unavailable: only WhatsApp contacts, and WhatsApp cannot be used
 * - email_disabled: only email contacts, and the workspace switched email off
 * - recipients_not_confirmed: recipient verification refuses every contact
 *
 * A failure that can pass, such as a verification check that does not answer,
 * is no reason: normal retries handle it.
 *
 * Pass email: false when the workspace switched email alerts off, and
 * whatsapp: false for alert kinds that are never sent over WhatsApp.
 */
async function unreachableContactGroups(
  client,
  {
    workspaceId,
    contactGroups,
    webhookUrls,
    groupIds,
    email: emailUsable = true,
    whatsapp = true,
    whatsappTemplate = null,
  },
) {
  const wanted = Array.isArray(groupIds) ? new Set(groupIds.map(String)) : null;
  const webhookNames = new Set(
    (Array.isArray(webhookUrls) ? webhookUrls : [])
      .map((webhook) => String(webhook?.name || "").trim())
      .filter(Boolean),
  );
  const candidates = (Array.isArray(contactGroups) ? contactGroups : []).filter(
    (group) =>
      group?.id != null &&
      (!wanted || wanted.has(String(group.id))) &&
      !getWebhookNames(group).some((name) => webhookNames.has(name)),
  );
  const unreachable = new Map();
  if (candidates.length === 0) return unreachable;

  const listed = (ids) =>
    (Array.isArray(ids) ? ids : []).map((id) => String(id).toLowerCase());
  const contactIds = [
    ...new Set(
      candidates.flatMap((group) => [
        ...listed(group.email_contact_ids),
        ...listed(group.whatsapp_contact_ids),
      ]),
    ),
  ];
  const contacts = new Map();
  if (contactIds.length > 0) {
    const { rows } = await client.query(
      `SELECT id::text AS id, details->>'email' AS email, phone_e164 AS whatsapp
         FROM workspace_contacts
        WHERE workspace_id = $1 AND id::text = ANY($2::text[])`,
      [workspaceId, contactIds],
    );
    for (const row of rows) contacts.set(row.id, row);
  }

  const decisions = new Map();
  const canReceive = async (contactId, channel) => {
    const destination = contacts.get(contactId)[channel];
    const key = `${channel}:${contactId}`;
    if (!decisions.has(key)) {
      const decision = await canDeliverToRecipient({
        client,
        workspaceId,
        contactId,
        channel,
        destination,
      });
      decisions.set(
        key,
        decision.allowed || decision.code === TEMPORARY_VERIFICATION_CODE,
      );
    }
    return decisions.get(key);
  };
  const withAddress = (ids, channel) =>
    listed(ids).filter(
      (id) =>
        contacts.has(id) &&
        normalizeDestination(channel, contacts.get(id)[channel]).ok,
    );

  let whatsappUsable = null;
  for (const group of candidates) {
    const emails = withAddress(group.email_contact_ids, "email");
    const phones = withAddress(group.whatsapp_contact_ids, "whatsapp");
    if (phones.length > 0 && whatsappUsable === null) {
      whatsappUsable = whatsapp && (await whatsAppConfigured(client, process.env, whatsappTemplate));
    }
    const destinations = [
      ...(emailUsable ? emails.map((id) => [id, "email"]) : []),
      ...(whatsappUsable ? phones.map((id) => [id, "whatsapp"]) : []),
    ];
    let reachable = false;
    for (const [id, channel] of destinations) {
      if (await canReceive(id, channel)) {
        reachable = true;
        break;
      }
    }
    if (reachable) continue;
    let reason = "no_recipient";
    if (destinations.length > 0) reason = "recipients_not_confirmed";
    else if (whatsapp && phones.length > 0) reason = "whatsapp_unavailable";
    else if (emails.length > 0) reason = "email_disabled";
    else if (phones.length > 0) reason = "whatsapp_unavailable";
    unreachable.set(String(group.id), reason);
  }
  return unreachable;
}

/**
 * Same, for the groups that one asset can use: its own and the workspace
 * default. An asset without groups always uses the default, so nothing to check.
 */
async function unreachableGroupsForAsset(
  client,
  { workspaceId, settings, assignedIds, whatsapp, whatsappTemplate },
) {
  if (!Array.isArray(assignedIds) || assignedIds.length === 0) return new Map();
  return unreachableContactGroups(client, {
    workspaceId,
    contactGroups: settings?.contact_groups,
    webhookUrls: settings?.webhook_urls,
    groupIds: [...assignedIds, settings?.default_contact_group_id],
    email: settings?.email_alerts_enabled !== false,
    whatsapp,
    whatsappTemplate,
  });
}

module.exports = {
  expiryTemplate,
  unreachableContactGroups,
  unreachableGroupsForAsset,
  whatsAppConfigured,
};
