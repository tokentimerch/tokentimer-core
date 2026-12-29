import { OUTBOUND_POLICY_DENIED } from "@tokentimer/config/network";
import { pool, withClient } from "./db.js";
import { isNodeEntrypoint } from "./is-node-entrypoint.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import {
  cDelivery,
  cRetry,
  hLatency,
  gDeliveryLastSuccessUnix,
  gCooldownInEffect,
  gRunnerUp,
  gQueueDueNow,
  gQueueDepth,
  pushMetrics,
  gMonthlyChannelUsage,
} from "./metrics.js";
import {
  sendEmailNotification,
  generateEmailTemplate,
  escapeHtml,
} from "./notify/email.js";
import { sendWhatsApp } from "./notify/whatsapp.js";
import { postJson, formatPayload } from "./notify/webhooks.js";
import { deliverPagerDutyExpiration, reconcilePagerDutyIncidents } from "./pagerduty-incidents.js";
import { uniqueWebhookDestinations, webhookDestinationId } from "./shared/webhookDestinations.js";
import alertEligibility from "@tokentimer/alert-eligibility";
import { webhookDeliveryEvidence } from "./shared/deliveryEvidence.js";
import { deliveryWindowAdmission, deliveryWindowDeferralMs } from "./shared/deliveryWindow.js";
import crypto from "node:crypto";
import { failureMetadata } from "./failure-metadata.js";
import { logger, runWorkerJob } from "./logger.js";
import emailAddress from "../../../packages/email-address/index.js";
import groupReach from "../../../packages/recipient-verification/groupReach.js";
import { computeDaysLeft } from "./shared/thresholds.js";
import { rotationDeadlineLabel } from "./shared/rotationDeadlineLabel.js";
import { sanitizeWhatsAppTemplateVars } from "./shared/whatsappTemplateVars.js";
import {
  resolveContactGroupsForAsset,
  canonicalLegacyContactGroupId,
  defaultGroupTookOver,
  getWebhookNames,
  unionGroupsForThresholdWindow,
  unionContactIds,
  deliveryChannelsFromEligibleGroups,
  channelsForDeliveryAttempt,
  whatsAppAllowedForAlertKey,
} from "./shared/contactGroups.js";
import {
  parseCertRenewalFailedJobId,
  shouldDiscardRetiredCertificateAlert,
  loadRenewalAlertCertificate,
} from "./shared/retiredCertificateAlerts.js";
import {
  detectWebhookProviderKind,
  resolveWebhookProviderKind,
} from "./shared/webhookProviderKind.js";
import {
  raiseOperationalNotification,
  resolveOperationalNotification,
  sendOperationalIncidentEmail,
  retryPendingOperationalIncidentEmails,
  reconcileStaleDeliveryIncidents,
} from "./shared/opNotifications.js";
import {
  recheckDestination,
  describeEnforcement,
  verificationMode,
  queueDeliveryOutcome,
  selectDeliverableDestinations,
  mergeDeliveryAttempt,
  webhookRetryGenerationFromStored,
  webhookPermanentHashes,
  DELIVERY_CLAIM_EXCLUSION_SQL,
} from "./shared/recipientDeliveryGate.js";

import { notificationDeliveryState } from "./shared/notificationDeliveryState.js";
import {isDistributionAlert,loadDistributionAlertContext,buildDistributionEmailContent,
  buildDistributionWebhookPayload,distributionWhatsAppVariables} from "./shared/distributionAlerts.js";
import { deliverDistributionPagerDutyTrigger, reconcileDistributionPagerDuty } from "./shared/distributionPagerDuty.js";

const OPERATIONAL_EMAIL_SWEEP_INTERVAL_MS = 15 * 60 * 1000;
let lastOperationalEmailSweepAt = 0;
const DELIVERY_INCIDENT_RECONCILE_INTERVAL_MS = 5 * 60 * 1000;
let lastDeliveryIncidentReconcileAt = 0;

const { isValidEmail } = emailAddress;

export { detectWebhookProviderKind };

const SINGLE_SHOT_ALERT_PREFIXES = [
  "endpoint_health:",
  "cert_renewal_failed:",
  "agent_health:",
  "cert_distribution:",
];

function assignedIdsFromRow(value) {
  return Array.isArray(value) ? value : [];
}

function isSingleShotAlert(alert) {
  const key = String(alert?.alert_key || "");
  return SINGLE_SHOT_ALERT_PREFIXES.some((prefix) => key.startsWith(prefix));
}

function unionWebhookNames(groups) {
  const names = [];
  const seen = new Set();
  for (const group of Array.isArray(groups) ? groups : []) {
    for (const name of getWebhookNames(group)) {
      if (!name || seen.has(name)) continue;
      seen.add(name);
      names.push(name);
    }
  }
  return names;
}

function noContactsError(alert) {
  if (alert.token_id && !alert.workspace_id) return "asset_workspace_unavailable";
  return "NO_CONTACTS_DEFINED: No email, webhook, or WhatsApp contacts are configured in the selected contact group";
}

function contactGroupAuditFields(assignedIds, resolvedGroups, contactGroups) {
  const groups = Array.isArray(contactGroups) ? contactGroups : [];
  const replaced = defaultGroupTookOver({
    contactGroups,
    assignedIds,
    resolvedGroups,
  });
  const contactGroupId =
    (!replaced && canonicalLegacyContactGroupId(assignedIds)) ||
    (resolvedGroups[0] ? String(resolvedGroups[0].id) : null);
  const contactGroupName = contactGroupId
    ? groups.find((g) => String(g.id) === String(contactGroupId))?.name || null
    : null;
  return { contactGroupId, contactGroupName };
}

function safeJoinList(value) {
  if (!value) return null;
  if (Array.isArray(value)) return value.filter(Boolean).join(", ") || null;
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed.filter(Boolean).join(", ") || null;
  } catch (_err) {
    logger.debug("Parse failed", failureMetadata(_err));
  }
  return String(value);
}

class DeliveryOwnershipLostError extends Error {
  constructor(alertId) {
    super(`Lost delivery ownership for alert ${alertId}`);
    this.name = "DeliveryOwnershipLostError";
    this.alertId = alertId;
  }
}

// Owner-scoped lease heartbeat. Renew before every external side effect so a
// long recipient/webhook loop cannot outlive the claim marker: if another
// worker took over after expiry, this UPDATE matches 0 rows and the caller
// must abort further sends (terminal writes also no-op via claim_id).
async function assertStillOwnsDelivery(
  client,
  alertId,
  claimId,
  claimMarkerMs,
) {
  const recheck = await client.query(
    `UPDATE alert_queue
        SET next_attempt_at = NOW() + ($2 * INTERVAL '1 millisecond'),
            updated_at = NOW()
      WHERE id = $1
        AND delivery_claim_id = $3
        AND status IN ('pending', 'failed', 'partial')
    RETURNING id`,
    [alertId, claimMarkerMs, claimId],
  );
  if (recheck.rows.length === 0) {
    throw new DeliveryOwnershipLostError(alertId);
  }
}

function buildEmailContent(alert, resolvedDays) {
  const name = alert.name || "Token";
  const computed = computeDaysLeft(alert.expiration);
  const days = Number.isFinite(resolvedDays)
    ? resolvedDays
    : Number.isFinite(computed)
      ? computed
      : alert.threshold_days;
  const expires = alert.expiration
    ? new Date(alert.expiration).toISOString().slice(0, 10)
    : null;

  // Handle expired tokens (negative days) with appropriate messaging
  const isExpired = days <= 0;
  const daysText = isExpired ? Math.abs(days) : days;
  const rotationSource = alert.rotation_date_source;
  const deadlineLabel = rotationSource ? rotationDeadlineLabel(rotationSource) : "Expiration date";
  const timePhrase = rotationSource ? (isExpired ? "was due for rotation" : "is due for rotation") : (isExpired ? "expired" : "expiring");
  const subject = `${name} ${timePhrase} ${isExpired ? `${daysText} day(s) ago` : `in ${daysText} day(s)`}`;

  const lines = [];
  if (rotationSource) {
    lines.push(subject + ".");
  } else if (isExpired) {
    lines.push(`${name} expired ${daysText} day(s) ago.`);
  } else {
    lines.push(`${name} is scheduled to expire in ${daysText} day(s).`);
  }
  if (expires) lines.push(`${deadlineLabel}: ${expires}`);
  lines.push("");

  const fields = [
    ["Name", alert.name],
    ["Type", alert.type],
    ["Category", alert.category],
    ["Domains", safeJoinList(alert.domains)],
    ["Location", alert.location],
    ["Used By", alert.used_by],
    ["Issuer", alert.issuer],
    ["Serial Number", alert.serial_number],
    ["Subject", alert.subject],
    ["Key Size", alert.key_size],
    ["Algorithm", alert.algorithm],
    ["License Type", alert.license_type],
    ["Vendor", alert.vendor],
    ["Cost", alert.cost != null ? String(alert.cost) : null],
    ["Renewal URL", alert.renewal_url],
    [
      "Renewal Date",
      alert.renewal_date
        ? new Date(alert.renewal_date).toISOString().slice(0, 10)
        : null,
    ],
    ["Contacts", safeJoinList(alert.contacts)],
    ["Description", alert.description],
    ["Notes", alert.notes],
  ];

  lines.push("Details:");
  for (const [label, value] of fields) {
    if (value !== undefined && value !== null && String(value).trim() !== "") {
      lines.push(`- ${label}: ${value}`);
    }
  }

  const text = lines.join("\n");

  // Build HTML content for template
  const htmlContentLines = [];
  if (rotationSource) {
    htmlContentLines.push(`<p><strong>${name}</strong> ${timePhrase} <strong>${daysText}</strong> day(s) ${isExpired ? "ago" : "from now"}.</p>`);
  } else if (isExpired) {
    htmlContentLines.push(
      `<p><strong>${name}</strong> expired <strong>${daysText}</strong> day(s) ago.</p>`,
    );
  } else {
    htmlContentLines.push(
      `<p><strong>${name}</strong> is scheduled to expire in <strong>${daysText}</strong> day(s).</p>`,
    );
  }
  if (expires)
    htmlContentLines.push(
      `<p><strong>${deadlineLabel}:</strong> ${expires}</p>`,
    );
  htmlContentLines.push(
    '<h3 style="color: #1a202c; font-size: 18px; font-weight: 600; margin: 20px 0 10px;">Details</h3>',
  );
  htmlContentLines.push(
    '<ul style="color: #4a5568; line-height: 1.8; padding-left: 20px; margin: 0;">',
  );
  for (const [label, value] of fields) {
    if (value !== undefined && value !== null && String(value).trim() !== "") {
      if (label === "Renewal URL") {
        htmlContentLines.push(
          `<li><strong>${label}:</strong> <a href="${String(value)}" style="color: #2B6CB0; text-decoration: none;">${String(value)}</a></li>`,
        );
      } else {
        htmlContentLines.push(
          `<li><strong>${label}:</strong> ${String(value)}</li>`,
        );
      }
    }
  }
  htmlContentLines.push("</ul>");
  const htmlContent = htmlContentLines.join("");

  // Use the email template generator to wrap content in proper template
  const { html, text: templateText } = generateEmailTemplate({
    title: subject,
    content: htmlContent,
    plainTextContent: text,
  });

  return { subject, text: templateText, html };
}

// Read only the failure code and the retry decision saved when this alert
// was queued. Do not send job payloads or internal errors to recipients.
const RENEWAL_DELIVERY_JOB_SQL = `SELECT j.id, j.error_code,
  queued.metadata->>'retryStage' AS retry_stage,
  queued.metadata->>'retryBlockReason' AS retry_block_reason
  FROM certificate_jobs j LEFT JOIN LATERAL (
  SELECT l.metadata FROM certificate_job_log l
    WHERE l.workspace_id = j.workspace_id AND l.job_id = j.id
      AND l.event_type = 'job.progress' AND l.message = 'Renewal alert queued'
      AND l.created_by_user_id IS NULL AND l.created_by_api_token_id IS NULL
      AND l.metadata->>'renewalAlert' = 'queued'
    ORDER BY l.created_at DESC LIMIT 1
  ) queued ON TRUE WHERE j.id = $1 AND j.workspace_id = $2`;

function renewalRetryAdvice(job) {
  if (job?.retry_block_reason === "ca_capacity") {
    return "The next automatic retry is waiting for capacity at its certificate authority. Check in-flight jobs before intervening.";
  }
  if (job?.retry_block_reason === "agent_offline") {
    return "The next automatic retry is queued, but its assigned agent is offline or retired. Check the agent and the job status before intervening.";
  }
  if (job?.retry_stage === "eligible") {
    return "An automatic retry is eligible after one hour. Check the job log and current status before intervening.";
  }
  if (job?.retry_stage === "exhausted") {
    return "The last automatic retry failed. Review the job log and resolve the cause before starting a new renewal.";
  }
  return "";
}

function buildCertRenewalFailedEmailContent(alert, job) {
  const guidance = renewalRetryAdvice(job) || "Review the job log and check for issuance before retrying.";
  const name = alert.name || `Certificate #${alert.token_id}`;
  const jobId =
    (job && job.id) || String(alert.alert_key || "").split(":")[1] || "unknown";
  const errorCode = (job && job.error_code) || "unknown";
  const frontendUrl = process.env.APP_URL || "http://localhost:5173";
  const subject = `\u26A0\uFE0F Certificate renewal failed: ${name}`;

  // Zero-custody: only job id, error code and certificate/token name.
  const textLines = [
    `Certificate renewal failed: ${name}`,
    "",
    `Certificate: ${name}`,
    `Renewal job: ${jobId}`,
    `Error code: ${errorCode}`,
    "",
    guidance,
    "",
    `View your dashboard: ${frontendUrl}`,
  ];
  const text = textLines.join("\n");

  const htmlContent = `
    <div style="background: #FFF5F5; border: 1px solid #FEB2B2; border-radius: 8px; padding: 16px 20px; margin: 16px 0;">
      <span style="font-size: 18px; font-weight: 700; color: #e53e3e;">Renewal failed</span>
      <br/>
      <span style="font-size: 14px; color: #4A5568;">${guidance}</span>
    </div>
    <ul style="color: #4a5568; line-height: 1.8; padding-left: 20px; margin: 0;">
      <li><strong>Certificate:</strong> ${name}</li>
      <li><strong>Renewal job:</strong> ${jobId}</li>
      <li><strong>Error code:</strong> ${errorCode}</li>
    </ul>`;

  const { html, text: templateText } = generateEmailTemplate({
    title: subject,
    content: htmlContent,
    buttonText: "View Dashboard",
    buttonUrl: frontendUrl,
    plainTextContent: text,
  });

  return { subject, text: templateText, html };
}

function getCertRenewalFailedContext(alert, job) {
  const name = alert?.name || `Certificate #${alert?.token_id}`;
  const jobId =
    (job && job.id) || String(alert?.alert_key || "").split(":")[1] || "unknown";
  const errorCode = (job && (job.error_code || job.errorCode)) || "unknown";
  return {
    name,
    jobId,
    errorCode,
    title: "Certificate Renewal Failed",
    description: [`The automated renewal job for ${name} reached a terminal failure.`, renewalRetryAdvice(job)].filter(Boolean).join(" "),
  };
}

function buildCertRenewalFailedWebhookPayload(
  kind,
  alert,
  { severity, title, routingKey, job } = {},
) {
  const context = getCertRenewalFailedContext(alert, job);
  const selectedSeverity = String(severity || "critical").toLowerCase();
  const selectedTitle = title || context.title;
  const certData = {
    type: "cert_renewal_failed",
    token_id: alert?.token_id,
    name: context.name,
    job_id: context.jobId,
    error_code: context.errorCode,
    ...(renewalRetryAdvice(job) ? { guidance: renewalRetryAdvice(job) } : {}),
  };

  if (kind === "slack") {
    return {
      text: `${escapeSlackMrkdwn(selectedTitle)}: ${escapeSlackMrkdwn(context.name)} (job ${escapeSlackMrkdwn(context.jobId)})`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `\u26A0\uFE0F ${neutralizeMentions(selectedTitle)}`,
            emoji: true,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: escapeSlackMrkdwn(context.description),
          },
        },
        {
          type: "section",
          fields: [
            {
              type: "mrkdwn",
              text: `*Certificate:*\n${escapeSlackMrkdwn(context.name)}`,
            },
            {
              type: "mrkdwn",
              text: `*Job:*\n${escapeSlackMrkdwn(context.jobId)}`,
            },
            {
              type: "mrkdwn",
              text: `*Error code:*\n${escapeSlackMrkdwn(context.errorCode)}`,
            },
            {
              type: "mrkdwn",
              text: `*Severity:*\n${selectedSeverity.toUpperCase()}`,
            },
          ],
        },
        {
          type: "actions",
          elements: [
            {
              type: "button",
              text: {
                type: "plain_text",
                text: "View in TokenTimer",
                emoji: true,
              },
              url: `${process.env.APP_URL || "http://localhost:5173"}/dashboard`,
              style: "danger",
            },
          ],
        },
      ],
    };
  }

  if (kind === "discord") {
    return {
      content: `\u26A0\uFE0F **${escapeMarkdown(selectedTitle)}**`,
      allowed_mentions: { parse: [] },
      embeds: [
        {
          title: escapeMarkdown(context.name),
          description: escapeMarkdown(context.description),
          color: 15158332,
          fields: [
            { name: "Job", value: escapeMarkdown(context.jobId), inline: true },
            {
              name: "Error code",
              value: escapeMarkdown(context.errorCode),
              inline: true,
            },
          ],
          timestamp: new Date().toISOString(),
        },
      ],
    };
  }

  if (kind === "teams") {
    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          contentUrl: null,
          content: {
            type: "AdaptiveCard",
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            version: "1.4",
            body: [
              {
                type: "TextBlock",
                text: `\u26A0\uFE0F ${escapeMarkdown(selectedTitle)}`,
                weight: "Bolder",
                size: "Large",
                wrap: true,
              },
              {
                type: "TextBlock",
                text: escapeMarkdown(context.description),
                wrap: true,
                spacing: "Small",
              },
              {
                type: "FactSet",
                facts: [
                  { title: "Certificate", value: escapeMarkdown(context.name) },
                  { title: "Job", value: escapeMarkdown(context.jobId) },
                  { title: "Error code", value: escapeMarkdown(context.errorCode) },
                ],
                spacing: "Medium",
              },
            ],
          },
        },
      ],
    };
  }

  if (kind === "pagerduty") {
    return {
      routing_key: routingKey,
      event_action: "trigger",
      payload: {
        summary: `${selectedTitle}: ${context.name}`,
        source: "TokenTimer",
        severity: selectedSeverity,
        timestamp: new Date().toISOString(),
        custom_details: certData,
      },
    };
  }

  return {
    text: `${selectedTitle}: ${context.name} (job ${context.jobId})`,
    content: `${selectedTitle}: ${context.name} (job ${context.jobId})`,
    message: context.description,
    severity: selectedSeverity,
    title: selectedTitle,
    timestamp: new Date().toISOString(),
    type: "cert_renewal_failed",
    certificate: certData,
  };
}

function buildEndpointHealthEmailContent(alert, token) {
  const name = token.name || "Endpoint";
  const location = token.location || token.name || "Unknown";
  const url = token.location || "";
  const parts = (alert.alert_key || "").split(":");
  const transition = parts[2] || "down";
  const isDown = transition === "down";
  const status = isDown ? "DOWN" : "RECOVERED";
  const statusColor = isDown ? "#e53e3e" : "#38a169";
  const statusBg = isDown ? "#FFF5F5" : "#F0FFF4";
  const statusBorder = isDown ? "#FEB2B2" : "#9AE6B4";
  const statusIcon = isDown ? "\u26A0\uFE0F" : "\u2705"; // warning / check mark
  const frontendUrl = process.env.APP_URL || "http://localhost:5173";
  const timestamp = new Date().toLocaleString("en-US", {
    weekday: "short",
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });

  const subject = isDown
    ? `${statusIcon} Endpoint Down: ${name}`
    : `${statusIcon} Endpoint Recovered: ${name}`;

  let showLinkedToken = false;
  if (name && name !== "Endpoint") {
    try {
      const hostname = url ? new URL(url).hostname : "";
      showLinkedToken = name !== hostname && name !== url && name !== location;
    } catch {
      showLinkedToken = name !== url && name !== location;
    }
  }

  // Plain text version
  const textLines = [
    `Endpoint ${status}: ${name}`,
    "",
    `Status: ${status}`,
    `URL: ${url || location}`,
    ...(showLinkedToken ? [`Linked Token: ${name}`] : []),
    `Detected at: ${timestamp}`,
    "",
    isDown
      ? "The endpoint is no longer responding or is returning an error. Please check the service."
      : "The endpoint is back online and responding normally.",
    "",
    `View your dashboard: ${frontendUrl}`,
  ];
  const text = textLines.join("\n");

  // HTML content
  const statusBadge = `
    <div style="background: ${statusBg}; border: 1px solid ${statusBorder}; border-radius: 8px; padding: 16px 20px; margin: 16px 0;">
      <table cellpadding="0" cellspacing="0" border="0" width="100%">
        <tr>
          <td style="vertical-align: middle; width: 40px;">
            <span style="font-size: 28px;">${statusIcon}</span>
          </td>
          <td style="vertical-align: middle; padding-left: 12px;">
            <span style="font-size: 20px; font-weight: 700; color: ${statusColor};">${status}</span>
            <br/>
            <span style="font-size: 14px; color: #4A5568;">${isDown ? "Endpoint is unreachable or returning errors" : "Endpoint is back online and healthy"}</span>
          </td>
        </tr>
      </table>
    </div>`;

  const detailsTable = `
    <table cellpadding="0" cellspacing="0" border="0" width="100%" style="margin: 20px 0; border-collapse: collapse;">
      <tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; width: 120px;">URL</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">
          ${url ? `<a href="${url}" style="color: #2B6CB0; text-decoration: none;">${url}</a>` : location}
        </td>
      </tr>
      ${
        showLinkedToken
          ? `<tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Linked Token</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${name}</td>
      </tr>`
          : ""
      }
      <tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Detected</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${timestamp}</td>
      </tr>
      ${
        token.type
          ? `
      <tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Type</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${token.type}</td>
      </tr>`
          : ""
      }
      ${
        token.issuer
          ? `
      <tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Issuer</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${token.issuer}</td>
      </tr>`
          : ""
      }
      ${
        token.expiration
          ? `
      <tr>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">SSL Expiry</td>
        <td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${new Date(token.expiration).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" })}</td>
      </tr>`
          : ""
      }
    </table>`;

  const tip = isDown
    ? `<p style="color: #718096; font-size: 13px; line-height: 1.6; margin-top: 16px;">
        You will receive a recovery notification once the endpoint is back online.
        No further alerts will be sent for this outage.
       </p>`
    : `<p style="color: #718096; font-size: 13px; line-height: 1.6; margin-top: 16px;">
        This endpoint was previously reported as down. It is now responding normally.
       </p>`;

  const htmlContent = `${statusBadge}${detailsTable}${tip}`;

  const { html, text: templateText } = generateEmailTemplate({
    title: `Endpoint ${status}: ${name}`,
    content: htmlContent,
    buttonText: "View Dashboard",
    buttonUrl: frontendUrl,
    plainTextContent: text,
  });

  return { subject, text: templateText, html };
}

function getEndpointHealthContext(alert, token = alert) {
  const parts = String(alert.alert_key || "").split(":");
  const transition = parts[2] || "down";
  const isDown = transition === "down";
  const status = isDown ? "DOWN" : "RECOVERED";
  const endpointName = token.name || "Endpoint";
  const location = token.location || token.name || "Unknown";
  const url = token.location || "";
  let showLinkedToken = false;
  if (endpointName && endpointName !== "Endpoint") {
    try {
      const hostname = url ? new URL(url).hostname : "";
      showLinkedToken =
        endpointName !== hostname &&
        endpointName !== url &&
        endpointName !== location;
    } catch {
      showLinkedToken = endpointName !== url && endpointName !== location;
    }
  }
  return {
    transition,
    isDown,
    status,
    severity: isDown ? "critical" : "info",
    statusIcon: isDown ? "\u26A0\uFE0F" : "\u2705",
    endpointName,
    location,
    url,
    showLinkedToken,
    title: isDown
      ? `Endpoint Down: ${endpointName}`
      : `Endpoint Recovered: ${endpointName}`,
    description: isDown
      ? "The endpoint is no longer responding or is returning an error. Please check the service."
      : "The endpoint is back online and responding normally.",
  };
}

function buildEndpointHealthWebhookPayload(
  kind,
  alert,
  { severity, title, routingKey } = {},
) {
  const context = getEndpointHealthContext(alert, alert);
  const selectedSeverity = String(severity || context.severity).toLowerCase();
  const selectedTitle = title || context.title;
  const endpointData = {
    type: "endpoint_health",
    token_id: alert.token_id,
    token_name: alert.name || context.endpointName,
    endpoint_name: context.endpointName,
    location: context.location,
    url: context.url || context.location,
    status: context.status,
    transition: context.transition,
  };

  if (kind === "slack") {
    const slackTitle = escapeSlackMrkdwn(selectedTitle);
    return {
      text: `${context.statusIcon} ${slackTitle}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `${context.statusIcon} ${neutralizeMentions(selectedTitle)}`,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: escapeSlackMrkdwn(context.description),
          },
        },
        {
          type: "section",
          fields: [
            { type: "mrkdwn", text: `*Status:*\n${context.status}` },
            {
              type: "mrkdwn",
              text: `*URL:*\n${context.url || context.location}`,
            },
            ...(context.showLinkedToken
              ? [
                  {
                    type: "mrkdwn",
                    text: `*Linked Token:*\n${alert.name || context.endpointName}`,
                  },
                ]
              : []),
          ],
        },
      ],
    };
  }

  if (kind === "discord") {
    return {
      content: `${context.statusIcon} **${selectedTitle}**`,
      embeds: [
        {
          title: selectedTitle,
          description: context.description,
          color: context.isDown ? 15158332 : 3066993,
          fields: [
            { name: "Status", value: context.status, inline: true },
            {
              name: "URL",
              value: context.url || context.location,
              inline: false,
            },
            ...(context.showLinkedToken
              ? [
                  {
                    name: "Linked Token",
                    value: alert.name || context.endpointName,
                    inline: true,
                  },
                ]
              : []),
          ],
          timestamp: new Date().toISOString(),
        },
      ],
    };
  }

  if (kind === "teams") {
    const facts = [
      { title: "Status", value: context.status },
      { title: "URL", value: context.url || context.location },
    ];
    if (context.showLinkedToken) {
      facts.push({
        title: "Linked Token",
        value: alert.name || context.endpointName,
      });
    }

    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          contentUrl: null,
          content: {
            type: "AdaptiveCard",
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            version: "1.4",
            body: [
              {
                type: "TextBlock",
                text: `${context.statusIcon} ${selectedTitle}`,
                weight: "Bolder",
                size: "Large",
                wrap: true,
              },
              {
                type: "TextBlock",
                text: context.description,
                wrap: true,
                spacing: "Small",
              },
              {
                type: "FactSet",
                facts,
                spacing: "Medium",
              },
            ],
          },
        },
      ],
    };
  }

  if (kind === "pagerduty") {
    return {
      routing_key: routingKey,
      event_action: "trigger",
      payload: {
        summary: selectedTitle,
        source: "TokenTimer",
        severity: selectedSeverity,
        timestamp: new Date().toISOString(),
        custom_details: endpointData,
      },
    };
  }

  return {
    text: `${context.statusIcon} ${selectedTitle}`,
    content: `${context.statusIcon} ${selectedTitle}`,
    message: context.description,
    severity: selectedSeverity,
    title: selectedTitle,
    timestamp: new Date().toISOString(),
    type: "endpoint_health_alert",
    endpoint: endpointData,
  };
}

// agent_health mirrors endpoint_health's shape exactly (same alert_key
// convention: agent_health:<agentRowId>:<down|recovered>), reading the
// enrichment payload that agentHealthAlerts.js writes into alert_queue.metadata
// instead of joining a tokens row -- an agent has none. Only public identity
// and certificate labels/ids/renewalPathState ever appear here (zero-custody).
function parseAgentHealthMetadata(alert) {
  if (alert && typeof alert.metadata === "object" && alert.metadata !== null) {
    return alert.metadata;
  }
  try {
    return JSON.parse(alert?.metadata || "{}");
  } catch (_err) {
    return {};
  }
}

function formatOfflineDuration(lastSeenAt) {
  if (!lastSeenAt) return null;
  const ms = Date.now() - new Date(lastSeenAt).getTime();
  if (!Number.isFinite(ms) || ms < 0) return null;
  const minutes = Math.round(ms / 60000);
  if (minutes < 60) return `${minutes} minute(s)`;
  const hours = Math.floor(minutes / 60);
  const remMinutes = minutes % 60;
  return remMinutes > 0 ? `${hours}h ${remMinutes}m` : `${hours} hour(s)`;
}

function getAgentHealthContext(alert) {
  const parts = String(alert.alert_key || "").split(":");
  const transition = parts[2] || "down";
  const isDown = transition === "down";
  const meta = parseAgentHealthMetadata(alert);
  const agentName = meta.agentName || meta.agentId || "Agent";
  const hostname = meta.hostname || null;
  const platform = meta.platform || null;
  const lastSeenAt = meta.lastSeenAt || null;
  const offlineAfterMs = Number(meta.offlineAfterMs) || null;
  const offlineAfterMinutes = offlineAfterMs
    ? Math.round(offlineAfterMs / 60000)
    : null;
  const offlineDuration = isDown ? formatOfflineDuration(lastSeenAt) : null;
  const impactedCertificates = Array.isArray(meta.impactedCertificates)
    ? meta.impactedCertificates
    : [];
  const impactedTotalCount = Number(meta.impactedCertificateTotalCount) || 0;
  const extraImpactedCount = Math.max(
    0,
    impactedTotalCount - impactedCertificates.length,
  );

  return {
    transition,
    isDown,
    status: isDown ? "DOWN" : "RECOVERED",
    severity: isDown ? "critical" : "info",
    statusIcon: isDown ? "\u26A0\uFE0F" : "\u2705",
    agentName,
    hostname,
    platform,
    lastSeenAt,
    offlineAfterMinutes,
    offlineDuration,
    impactedCertificates,
    impactedTotalCount,
    extraImpactedCount,
    title: isDown
      ? `Agent Down: ${agentName}`
      : `Agent Recovered: ${agentName}`,
    description: isDown
      ? `No heartbeat has been received for more than ${offlineAfterMinutes || 10} minutes.`
      : impactedTotalCount > 0
        ? `${impactedTotalCount} affected certificate renewal path(s) recovered.`
        : "The agent is back online and reporting normally.",
  };
}

// Mirrors RenewalPathBadge's label map exactly (certopsFormat.js
// renewalPathDescriptor) so the alert body reads "Renewal path unavailable"
// rather than the raw wire value "unavailable" -- duplicated rather than
// imported for the same CommonJS/ESM boundary reason as resolveContactGroup
// in agentHealthAlerts.js. Keep in sync by hand; the states are small and
// stable (renewalPathHealth.js RENEWAL_PATH_STATES).
const RENEWAL_PATH_STATE_LABELS = {
  healthy: "Healthy",
  degraded: "Degraded",
  unavailable: "Renewal path unavailable",
  unknown: "Unknown",
};

function formatImpactedCertificateLines(context) {
  if (context.impactedCertificates.length === 0) return [];
  const lines = context.impactedCertificates.map((cert) => {
    const label = singleLineText(cert.commonName || cert.id || "certificate");
    const stateLabel = cert.renewalPathState
      ? singleLineText(
          RENEWAL_PATH_STATE_LABELS[cert.renewalPathState] ||
            cert.renewalPathState,
        )
      : null;
    return stateLabel ? `- ${label} \u2014 ${stateLabel}` : `- ${label}`;
  });
  if (context.extraImpactedCount > 0) {
    lines.push(`+${context.extraImpactedCount} more`);
  }
  return lines;
}

function singleLineText(value) {
  return String(value ?? "")
    .replace(/[\r\n]+/g, " ")
    .trim();
}

function neutralizeMentions(value) {
  return singleLineText(value).replace(/@/g, "@\u200B");
}

function escapeSlackMrkdwn(value) {
  return neutralizeMentions(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([*_~`])/g, "$1\u200B");
}

function escapeMarkdown(value) {
  return neutralizeMentions(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([\\`*_{}\[\]()#+\-.!|~])/g, "\\$1");
}

function buildAgentHealthEmailContent(alert) {
  const context = getAgentHealthContext(alert);
  const frontendUrl = process.env.APP_URL || "http://localhost:5173";
  const timestamp = new Date().toLocaleString("en-US", {
    weekday: "short",
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });
  const subject = context.isDown
    ? `${context.statusIcon} Agent Down: ${singleLineText(context.agentName)}`
    : `${context.statusIcon} Agent Recovered: ${singleLineText(context.agentName)}`;

  const impactedLines = formatImpactedCertificateLines(context);

  const textLines = [
    `Agent ${context.status}: ${singleLineText(context.agentName)}`,
    "",
    `Status: ${context.status}`,
    ...(context.hostname
      ? [`Hostname: ${singleLineText(context.hostname)}`]
      : []),
    ...(context.platform ? [`OS: ${singleLineText(context.platform)}`] : []),
    ...(context.lastSeenAt
      ? [`Last seen: ${new Date(context.lastSeenAt).toISOString()}`]
      : []),
    ...(context.isDown && context.offlineDuration
      ? [`Offline for: ${context.offlineDuration}`]
      : []),
    `Detected at: ${timestamp}`,
    "",
    context.description,
    ...(impactedLines.length > 0
      ? [
          "",
          `${context.impactedTotalCount} auto-renew certificate(s) affected:`,
          ...impactedLines,
        ]
      : []),
    "",
    `View your dashboard: ${frontendUrl}`,
  ];
  const text = textLines.join("\n");

  const statusColor = context.isDown ? "#e53e3e" : "#38a169";
  const statusBg = context.isDown ? "#FFF5F5" : "#F0FFF4";
  const statusBorder = context.isDown ? "#FEB2B2" : "#9AE6B4";

  const statusBadge = `
    <div style="background: ${statusBg}; border: 1px solid ${statusBorder}; border-radius: 8px; padding: 16px 20px; margin: 16px 0;">
      <table cellpadding="0" cellspacing="0" border="0" width="100%">
        <tr>
          <td style="vertical-align: middle; width: 40px;">
            <span style="font-size: 28px;">${context.statusIcon}</span>
          </td>
          <td style="vertical-align: middle; padding-left: 12px;">
            <span style="font-size: 20px; font-weight: 700; color: ${statusColor};">${context.status}</span>
            <br/>
            <span style="font-size: 14px; color: #4A5568;">${escapeHtml(context.description)}</span>
          </td>
        </tr>
      </table>
    </div>`;

  const detailsRows = [
    context.hostname
      ? `<tr><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; width: 120px;">Hostname</td><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${escapeHtml(singleLineText(context.hostname))}</td></tr>`
      : "",
    context.platform
      ? `<tr><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">OS</td><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${escapeHtml(singleLineText(context.platform))}</td></tr>`
      : "",
    context.lastSeenAt
      ? `<tr><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Last Seen</td><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${new Date(context.lastSeenAt).toLocaleString("en-US")}</td></tr>`
      : "",
    `<tr><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; color: #718096; font-size: 13px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px;">Detected</td><td style="padding: 10px 12px; border-bottom: 1px solid #E2E8F0; font-size: 14px;">${timestamp}</td></tr>`,
  ].join("");
  const detailsTable = `<table cellpadding="0" cellspacing="0" border="0" width="100%" style="margin: 20px 0; border-collapse: collapse;">${detailsRows}</table>`;

  const impactedHtml =
    impactedLines.length > 0
      ? `<div style="margin-top: 16px;">
          <p style="font-size: 14px; color: #2D3748; font-weight: 600; margin: 0 0 8px 0;">${context.impactedTotalCount} auto-renew certificate(s) affected:</p>
          <ul style="margin: 0; padding-left: 20px; color: #4A5568; font-size: 13px; line-height: 1.6;">
            ${context.impactedCertificates
              .map(
                (cert) =>
                  `<li>${escapeHtml(singleLineText(cert.commonName || cert.id || "certificate"))}${cert.renewalPathState ? ` \u2014 ${escapeHtml(singleLineText(RENEWAL_PATH_STATE_LABELS[cert.renewalPathState] || cert.renewalPathState))}` : ""}</li>`,
              )
              .join("")}
            ${context.extraImpactedCount > 0 ? `<li>+${context.extraImpactedCount} more</li>` : ""}
          </ul>
        </div>`
      : "";

  const htmlContent = `${statusBadge}${detailsTable}${impactedHtml}`;

  const { html, text: templateText } = generateEmailTemplate({
    title: `Agent ${context.status}: ${singleLineText(context.agentName)}`,
    content: htmlContent,
    buttonText: "View Dashboard",
    buttonUrl: frontendUrl,
    plainTextContent: text,
  });

  return { subject, text: templateText, html };
}

function buildAgentHealthWebhookPayload(
  kind,
  alert,
  { severity, title, routingKey } = {},
) {
  const context = getAgentHealthContext(alert);
  const selectedSeverity = String(severity || context.severity).toLowerCase();
  const selectedTitle = title || context.title;
  const impactedLines = formatImpactedCertificateLines(context);
  const agentData = {
    type: "agent_health",
    agent_name: context.agentName,
    hostname: context.hostname,
    platform: context.platform,
    status: context.status,
    transition: context.transition,
    impacted_certificate_count: context.impactedTotalCount,
    impacted_certificates: context.impactedCertificates,
  };

  if (kind === "slack") {
    const slackTitle = escapeSlackMrkdwn(selectedTitle);
    const slackLines = impactedLines.map(escapeSlackMrkdwn);
    return {
      text: `${context.statusIcon} ${slackTitle}`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `${context.statusIcon} ${neutralizeMentions(selectedTitle)}`,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: escapeSlackMrkdwn(context.description),
          },
        },
        ...(impactedLines.length > 0
          ? [
              {
                type: "section",
                text: {
                  type: "mrkdwn",
                  text: `*${context.impactedTotalCount} auto-renew certificate(s) affected:*\n${slackLines.join("\n")}`,
                },
              },
            ]
          : []),
      ],
    };
  }

  if (kind === "discord") {
    const discordTitle = escapeMarkdown(selectedTitle);
    return {
      content: `${context.statusIcon} **${discordTitle}**`,
      allowed_mentions: { parse: [] },
      embeds: [
        {
          title: discordTitle,
          description: [context.description, ...impactedLines]
            .map(escapeMarkdown)
            .join("\n"),
          color: context.isDown ? 15158332 : 3066993,
          fields: [
            { name: "Status", value: context.status, inline: true },
            ...(context.hostname
              ? [
                  {
                    name: "Hostname",
                    value: escapeMarkdown(context.hostname),
                    inline: true,
                  },
                ]
              : []),
          ],
          timestamp: new Date().toISOString(),
        },
      ],
    };
  }

  if (kind === "teams") {
    const teamsTitle = escapeMarkdown(selectedTitle);
    const bodyItems = [
      {
        type: "TextBlock",
        text: `${context.statusIcon} ${teamsTitle}`,
        weight: "Bolder",
        size: "Large",
        wrap: true,
      },
      {
        type: "TextBlock",
        text: [context.description, ...impactedLines]
          .map(escapeMarkdown)
          .join("\n\n"),
        wrap: true,
        spacing: "Small",
      },
    ];

    const facts = [{ title: "Status", value: context.status }];
    if (context.hostname) {
      facts.push({ title: "Hostname", value: escapeMarkdown(context.hostname) });
    }

    if (facts.length > 0) {
      bodyItems.push({
        type: "FactSet",
        facts,
        spacing: "Medium",
      });
    }

    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          contentUrl: null,
          content: {
            type: "AdaptiveCard",
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            version: "1.4",
            body: bodyItems,
          },
        },
      ],
    };
  }

  if (kind === "pagerduty") {
    return {
      routing_key: routingKey,
      event_action: "trigger",
      payload: {
        summary: selectedTitle,
        source: "TokenTimer",
        severity: selectedSeverity,
        timestamp: new Date().toISOString(),
        custom_details: agentData,
      },
    };
  }

  return {
    text: `${context.statusIcon} ${selectedTitle}`,
    content: `${context.statusIcon} ${selectedTitle}`,
    message: [context.description, ...impactedLines].join("\n"),
    severity: selectedSeverity,
    title: selectedTitle,
    timestamp: new Date().toISOString(),
    type: "agent_health_alert",
    agent: agentData,
  };
}

// Twilio/WhatsApp approved templates reject newlines, long runs of spaces, and
// unknown or overlong variable keys (max 16 chars). See DocsAlerts placeholder contracts.
/**
 * EXPIRES and EXPIRED templates share the same six placeholders.
 * Do not add extra keys (e.g. expiration_date_iso is 19 chars and breaks Twilio).
 */
function buildTokenExpiryWhatsAppTemplateVariables({
  recipientName,
  tokenName,
  tokenType,
  expirationDatePretty,
  daysText,
  details,
}) {
  return {
    recipient_name: recipientName || "User",
    token_type: tokenType || "security",
    token_name: tokenName || "token",
    days_text: String(daysText),
    expiration_date: expirationDatePretty,
    details,
  };
}

function buildEndpointHealthWhatsAppTemplateVariables(
  alert,
  recipientName = "there",
) {
  const context = getEndpointHealthContext(alert, alert);
  const detectedAt = new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(new Date());

  return {
    recipient_name: recipientName,
    endpoint_name: context.endpointName,
    endpoint_url: context.url || context.location,
    token_name: alert.name || context.endpointName,
    detected_at: detectedAt,
  };
}

// Per-organization WhatsApp per-minute rate limit (soft throttle, safety valve)
const WHATSAPP_RATE_PER_MIN = Number(process.env.WHATSAPP_RATE_PER_MIN) || 60;

// Maximum number of retry attempts per channel before permanently blocking
const MAX_ATTEMPTS_PER_CHANNEL = Number.isFinite(
  Number(process.env.ALERT_MAX_ATTEMPTS),
)
  ? Number(process.env.ALERT_MAX_ATTEMPTS)
  : 20;

const configuredDegradedThreshold = String(
  process.env.ALERT_DEGRADED_ATTEMPTS_THRESHOLD || "",
).trim();
const parsedDegradedThreshold = Number(configuredDegradedThreshold);
const DEGRADED_ATTEMPTS_THRESHOLD =
  /^[1-9]\d*$/.test(configuredDegradedThreshold) &&
  Number.isSafeInteger(parsedDegradedThreshold)
    ? parsedDegradedThreshold
    : 5;

function incidentAssetLabel(alert) {
  const metadata = alert.metadata || {};
  const displayCandidates = [
    alert.name,
    metadata.agentName,
    metadata.hostname,
    metadata.agentId,
    alert.certops_agent_id,
    alert.token_id != null ? `Token #${alert.token_id}` : null,
  ];
  const boundedLabel = (value) =>
    Array.from(
      singleLineText(value)
        .replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ")
        .trim(),
    )
      .slice(0, 120)
      .join("");
  for (const candidate of displayCandidates) {
    const label = boundedLabel(candidate);
    if (label) return label;
  }
  // Only accept a known, identifier-only shape from the raw queue key.
  if (
    /^agent_health:[a-z0-9_-]+:(down|recovered)$/i.test(alert.alert_key || "")
  )
    return boundedLabel(alert.alert_key);
  return "asset";
}

function isPlanLimitError(errorMessage) {
  return /PLAN_LIMIT|limit_exceeded/i.test(String(errorMessage || ""));
}

export async function raiseDeliveryBlockedIncident(
  client,
  alert,
  message,
  failedChannels,
  reason,
  attempts = {},
) {
  if (!alert.workspace_id) return;
  const planLimited = isPlanLimitError(message);
  const assetLabel = incidentAssetLabel(alert);
  const title = planLimited
    ? `Delivery paused (plan limit): ${assetLabel}`
    : `Delivery blocked: ${assetLabel}`;
  const metadata = {
    alert_queue_id: alert.id,
    failed_channels: failedChannels,
    attempts_email: attempts.email,
    attempts_webhooks: attempts.webhooks,
    attempts_whatsapp: attempts.whatsapp,
    workspace_name: alert.workspace_name,
    token_name: alert.name,
    reason,
  };
  const notificationId = await raiseOperationalNotification(client, {
    workspaceId: alert.workspace_id,
    tokenId: alert.token_id,
    category: "delivery",
    type: planLimited ? "delivery_plan_limited" : "delivery_blocked",
    severity: planLimited ? "info" : "critical",
    dedupeKey: `delivery_blocked:${alert.id}`,
    title,
    message,
    metadata,
  });
  if (notificationId && !planLimited) {
    await sendOperationalIncidentEmail(client, {
      notificationId,
      workspaceId: alert.workspace_id,
      tokenId: alert.token_id,
      category: "delivery",
      title,
      message,
      metadata,
    });
  }
}

// Plan-limited alerts are terminal and never enter the delivery claim query.
// Reconcile a bounded batch so these rows still produce their bell incident.
async function raiseTerminalPlanLimitedIncidents(client) {
  await client.query("BEGIN");
  try {
    const result = await client.query(
      `SELECT aq.id, aq.certops_agent_id, aq.alert_key, aq.metadata,
              t.id AS token_id, t.name,
              w.id AS workspace_id, w.name AS workspace_name,
              aq.error_message
         FROM alert_queue aq
         LEFT JOIN tokens t ON t.id = aq.token_id
         LEFT JOIN certops_agents ca ON ca.id = aq.certops_agent_id
         JOIN workspaces w ON w.id = COALESCE(t.workspace_id, ca.workspace_id)
        WHERE (aq.status = 'limit_exceeded'
               OR (aq.status = 'blocked' AND aq.error_message ~* 'PLAN_LIMIT|limit_exceeded'))
          AND NOT EXISTS (
            SELECT 1 FROM operational_notifications n
             WHERE n.workspace_id = w.id
               AND n.dedupe_key = 'delivery_blocked:' || aq.id
               AND n.type = 'delivery_plan_limited'
               AND n.resolved_at IS NULL
          )
        ORDER BY aq.created_at DESC
        LIMIT 100
        FOR UPDATE OF aq SKIP LOCKED`,
    );
    for (const alert of result.rows) {
      const detail = alert.error_message || "Delivery paused by plan limit";
      const message = isPlanLimitError(detail)
        ? detail
        : `PLAN_LIMIT: ${detail}`;
      await raiseDeliveryBlockedIncident(
        client,
        alert,
        message,
        [],
        "plan_limit",
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  }
}

async function writeAudit(
  client,
  {
    actorUserId = null,
    subjectUserId,
    action,
    targetType = "token",
    targetId,
    channel = null,
    workspaceId = null,
    metadata = {},
  },
) {
  await client.query(
    `INSERT INTO audit_events (actor_user_id, subject_user_id, action, target_type, target_id, channel, metadata, workspace_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      actorUserId,
      subjectUserId,
      action,
      targetType,
      targetId,
      channel,
      metadata,
      workspaceId,
    ],
  );
}

async function writeAlertAudit(client, alert, details) {
  return await writeAudit(client, {
    ...details,
    workspaceId: alert.workspace_id,
    metadata: {
      ...details.metadata,
      alert_id: alert.id,
      alert_key: alert.alert_key,
    },
  });
}

// Graceful shutdown handler
let isShuttingDown = false;
const shutdown = async (signal) => {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info(
    JSON.stringify({
      level: "INFO",
      message: "delivery-worker-shutdown",
      signal,
    }),
  );
  try {
    await pool.end();
  } catch (err) {
    logger.error(
      JSON.stringify({
        level: "ERROR",
        message: "delivery-worker-shutdown-error",
        ...failureMetadata(err),
      }),
    );
  }
  process.exit(0);
};

const TERMINAL_WEBHOOK_CODES = new Set([
  "WEBHOOK_PRIVATE_IP_BLOCKED",
  OUTBOUND_POLICY_DENIED,
  "WEBHOOK_INVALID_URL",
  "WEBHOOK_INVALID_SCHEME",
  "WEBHOOK_HOST_NOT_ALLOWED",
  "WEBHOOK_REDIRECT_REFUSED",
]);

const TRANSIENT_WEBHOOK_CODES = new Set([
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "ECONNRESET",
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "UND_ERR_CONNECT_TIMEOUT",
  "ECONNABORTED",
  "WEBHOOK_NETWORK",
  "WEBHOOK_TIMEOUT",
  "WEBHOOK_UNREACHABLE",
  "WEBHOOK_DNS_UNRESOLVED",
]);

function webhookLogDomain(url) {
  try {
    const parsed = new URL(String(url || ""));
    return parsed.hostname || null;
  } catch {
    return null;
  }
}

function webhookEndpointTerminal(result) {
  const code = String((result && result.code) || "");
  const status = Number(result && result.status);
  if (code === "WEBHOOK_PROVIDER_REJECTED") {
    if (status === 408 || status === 409 || status === 429) return false;
    if (Number.isFinite(status) && status >= 500 && status < 600) return false;
    return true;
  }
  if (TERMINAL_WEBHOOK_CODES.has(code)) return true;
  if (TRANSIENT_WEBHOOK_CODES.has(code)) return false;
  if (status === 408 || status === 409 || status === 429) return false;
  if (Number.isFinite(status) && status >= 500 && status < 600) return false;
  if (Number.isFinite(status) && status >= 400 && status < 500) return true;
  if (Number.isFinite(status) && status >= 200 && status < 300) return false;
  if (!code) {
    const error = String((result && result.error) || "");
    return /host not allowed|invalid webhook url scheme|private\/reserved|WEBHOOK_PRIVATE/i.test(error);
  }
  return false;
}

// Exported for direct unit testing without spinning up the full worker job.
export const _test = {
  buildEmailContent,
  DEGRADED_ATTEMPTS_THRESHOLD,
  incidentAssetLabel,
  writeAlertAudit,
  buildAgentHealthEmailContent,
  buildAgentHealthWebhookPayload,
  buildCertRenewalFailedEmailContent,
  buildCertRenewalFailedWebhookPayload,
  escapeMarkdown,
  escapeSlackMrkdwn,
  formatImpactedCertificateLines,
  getAgentHealthContext,
  getCertRenewalFailedContext,
  neutralizeMentions,
  RENEWAL_PATH_STATE_LABELS,
  webhookEndpointTerminal,
};

export function deliveryWorkerJob(options) {
  return runWorkerJob("alert-delivery", () => deliverAlerts(options));
}

async function deliverAlerts({
  closePool = true,
  incidentEmailSender = sendEmailNotification,
  webhookSender = postJson,
  deliveryState = notificationDeliveryState,
} = {}) {
  const startedAt = Date.now();
  // Owner identity for this run's claims. Every renewal and terminal write
  // is conditional on still holding this claim id, so if the claim marker
  // expires mid-batch and another worker re-claims a row, this run's writes
  // no-op instead of double-sending or overwriting the new owner's state.
  const claimId = crypto.randomUUID();
  let processed = 0,
    sent = 0,
    failed = 0;

  // Drain durable PagerDuty recovery/retries before ordinary delivery so a
  // large recipient batch cannot starve recovery. This also runs on an empty
  // queue, in both the Compose runner and Helm delivery CronJob.
  await withClient((client) => reconcilePagerDutyIncidents(client, { send: webhookSender, deliveryState }));
  await withClient((client) => reconcileDistributionPagerDuty(client, { send: webhookSender }));

  await withClient(async (client) => {
    // In test mode, ignore next_attempt_at gating to allow repeated processing in quick succession
    const gatingClause =
      process.env.NODE_ENV === "test"
        ? ""
        : "AND (aq.next_attempt_at IS NULL OR aq.next_attempt_at <= NOW())";
    let contentSidExpires =
      process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRES || null;
    let contentSidExpired =
      process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED || null;
    let contentSidEndpointDown =
      process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN || null;
    let contentSidEndpointRecovered =
      process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED || null;
    if (
      !contentSidExpires ||
      !contentSidExpired ||
      !contentSidEndpointDown ||
      !contentSidEndpointRecovered
    ) {
      try {
        const sidRes = await client.query(
          "SELECT twilio_whatsapp_alert_content_sid_expires, twilio_whatsapp_alert_content_sid_expired, twilio_whatsapp_alert_content_sid_endpoint_down, twilio_whatsapp_alert_content_sid_endpoint_recovered FROM system_settings WHERE id = 1",
        );
        const sidRow = sidRes.rows?.[0] || {};
        if (!contentSidExpires) {
          contentSidExpires =
            sidRow.twilio_whatsapp_alert_content_sid_expires || null;
        }
        if (!contentSidExpired) {
          contentSidExpired =
            sidRow.twilio_whatsapp_alert_content_sid_expired || null;
        }
        if (!contentSidEndpointDown) {
          contentSidEndpointDown =
            sidRow.twilio_whatsapp_alert_content_sid_endpoint_down || null;
        }
        if (!contentSidEndpointRecovered) {
          contentSidEndpointRecovered =
            sidRow.twilio_whatsapp_alert_content_sid_endpoint_recovered || null;
        }
      } catch (_err) {
        logger.debug("Non-critical operation failed", failureMetadata(_err));
      }
    }
    // Get pending alerts due today or overdue.
    // Claim-then-commit: hold the FOR UPDATE SKIP LOCKED locks only for a
    // short claim transaction, mark the claimed rows via next_attempt_at
    // (the production gating clause skips rows with next_attempt_at > NOW()),
    // then COMMIT before any external send. Without BEGIN/COMMIT, autocommit
    // would release the lock the instant the SELECT finishes (making SKIP
    // LOCKED a no-op against a concurrent worker); but one batch-wide
    // transaction spanning emails/webhooks/WhatsApp sends would mean a late
    // error rolls back status='sent' updates and alert_delivery_log rows for
    // sends that already happened, causing duplicate notifications on the
    // next run. External sends cannot be rolled back, so each alert's result
    // must be persisted immediately (autocommit) after its sends complete.
    // If the process dies after the claim, the marker simply elapses and the
    // row becomes claimable again (no stuck rows).
    const CLAIM_MARKER_MS =
      process.env.NODE_ENV === "test" ? 5 * 1000 : 15 * 60 * 1000;
    let claimedAlerts;
    await client.query("BEGIN");
    try {
      const alertsRes = await client.query(
        `SELECT 
         aq.*, 
         COALESCE(w.created_by, aq.user_id) AS owner_user_id,
         u.email AS owner_email,
         ws.webhook_urls AS webhook_urls,
         ws.contact_groups AS contact_groups,
         ws.default_contact_group_id AS default_contact_group_id,
         ws.alert_thresholds AS alert_thresholds,
         ws.email_alerts_enabled AS email_alerts_enabled,
         ws.delivery_window_start AS delivery_window_start,
         ws.delivery_window_end AS delivery_window_end,
         ws.delivery_window_tz AS delivery_window_tz,
         COALESCE(ws.webhooks_alerts_enabled, FALSE) AS webhooks_alerts_enabled,
         t.name, t.type, t.category, t.expiration::date AS expiration,
         CASE WHEN t.source_dimensions->>'kvDeadline' = 'rotation_policy'
              THEN t.source_dimensions->'kvRotation'->>'dateSource' END AS rotation_date_source,
         t.domains, t.location, t.used_by, t.issuer, t.serial_number, t.subject, 
         t.key_size, t.algorithm, t.license_type, t.vendor, t.cost, 
         t.renewal_url, t.renewal_date::date AS renewal_date, t.contacts, 
         t.description, t.notes,
         t.cert_lifecycle_status,
         CASE
           WHEN aq.token_id IS NOT NULL THEN COALESCE(token_groups.assigned_ids, ARRAY[]::text[])
           ELSE COALESCE(agent_groups.assigned_ids, ARRAY[]::text[])
         END AS assigned_ids,
         w.id AS workspace_id,
         w.name AS workspace_name
       FROM alert_queue aq
       LEFT JOIN tokens t ON t.id = aq.token_id
       LEFT JOIN certops_agents ca ON ca.id = aq.certops_agent_id
       LEFT JOIN workspaces w ON w.id = COALESCE(t.workspace_id, ca.workspace_id, ${alertEligibility.resolvedTokenWorkspaceSql("t")})
       LEFT JOIN users u ON u.id = COALESCE(w.created_by, aq.user_id)
       LEFT JOIN workspace_settings ws ON ws.workspace_id = w.id
       LEFT JOIN LATERAL (
         SELECT COALESCE(array_agg(tcg.contact_group_id), ARRAY[]::text[]) AS assigned_ids
         FROM token_contact_groups tcg
         WHERE aq.token_id IS NOT NULL
           AND tcg.token_id = aq.token_id
           AND tcg.workspace_id = w.id
       ) token_groups ON TRUE
       LEFT JOIN LATERAL (
         SELECT COALESCE(array_agg(acg.contact_group_id), ARRAY[]::text[]) AS assigned_ids
         FROM certops_agent_contact_groups acg
         WHERE aq.certops_agent_id IS NOT NULL
           AND acg.agent_id = aq.certops_agent_id
           AND acg.workspace_id = w.id
       ) agent_groups ON TRUE
        WHERE aq.status IN ('pending', 'failed', 'partial') 
         AND aq.due_date <= CURRENT_DATE
         AND (t.id IS NOT NULL OR ca.id IS NOT NULL)
         ${DELIVERY_CLAIM_EXCLUSION_SQL}
         ${gatingClause}
       ORDER BY aq.due_date ASC, aq.created_at ASC
       LIMIT 1000
       FOR UPDATE OF aq SKIP LOCKED`,
      );
      claimedAlerts = alertsRes.rows;
      if (claimedAlerts.length > 0) {
        await client.query(
          `UPDATE alert_queue
              SET next_attempt_at = NOW() + ($2 * INTERVAL '1 millisecond'),
                  delivery_claim_id = $3,
                  updated_at = NOW()
            WHERE id = ANY($1::int[])`,
          [claimedAlerts.map((row) => row.id), CLAIM_MARKER_MS, claimId],
        );
      }
      await client.query("COMMIT");
    } catch (claimErr) {
      // Release the client back to the pool clean; leaving a transaction open
      // across pool.connect() calls would corrupt the next borrower's session.
      try {
        await client.query("ROLLBACK");
      } catch (_rollbackErr) {
        logger.debug("Rollback failed", failureMetadata(_rollbackErr));
      }
      throw claimErr;
    }

    if (claimedAlerts.length === 0) {
      return;
    }

    // From here on we run in autocommit: each alert's terminal UPDATE
    // (sent/partial/failed/blocked, all of which set next_attempt_at
    // explicitly and overwrite the claim marker) persists immediately, so a
    // crash on alert N cannot roll back results for alerts 1..N-1.
    for (const alert of claimedAlerts) {
      logger.info("Alert claimed for delivery", {
        alertId: alert.id,
        workspaceId: alert.workspace_id,
      });
      processed++;

      // Owner-scoped lease heartbeats: renew at row start AND before every
      // external side effect (email/webhook/WhatsApp). Unlimited contact-group
      // members mean one row's recipient loop can outlive a 15-minute marker
      // (SMTP alone has repeated 30s timeouts). If the marker expires and
      // another worker reclaims, assertStillOwnsDelivery throws and we abort
      // further sends; our terminal write then no-ops on claim_id mismatch.
      try {
        await assertStillOwnsDelivery(
          client,
          alert.id,
          claimId,
          CLAIM_MARKER_MS,
        );
      } catch (ownershipErr) {
        if (!(ownershipErr instanceof DeliveryOwnershipLostError))
          throw ownershipErr;
        logger.debug("Skipping alert no longer claimable at recheck", {
          alertId: alert.id,
        });
        continue;
      }

      try {
        let jobCertificateStatus = null;
        if(isDistributionAlert(alert) && !(await loadDistributionAlertContext(client,alert))){
          await client.query(`UPDATE alert_queue SET status='sent',error_message='Suppressed: distribution incident no longer eligible',
            delivery_claim_id=NULL,next_attempt_at=NULL,updated_at=NOW() WHERE id=$1 AND delivery_claim_id=$2`,[alert.id,claimId]);
          continue;
        }
        let renewalIdentityUnavailable = false;
        const renewalFailedJobId = parseCertRenewalFailedJobId(alert.alert_key);
        if (renewalFailedJobId) {
          const certificate = await loadRenewalAlertCertificate(client, {
            workspaceId: alert.workspace_id, jobId: renewalFailedJobId,
          });
          jobCertificateStatus = certificate?.status ?? null;
          renewalIdentityUnavailable = !certificate || String(certificate.token_id) !== String(alert.token_id);
          if (certificate?.common_name) alert.name = certificate.common_name;
        }

        if (
          renewalIdentityUnavailable || shouldDiscardRetiredCertificateAlert({
            alertKey: alert.alert_key,
            tokenLifecycleStatus: alert.cert_lifecycle_status,
            jobCertificateStatus,
          })
        ) {
          const discardRes = await client.query(
            `UPDATE alert_queue
              SET status = 'sent', last_attempt = NOW(),
                  error_message = $3,
                  next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()
            WHERE id = $1 AND delivery_claim_id = $2`,
            [alert.id, claimId, renewalIdentityUnavailable
              ? 'Discarded: certificate renewal identity unavailable'
              : 'Discarded: certificate revoked or decommissioned'],
          );
          if (discardRes.rowCount === 0) {
            logger.warn(
              "Skipped retired-certificate-alert discard: another worker took ownership",
              { alertId: alert.id },
            );
          } else {
            logger.info("Discarded alert for retired certificate", {
              alertId: alert.id,
              alertKey: alert.alert_key,
              certLifecycleStatus: alert.cert_lifecycle_status,
              jobCertificateStatus,
            });
          }
          continue;
        }

        // For endpoint health "down" alerts, defer until consecutive_failures >= alert_after_failures.
        // The endpoint-check-worker queues the alert on the first state transition; we wait
        // here until enough consecutive failures have accumulated before actually delivering.
        if (
          alert.alert_key &&
          alert.alert_key.startsWith("endpoint_health:") &&
          alert.alert_key.includes(":down")
        ) {
          try {
            const monitorIdMatch = alert.alert_key.match(
              /^endpoint_health:([^:]+):down/,
            );
            if (monitorIdMatch) {
              const monitorRes = await client.query(
                "SELECT consecutive_failures, alert_after_failures FROM domain_monitors WHERE id = $1",
                [monitorIdMatch[1]],
              );
              if (monitorRes.rows.length > 0) {
                const dm = monitorRes.rows[0];
                const threshold = dm.alert_after_failures || 2;
                if ((dm.consecutive_failures || 0) < threshold) {
                  // Not enough failures yet -- skip for now, will retry next
                  // delivery run. Clear the claim marker and release ownership
                  // so the next run's gating clause does not defer this alert
                  // for the full claim-marker window.
                  const deferRes = await client.query(
                    `UPDATE alert_queue
                      SET next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()
                    WHERE id = $1 AND delivery_claim_id = $2`,
                    [alert.id, claimId],
                  );
                  if (deferRes.rowCount === 0) {
                    logger.warn(
                      "Skipped endpoint-alert deferral: another worker took ownership",
                      { alertId: alert.id },
                    );
                  }
                  continue;
                }
                // If endpoint recovered (consecutive_failures = 0), discard the stale down alert
                if ((dm.consecutive_failures || 0) === 0) {
                  const discardRes = await client.query(
                    `UPDATE alert_queue
                      SET status = 'sent', last_attempt = NOW(),
                          error_message = 'Discarded: endpoint recovered before threshold',
                          next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()
                    WHERE id = $1 AND delivery_claim_id = $2`,
                    [alert.id, claimId],
                  );
                  if (discardRes.rowCount === 0) {
                    logger.warn(
                      "Skipped endpoint-alert discard: another worker took ownership",
                      { alertId: alert.id },
                    );
                  }
                  continue;
                }
              }
            }
          } catch (dmErr) {
            logger.warn(
              "Failed to check alert_after_failures for endpoint alert",
              failureMetadata(dmErr),
            );
            // Proceed with delivery anyway if the check fails
          }
        }

        // Defer if outside workspace delivery window
        try {
          const admission = deliveryWindowAdmission(alert);
          if (admission.invalidTimezone) logger.warn("Invalid delivery window timezone; falling back to UTC");
          if (!admission.allowed) {
            const ts = new Date(Date.now() + deliveryWindowDeferralMs());
            const windowDeferRes = await client.query(
              `UPDATE alert_queue
            SET status = 'pending', last_attempt = NOW(), error_message = 'OUT_OF_WINDOW', updated_at = NOW(), next_attempt_at = $2, delivery_claim_id = NULL
             WHERE id = $1 AND delivery_claim_id = $3`,
              [alert.id, ts.toISOString(), claimId],
            );
            if (windowDeferRes.rowCount === 0) {
              logger.warn(
                "Skipped out-of-window deferral: another worker took ownership",
                { alertId: alert.id },
              );
            } else if (alert.error_message !== "OUT_OF_WINDOW") {
              try {
                await writeAlertAudit(client, alert, {
                  subjectUserId: alert.user_id,
                  action: "ALERT_DELIVERY_DEFERRED",
                  targetId: alert.token_id,
                  metadata: {
                    reason: "delivery_window",
                    threshold: alert.threshold_days,
                    next_attempt_at: ts.toISOString(),
                    workspace_name: alert.workspace_name,
                    token_name: alert.name,
                  },
                });
              } catch (_auditErr) {
                logger.debug("Non-critical operation failed", failureMetadata(_auditErr));
              }
            }
            // Do not count this as a failure; simply defer
            continue;
          }
        } catch (_err) {
          logger.warn("DB operation failed", failureMetadata(_err));
        }

        // Process each channel from current eligible groups, not the
        // channels snapshot stored at enqueue. A reassignment from an
        // email group to a WhatsApp group before send must add WhatsApp.
        const assignedIds = assignedIdsFromRow(alert.assigned_ids);
        const singleShot = isSingleShotAlert(alert);
        const unreachableGroups = await groupReach.unreachableGroupsForAsset(client, {
          workspaceId: alert.workspace_id,
          settings: alert,
          assignedIds,
          whatsapp: whatsAppAllowedForAlertKey(alert.alert_key),
          whatsappTemplate: singleShot ? null : groupReach.expiryTemplate(alert.expiration),
        });
        const resolvedGroups = resolveContactGroupsForAsset({
          contactGroups: alert.contact_groups,
          assignedIds,
          defaultContactGroupId: alert.default_contact_group_id,
          unreachableGroups,
        });
        const workspaceThresholds = Array.isArray(alert.alert_thresholds)
          ? alert.alert_thresholds.filter((n) => Number.isFinite(n))
          : [];
        // Endpoint/agent/renewal store threshold_days=0; that is not an expiry window.
        const eligibleGroups = singleShot
          ? resolvedGroups
          : unionGroupsForThresholdWindow(
              resolvedGroups,
              workspaceThresholds,
              alert.threshold_days,
            );
        // A queued threshold can belong only to the original groups. The
        // fallback receives its own thresholds when discovery reaches them.
        if (!singleShot && eligibleGroups.length === 0 && resolvedGroups.length === 1 &&
            String(resolvedGroups[0].id) === String(alert.default_contact_group_id) &&
            assignedIds.length && assignedIds.every((id) => unreachableGroups.has(String(id))) &&
            !unreachableGroups.has(String(alert.default_contact_group_id))) {
          const discarded = await client.query(
            `UPDATE alert_queue SET status = 'sent', last_attempt = NOW(),
                    error_message = 'Discarded: default contact group does not use this threshold',
                    next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()
              WHERE id = $1 AND delivery_claim_id = $2 AND status <> 'partial'
                AND NOT EXISTS (SELECT 1 FROM alert_delivery_log
                                 WHERE alert_queue_id = $1 AND status = 'success')`,
            [alert.id, claimId],
          );
          if (discarded.rowCount) {
            await resolveOperationalNotification(client, alert.workspace_id, `delivery_blocked:${alert.id}`);
            continue;
          }
        }
        const { contactGroupId, contactGroupName } = contactGroupAuditFields(
          assignedIds,
          resolvedGroups,
          alert.contact_groups,
        );

        const liveChannels = deliveryChannelsFromEligibleGroups(
          eligibleGroups,
          {
            emailAlertsEnabled: alert.email_alerts_enabled,
            alertKey: alert.alert_key,
          },
        );
        // First attempt uses the current groups. A retry uses the durable ledger
        // and attempts only channels that are still retryable.
        const finalChannels = channelsForDeliveryAttempt(
          liveChannels,
          alert.channels,
          { isRetry: Number(alert.attempts || 0) > 0 },
        );
        // Context is captured at the attempt, since assignments can change
        // after enqueue. It does not assert that every group was delivered to.
        const renewalAlertGroups = String(alert.alert_key || '').startsWith('cert_renewal_failed:')
          ? { renewalAlertGroups: eligibleGroups.map(group => ({
              id: String(group.id).slice(0, 128),
              name: String(group.name || '').slice(0, 256),
            })) }
          : {};
        let priorDeliveryRows = [];
        try {
          const priorDeliveryRes = await client.query(
            `SELECT channel, status, error_message, metadata
               FROM alert_delivery_log
              WHERE alert_queue_id = $1
              ORDER BY sent_at ASC, id ASC`,
            [alert.id],
          );
          priorDeliveryRows = priorDeliveryRes.rows || [];
        } catch (priorErr) {
          logger.debug("Non-critical operation failed", failureMetadata(priorErr));
        }
        const queuedLedger = deliveryState.parse(alert.channels);
        if (!queuedLedger || (!queuedLedger.legacy && finalChannels.length === 0)) {
          await client.query(`UPDATE alert_queue SET status=CASE WHEN status='partial' THEN status ELSE 'blocked' END,
            error_message=COALESCE(error_message,$3),next_attempt_at=NULL,delivery_claim_id=NULL,updated_at=NOW()
            WHERE id=$1 AND delivery_claim_id=$2`,
          [alert.id, claimId, queuedLedger ? "DELIVERY_LEDGER_NO_RETRY" : "UNSUPPORTED_DELIVERY_LEDGER"]);
          continue;
        }

        // An empty retry set is terminal. Do not relabel a previous partial
        // delivery as a missing contact group.
        if (!Array.isArray(finalChannels) || finalChannels.length === 0) {
          const idle = mergeDeliveryAttempt({
            prior: alert.channels,
            logRows: priorDeliveryRows,
            attempted: [],
            liveChannels: liveChannels.length ? liveChannels : undefined,
          });
          const idleKnown = idle.results.length > 0 || (Array.isArray(liveChannels) && liveChannels.length > 0);
          if (!idleKnown) {
          const minimalCooldown =
            process.env.NODE_ENV === "test"
              ? new Date(Date.now() + 1000)
              : null;
          const noContactsRes = await client.query(
            `UPDATE alert_queue
           SET status = 'failed', attempts = attempts + 1, last_attempt = NOW(), error_message = $4, updated_at = NOW(), next_attempt_at = $2, delivery_claim_id = NULL
           WHERE id = $1 AND delivery_claim_id = $3`,
            [
              alert.id,
              minimalCooldown ? minimalCooldown.toISOString() : null,
              claimId,
              noContactsError(alert),
            ],
          );
          if (noContactsRes.rowCount === 0) {
            logger.warn(
              "Skipped no-contacts terminal write: another worker took ownership",
              { alertId: alert.id },
            );
          } else if (alert.workspace_id) {
            await raiseOperationalNotification(client, {
              workspaceId: alert.workspace_id,
              tokenId: alert.token_id,
              category: "delivery",
              type: "delivery_no_contacts",
              severity: "warning",
              dedupeKey: `delivery_blocked:${alert.id}`,
              title: `Delivery has no contacts: ${incidentAssetLabel(alert)}`,
              message:
                "No email, webhook, or WhatsApp contacts are configured in the selected contact group",
              metadata: {
                alert_queue_id: alert.id,
                reason: "no_contacts",
                workspace_name: alert.workspace_name,
                token_name: alert.name,
              },
            });
          }
          failed++;
          continue;
          }
          const idleStatus = idle.outcome.status === "sent" && idle.results.some((row) => row.success !== true)
            ? "partial"
            : idle.outcome.status;
          const idleNext = idle.outcome.retry
            ? (process.env.NODE_ENV === "test" ? new Date(Date.now() + 1000).toISOString() : null)
            : null;
          const idleRes = await client.query(
            `UPDATE alert_queue
                SET status = $2, attempts = attempts + 1, last_attempt = NOW(),
                    channels = $3, next_attempt_at = $4, delivery_claim_id = NULL, updated_at = NOW()
              WHERE id = $1 AND delivery_claim_id = $5`,
            [alert.id, idleStatus, JSON.stringify(idle.ledger), idleNext, claimId],
          );
          if (idleRes.rowCount === 0) {
            logger.warn("Skipped idle delivery write: another worker took ownership", { alertId: alert.id });
          } else if (idleStatus === "sent") sent++;
          else failed++;
          continue;
        }
        let allSucceeded = true;
        const deliveryResults = [];
        // Track if WhatsApp encountered a permanent failure (non-rate-limit) to block the alert immediately
        let whatsappPermanentFailure = false;

        // Calculate actual days left based on expiration date (fallback to threshold)
        const computedDays = computeDaysLeft(alert.expiration);
        const daysLeft = Number.isFinite(computedDays)
          ? computedDays
          : alert.threshold_days;

        // Per-channel backoff helpers
        const computeCooldownMs = (attempts) => {
          // Use greatly reduced cooldowns in test mode to allow rapid retries
          if (process.env.NODE_ENV === "test") {
            if (attempts >= 20) return 4000;
            if (attempts >= 10) return 3000;
            if (attempts >= 5) return 2000;
            if (attempts >= 3) return 1000;
            return 0;
          }
          // thresholds: 3->5m, 5->15m, 10->60m, 20->24h
          if (attempts >= 20) return 24 * 60 * 60 * 1000;
          if (attempts >= 10) return 60 * 60 * 1000;
          if (attempts >= 5) return 15 * 60 * 1000;
          if (attempts >= 3) return 5 * 60 * 1000;
          return 0;
        };
        let nextAttemptTimestamp = null;
        let newAttemptsEmail = Number(alert.attempts_email || 0);
        let newAttemptsWebhooks = Number(alert.attempts_webhooks || 0);
        let newAttemptsWhatsApp = Number(alert.attempts_whatsapp || 0);

        // Track partial failures for webhooks to improve observability.
        // The count is set only when at least one endpoint succeeded.
        let webhookPartialErrors = [];
        let partialWebhookFailureCount = 0;

        for (const channel of finalChannels) {
          let success = false;
          let errorMessage = null;
          let errorCode = null;
          let eligibilityTerminal = false;
          let channelTerminal = false;
          let channelRecipients = null;
          let currentRecipients = null;
          let partialSuccess = false;
          let deliveryEndpoints = null;

          try {
            if (channel === "email") {
              // Build recipients: group emails only; no fallback
              let recipients = [];
              const groupIdUsed = contactGroupId;
              try {
                const emailIds = unionContactIds(
                  eligibleGroups,
                  "email_contact_ids",
                );
                if (emailIds.length > 0) {
                  const contactsRes = await client.query(
                    `SELECT id, details FROM workspace_contacts WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
                    [alert.workspace_id, emailIds],
                  );
                  recipients = contactsRes.rows
                    .map((r) => {
                      try {
                        const destination = String((r.details && r.details.email) || "")
                          .toLowerCase()
                          .trim();
                        return isValidEmail(destination)
                          ? { contactId: r.id, destination }
                          : null;
                      } catch (_) {
                        return null;
                      }
                    })
                    .filter(Boolean);
                }
                currentRecipients = recipients.map((row) => row.destination);
              } catch (_err) {
                logger.debug("Non-critical operation failed", failureMetadata(_err));
              }
              // No fallback: if recipients is empty, email channel will result in no sends

              const gated = await deliveryState.recipients(
                client,
                alert.workspace_id,
                "email",
                recipients,
              );
              if (gated.blocked.some((row) => row.shadow)) {
                logger.warn(
                  JSON.stringify({
                    message: "recipient-verification-shadow",
                    channel: "email",
                    workspaceId: alert.workspace_id,
                    count: gated.blocked.filter((row) => row.shadow).length,
                  }),
                );
              }
              const selected = selectDeliverableDestinations(gated.allowed);
              const trimmed = selected.destinations.filter((email) => isValidEmail(email));
              const contactIdByEmail = selected.contactIdByDestination;
              channelRecipients = {};
              for (const row of gated.blocked) {
                if (!row?.destination || row.shadow || trimmed.includes(row.destination)) continue;
                channelRecipients[String(row.destination).trim().toLowerCase()] = row.code === "RECIPIENT_VERIFICATION_UNAVAILABLE"
                  ? { state: "unavailable", code: row.code }
                  : { state: "excluded", code: row.code || "RECIPIENT_NOT_VERIFIED" };
              }

              if (recipients.length > 0 && trimmed.length === 0 && gated.enforced) {
                const infrastructure = gated.code === "RECIPIENT_VERIFICATION_UNAVAILABLE";
                success = false;
                eligibilityTerminal = !infrastructure;
                errorCode = infrastructure
                  ? "RECIPIENT_VERIFICATION_UNAVAILABLE"
                  : (gated.code || "NO_VERIFIED_RECIPIENTS");
                errorMessage = errorCode;
                await client.query(
                  `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                   VALUES ($1,$2,$3,$4,'email',$5,$6,$7)`,
                  [
                    alert.id,
                    alert.owner_user_id,
                    alert.token_id,
                    alert.workspace_id,
                    infrastructure ? "failed" : "blocked",
                    errorCode,
                    JSON.stringify({ group_id: groupIdUsed, code: errorCode, ...renewalAlertGroups }),
                  ],
                );
              } else if (trimmed.length === 0) {
                success = false;
                errorCode = eligibilityTerminal ? gated.code || "NO_VERIFIED_RECIPIENTS" : null;
                errorMessage = errorCode || "No email contacts are defined in the selected contact group";
              } else {
                // Send individually and log per recipient
                const isEndpointAlert =
                  alert.alert_key &&
                  alert.alert_key.startsWith("endpoint_health:");
                const isCertRenewalFailedAlert =
                  alert.alert_key &&
                  alert.alert_key.startsWith("cert_renewal_failed:");
                const isAgentHealthAlert =
                  alert.alert_key &&
                  alert.alert_key.startsWith("agent_health:");
                let certRenewalJob = null;
                if (isCertRenewalFailedAlert) {
                  // Best-effort job lookup for the error code (zero-custody:
                  // only id, error code and retry stage, never payloads).
                  try {
                    const certJobId = alert.alert_key.split(":")[1];
                    const jobRes = await client.query(
                      RENEWAL_DELIVERY_JOB_SQL,
                      [certJobId, alert.workspace_id],
                    );
                    certRenewalJob = jobRes.rows[0] || null;
                  } catch (_err) {
                    logger.debug("Non-critical operation failed", failureMetadata(_err));
                  }
                }
                const { subject, text, html } = isDistributionAlert(alert)
                  ? buildDistributionEmailContent(alert)
                  : isEndpointAlert
                  ? buildEndpointHealthEmailContent(alert, alert)
                  : isCertRenewalFailedAlert
                    ? buildCertRenewalFailedEmailContent(alert, certRenewalJob)
                    : isAgentHealthAlert
                      ? buildAgentHealthEmailContent(alert)
                      : buildEmailContent(alert, daysLeft);
                let allOk = true;
                let emailSends = 0;
                let emailEligibilitySkips = 0;
                let verificationDeferred = Object.values(channelRecipients).some(row => row.state === "unavailable");
                channelRecipients = channelRecipients || {};
                const priorEmailSuccess = new Set(
                  priorDeliveryRows
                    .filter((row) => row.channel === "email" && row.status === "success")
                    .map((row) => String((row.metadata && row.metadata.recipient) || "").trim().toLowerCase())
                    .filter(Boolean),
                );
                for (const rcpt of trimmed) {
                  await assertStillOwnsDelivery(
                    client,
                    alert.id,
                    claimId,
                    CLAIM_MARKER_MS,
                  );
                  const liveRecipient = await recheckDestination(
                    client,
                    alert.workspace_id,
                    "email",
                    { contactId: contactIdByEmail.get(rcpt), destination: rcpt },
                  );
                  const recipientKey = String(rcpt).trim().toLowerCase();
                  if (verificationMode() === "enforce" && !liveRecipient.allowed) {
                    const liveCode = liveRecipient.code || "RECIPIENT_NOT_VERIFIED";
                    errorCode = liveCode;
                    if (liveCode === "RECIPIENT_VERIFICATION_UNAVAILABLE") {
                      verificationDeferred = true;
                      channelRecipients[recipientKey] = { state: "unavailable", code: liveCode };
                      await client.query(
                        `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                        [
                          alert.id,
                          alert.owner_user_id,
                          alert.token_id,
                          alert.workspace_id,
                          "email",
                          "failed",
                          liveCode,
                          JSON.stringify({ group_id: groupIdUsed, code: liveCode, recipient: rcpt, ...renewalAlertGroups }),
                        ],
                      );
                      continue;
                    }
                    emailEligibilitySkips += 1;
                    channelRecipients[recipientKey] = { state: "excluded", code: liveCode };
                    await client.query(
                      `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                      [
                        alert.id,
                        alert.owner_user_id,
                        alert.token_id,
                        alert.workspace_id,
                        "email",
                        "blocked",
                        errorCode,
                        JSON.stringify({ group_id: groupIdUsed, code: errorCode, recipient: rcpt, ...renewalAlertGroups }),
                      ],
                    );
                    continue;
                  }
                  if (priorEmailSuccess.has(recipientKey)) {
                    emailSends += 1;
                    channelRecipients[recipientKey] = { state: "sent" };
                    continue;
                  }
                  emailSends += 1;
                  const res = await sendEmailNotification({
                    to: rcpt,
                    subject,
                    text,
                    html,
                    onBeforeAttempt: async () => {
                      await assertStillOwnsDelivery(
                        client,
                        alert.id,
                        claimId,
                        CLAIM_MARKER_MS,
                      );
                      await deliveryState.assertRecipient(client, alert.workspace_id, "email", { contactId: contactIdByEmail.get(rcpt), destination: rcpt });
                    },
                  });
                  await client.query(
                    `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                    [
                      alert.id,
                      alert.owner_user_id,
                      alert.token_id,
                      alert.workspace_id,
                      "email",
                      res.success ? "success" : "failed",
                      res.success ? null : res.error || null,
                      JSON.stringify({
                        group_id: groupIdUsed,
                        recipient: rcpt,
                        ...renewalAlertGroups,
                      }),
                    ],
                  );
                  // Increment metric for each email delivery attempt
                  try {
                    cDelivery
                      .labels(
                        "email",
                        "email",
                        res.success ? "success" : "failed",
                      )
                      .inc();
                  } catch (_) {
                    logger.debug("Metrics recording failed", failureMetadata(_));
                  }
                  channelRecipients[recipientKey] = res.success
                    ? { state: "sent" }
                    : { state: "failed", code: res.error || "PARTIAL_FAILURE" };
                  if (!res.success) allOk = false;
                }
                if (verificationDeferred) {
                  success = false;
                  eligibilityTerminal = false;
                  errorCode = "RECIPIENT_VERIFICATION_UNAVAILABLE";
                  errorMessage = errorCode;
                } else if (emailSends === 0 && emailEligibilitySkips > 0) {
                  success = false;
                  eligibilityTerminal = true;
                  errorCode = errorCode || "NO_VERIFIED_RECIPIENTS";
                  errorMessage = errorCode;
                } else {
                  success = allOk && emailSends > 0;
                  errorMessage = success ? null : "PARTIAL_FAILURE";
                }
              }
            } else if (channel === "webhooks") {
              let webhooks = Array.isArray(alert.webhook_urls)
                ? [...alert.webhook_urls]
                : [];
              // If a group selects named webhook(s), restrict to only those; otherwise, send none
              const groupIdUsedForWebhooks = contactGroupId;
              try {
                const names = unionWebhookNames(eligibleGroups);
                if (names.length > 0) {
                  const filtered = webhooks.filter((w) =>
                    names.includes(String(w.name || "").trim()),
                  );
                  webhooks = uniqueWebhookDestinations(filtered, alert.workspace_id, { preserveInvalid: true });
                } else {
                  webhooks = [];
                }
              } catch (_err) {
                logger.debug("Non-critical operation failed", failureMetadata(_err));
              }
              if (webhooks.length === 0) {
                success = false;
                errorMessage =
                  "No webhook names defined in the selected contact group";
              } else {
                let succeededEndpoints = 0;
                let transientEndpoints = 0;
                let permanentEndpoints = 0;
                let consideredEndpoints = 0;
                let delegatedDistributionRecovery = false;
                const webhookEndpoints = {};
                const errors = [];

                // Load previously successful webhook url hashes for this alert_queue
                const priorSuccessRes = await client.query(
                  `SELECT channel, status, workspace_id, metadata
                 FROM alert_delivery_log
                 WHERE alert_queue_id = $1 AND channel = 'webhooks' AND status = 'success'
                   AND COALESCE(metadata->>'event_action', 'trigger') = 'trigger'`,
                  [alert.id],
                );
                const priorSuccess = new Set(
                  priorSuccessRes.rows
                    .map((r) => String(r.h || "").trim())
                    .filter(Boolean),
                );
                const webhookGeneration = webhookRetryGenerationFromStored(alert.channels);
                const priorPermanent = new Set(
                  webhookPermanentHashes(priorDeliveryRows, alert.channels),
                );

                for (const wh of webhooks) {
                  const kind = resolveWebhookProviderKind(wh);
                  if (kind === "pagerduty" && isDistributionAlert(alert) && alert.distributionContext?.transition === "resolved") {
                    delegatedDistributionRecovery = true;
                    continue;
                  }
                  const url = String(wh?.url || "");
                  const routingKey = String(wh?.routingKey || "");
                  const trimmedUrl = url.trim();
                  if (!trimmedUrl) {
                    consideredEndpoints += 1;
                    permanentEndpoints += 1;
                    const blankHash = crypto.createHash("sha256").update("").digest("hex");
                    webhookEndpoints[blankHash] = "permanent";
                    if (priorPermanent.has(blankHash)) continue;
                    errors.push(`${kind}: Invalid webhook URL`);
                    await client.query(
                      `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                       VALUES ($1, $2, $3, $4, 'webhooks', 'failed', $5, $6)`,
                      [
                        alert.id,
                        alert.owner_user_id,
                        alert.token_id,
                        alert.workspace_id,
                        "Invalid webhook URL",
                        JSON.stringify({
                          kind,
                          urlDomain: null,
                          urlHash: blankHash,
                          group_id: groupIdUsedForWebhooks,
                          ...renewalAlertGroups,
                          terminal: true,
                          code: "WEBHOOK_INVALID_URL",
                          retryGeneration: webhookGeneration,
                        }),
                      ],
                    );
                    continue;
                  }
                  consideredEndpoints += 1;

                  // Compute a stable hash for the URL to identify unique endpoints without storing the raw URL
                  if (kind === "pagerduty" && !alert.workspace_id) {
                    transientEndpoints += 1;
                    errors.push("pagerduty: asset_workspace_unavailable");
                    continue;
                  }
                  const urlHash = webhookDestinationId(alert.workspace_id, wh);
                  const evidence = webhookDeliveryEvidence(alert.workspace_id, wh, alert.webhook_urls, priorSuccessRes.rows);
                  if (priorSuccess.has(urlHash) || evidence === "delivered") {
                    succeededEndpoints += 1;
                    webhookEndpoints[urlHash] = "sent";
                    continue;
                  }
                  if (priorPermanent.has(urlHash)) {
                    permanentEndpoints += 1;
                    webhookEndpoints[urlHash] = "permanent";
                    continue;
                  }
                  if (evidence === "legacy_ambiguous") {
                    transientEndpoints += 1;
                    webhookEndpoints[urlHash] = "pending";
                    errors.push("pagerduty_legacy_destination_ambiguous");
                    continue;
                  }
                  if (kind === "pagerduty" && alert.alert_key?.startsWith("token_expiry:")) {
                    await assertStillOwnsDelivery(client, alert.id, claimId, CLAIM_MARKER_MS);
                    const result = await deliverPagerDutyExpiration(client, { alert, webhook: wh, send: webhookSender, deliveryState });
                    if (result.success) {
                      succeededEndpoints += 1;
                      webhookEndpoints[urlHash] = "sent";
                    } else {
                      transientEndpoints += 1;
                      webhookEndpoints[urlHash] = "pending";
                      errors.push(`pagerduty: ${result.error}`);
                    }
                    continue;
                  }
                  const name = alert.name || `Token #${alert.token_id}`;
                  const isEndpointHealthWebhook =
                    alert.alert_key &&
                    alert.alert_key.startsWith("endpoint_health:");
                  const isCertRenewalFailedWebhook =
                    alert.alert_key &&
                    alert.alert_key.startsWith("cert_renewal_failed:");
                  const isAgentHealthWebhook =
                    alert.alert_key &&
                    alert.alert_key.startsWith("agent_health:");

                  let text;
                  let tokenData;
                  let endpointTransition = null;
                  let agentTransition = null;
                  if (isEndpointHealthWebhook) {
                    const ehParts = alert.alert_key.split(":");
                    const ehTransition = ehParts[2] || "down";
                    endpointTransition = ehTransition;
                    const ehStatus =
                      ehTransition === "down" ? "DOWN" : "RECOVERED";
                    const location = alert.location || alert.name || "Unknown";
                    text =
                      location && location !== name
                        ? `Endpoint ${ehStatus}: ${name} (${location})`
                        : `Endpoint ${ehStatus}: ${name}`;
                    tokenData = {
                      type: "endpoint_health",
                      token_id: alert.token_id,
                      name: alert.name,
                      location: alert.location,
                      status: ehStatus,
                      transition: ehTransition,
                    };
                  } else if (isCertRenewalFailedWebhook) {
                    // Zero-custody: only job id, error code, cert/token name.
                    const certJobId =
                      alert.alert_key.split(":")[1] || "unknown";
                    text = `Certificate renewal failed: ${name} (job ${certJobId})`;
                    tokenData = {
                      type: "cert_renewal_failed",
                      token_id: alert.token_id,
                      name: alert.name,
                      job_id: certJobId,
                    };
                  } else if (isAgentHealthWebhook) {
                    const agentContext = getAgentHealthContext(alert);
                    agentTransition = agentContext.transition;
                    text = `Agent ${agentContext.status}: ${agentContext.agentName}`;
                    tokenData = {
                      type: "agent_health",
                      agent_name: agentContext.agentName,
                      status: agentContext.status,
                      transition: agentContext.transition,
                      impacted_certificate_count:
                        agentContext.impactedTotalCount,
                    };
                  } else {
                    const expires = alert.expiration
                      ? new Date(alert.expiration).toISOString().slice(0, 10)
                      : null;
                    const expired =
                      typeof daysLeft === "number" && daysLeft <= 0;
                    const absDays =
                      typeof daysLeft === "number"
                        ? Math.abs(daysLeft)
                        : daysLeft;
                    text = expired
                      ? `${name} expired ${absDays} day(s) ago` +
                        (expires ? ` (on ${expires})` : "") +
                        `.`
                      : `${name} expires in ${daysLeft} day(s)` +
                        (expires ? ` (on ${expires})` : "") +
                        `.`;

                    if (alert.rotation_date_source) {
                      text = `${name}: ${rotationDeadlineLabel(alert.rotation_date_source)}: ${expires}.`;
                    }
                    tokenData = {
                      token_id: alert.token_id,
                      name: alert.name,
                      type: alert.type,
                      expiration: expires,
                      ...(alert.rotation_date_source ? {
                        rotation_deadline: expires,
                        rotation_date_source: alert.rotation_date_source,
                      } : {}),
                      daysLeft: daysLeft,
                      ...(alert.renewal_url && {
                        renewal_url: alert.renewal_url,
                      }),
                    };
                  }

                  // Determine severity per user-config or default mapping
                  const computedSeverity =
                    daysLeft < 30 ? "critical" : "warning";
                  const selectedSeverity =
                    typeof wh?.severity === "string" && wh.severity
                      ? String(wh.severity).toLowerCase()
                      : isEndpointHealthWebhook
                        ? endpointTransition === "down"
                          ? "critical"
                          : "info"
                        : isCertRenewalFailedWebhook
                          ? "critical"
                          : isAgentHealthWebhook
                            ? agentTransition === "down"
                              ? "critical"
                              : "info"
                            : computedSeverity;
                  const templateTitle =
                    typeof wh?.template === "string" && wh.template
                      ? String(wh.template)
                      : null;

                  let certRenewalWebhookJob = null;
                  if (isCertRenewalFailedWebhook) {
                    try {
                      const certJobId = alert.alert_key.split(":")[1];
                      const jobRes = await client.query(
                        RENEWAL_DELIVERY_JOB_SQL,
                        [certJobId, alert.workspace_id],
                      );
                      certRenewalWebhookJob = jobRes.rows[0] || null;
                    } catch (_err) {
                      logger.debug("Non-critical operation failed", failureMetadata(_err));
                    }
                  }

                  const payload = isDistributionAlert(alert)
                    ? buildDistributionWebhookPayload(kind,alert,{routingKey,title:templateTitle || undefined})
                    : isEndpointHealthWebhook
                    ? buildEndpointHealthWebhookPayload(kind, alert, {
                        severity: selectedSeverity,
                        title: templateTitle || undefined,
                        routingKey,
                      })
                    : isAgentHealthWebhook
                      ? buildAgentHealthWebhookPayload(kind, alert, {
                          severity: selectedSeverity,
                          title: templateTitle || undefined,
                          routingKey,
                        })
                      : isCertRenewalFailedWebhook
                        ? buildCertRenewalFailedWebhookPayload(kind, alert, {
                            severity: selectedSeverity,
                            title: templateTitle || undefined,
                            routingKey,
                            job: certRenewalWebhookJob,
                          })
                      : kind === "pagerduty"
                        ? {
                            routing_key: routingKey,
                            event_action: "trigger",
                            payload: {
                              summary: templateTitle || text,
                              source: "TokenTimer",
                              severity: selectedSeverity,
                              timestamp: new Date().toISOString(),
                              custom_details: tokenData,
                            },
                          }
                        : formatPayload(kind, text, tokenData, {
                            severity: selectedSeverity,
                            title: templateTitle || undefined,
                          });
                  await assertStillOwnsDelivery(
                    client,
                    alert.id,
                    claimId,
                    CLAIM_MARKER_MS,
                  );
                  const endTimer = hLatency
                    .labels("webhooks", kind)
                    .startTimer();
                  const res = kind === "pagerduty" && isDistributionAlert(alert)
                    ? await deliverDistributionPagerDutyTrigger(client, { alert, webhook: wh, payload, send: webhookSender })
                    : await webhookSender(url, payload, kind);
                  try {
                    endTimer();
                  } catch (_) {
                    logger.debug("Metrics recording failed", failureMetadata(_));
                  }
                  if (res.skipped) {
                    succeededEndpoints += 1;
                    webhookEndpoints[urlHash] = "sent";
                    continue;
                  }
                  try {
                    cDelivery
                      .labels(
                        "webhooks",
                        kind,
                        res.success ? "success" : "failed",
                      )
                      .inc();
                  } catch (_) {
                    logger.debug("Metrics recording failed", failureMetadata(_));
                  }
                  const endpointTerminal = !res.success && webhookEndpointTerminal(res);
                  if (!res.success) {
                    errors.push(`${kind}: ${res.error}`);
                    logger.warn("webhook-send-failed", {
                      alertId: alert.id,
                      workspaceId: alert.workspace_id,
                      kind,
                      ...failureMetadata(res),
                    });
                    if (endpointTerminal) {
                      permanentEndpoints += 1;
                      webhookEndpoints[urlHash] = "permanent";
                    } else {
                      transientEndpoints += 1;
                      webhookEndpoints[urlHash] = "failed";
                    }
                  } else {
                    succeededEndpoints += 1;
                    webhookEndpoints[urlHash] = "sent";
                    priorSuccess.add(urlHash);
                  }
                  // Log each individual webhook delivery attempt
                  await client.query(
                    `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
                    [
                      alert.id,
                      alert.owner_user_id,
                      alert.token_id,
                      alert.workspace_id,
                      "webhooks",
                      res.success ? "success" : "failed",
                      res.success ? null : res.error || null,
                      JSON.stringify({
                        kind,
                        urlDomain: webhookLogDomain(url),
                        urlHash,
                        ...(kind === "pagerduty" && { destination_id: urlHash }),
                        group_id: groupIdUsedForWebhooks,
                        ...renewalAlertGroups,
                        payload_type: isDistributionAlert(alert) ? "certops_distribution" : isEndpointHealthWebhook
                          ? "endpoint_health"
                          : isCertRenewalFailedWebhook
                            ? "cert_renewal_failed"
                            : isAgentHealthWebhook
                              ? "agent_health"
                              : "token_expiry",
                        endpoint_transition: isEndpointHealthWebhook
                          ? tokenData?.transition || null
                          : null,
                        agent_transition: isAgentHealthWebhook
                          ? tokenData?.transition || null
                          : null,
                        terminal: endpointTerminal === true,
                        retryGeneration: webhookGeneration,
                        ...(res.code ? { code: res.code } : {}),
                      }),
                    ],
                  );
                }
                if (delegatedDistributionRecovery) {
                  const historical = await client.query(`SELECT destination_id,resolved_at FROM certops_distribution_pagerduty
                    WHERE workspace_id=$1 AND incident_id=$2 AND (trigger_accepted_at IS NOT NULL OR trigger_delivery_uncertain)`,
                  [alert.workspace_id,alert.distributionContext.incidentId]);
                  if (!historical.rowCount) {
                    consideredEndpoints += 1;
                    transientEndpoints += 1;
                    errors.push("pagerduty: original_trigger_unavailable");
                  }
                  for (const destination of historical.rows) {
                    consideredEndpoints += 1;
                    if (destination.resolved_at) { succeededEndpoints += 1; webhookEndpoints[destination.destination_id] = "sent"; }
                    else { transientEndpoints += 1; webhookEndpoints[destination.destination_id] = "pending"; }
                  }
                }
                success = consideredEndpoints > 0 && transientEndpoints === 0 && permanentEndpoints === 0;
                partialSuccess = succeededEndpoints > 0 && (transientEndpoints > 0 || permanentEndpoints > 0);
                channelTerminal = transientEndpoints === 0 && permanentEndpoints > 0;
                if (errors.length > 0) {
                  errorMessage = errors.join("; ");
                } else if (!success && !partialSuccess) {
                  errorMessage =
                    "Webhook delivery skipped because no endpoint was eligible";
                } else {
                  errorMessage = null;
                }
                if (errors.length > 0) {
                  webhookPartialErrors = errors.slice();
                }
                if (partialSuccess) {
                  partialWebhookFailureCount = transientEndpoints + permanentEndpoints;
                }
                deliveryEndpoints = webhookEndpoints;
              }
            } else if (channel === "whatsapp") {
              let trimmed = [];
              const groupIdUsed = contactGroupId;

              {
                // Resolve phones by querying workspace_contacts with contact_ids from group
                let contactInfos = [];
                let contactsLoaded = false;
                try {
                  const waIds = unionContactIds(
                    eligibleGroups,
                    "whatsapp_contact_ids",
                  );
                  if (waIds.length > 0) {
                    const contactsRes = await client.query(
                      `SELECT id, first_name, last_name, phone_e164 FROM workspace_contacts WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
                      [alert.workspace_id, waIds],
                    );
                    contactInfos = contactsRes.rows
                      .map((r) => ({
                        id: r.id,
                        first_name: String(r.first_name || "").trim(),
                        last_name: String(r.last_name || "").trim(),
                        phone: String(r.phone_e164 || "").trim(),
                      }))
                      .filter((c) => !!c.phone);
                  }
                  contactsLoaded = true;
                } catch (_err) {
                  logger.debug("Non-critical operation failed", failureMetadata(_err));
                }

                // Org-level soft rate limiter per minute (safety valve)
                if (WHATSAPP_RATE_PER_MIN > 0) {
                  const recent = await client.query(
                    `SELECT COUNT(*)::int AS c
                   FROM alert_delivery_log d
                  WHERE d.user_id = $1 AND d.channel = 'whatsapp' AND d.sent_at > NOW() - INTERVAL '60 seconds'`,
                    [alert.owner_user_id],
                  );
                  const recentCount = recent.rows?.[0]?.c || 0;
                  if (recentCount >= WHATSAPP_RATE_PER_MIN) {
                    success = false;
                    errorMessage = "ORG_RATE_LIMIT";
                    errorCode = "RATE_LIMIT";
                  }
                }

                const phoneRows = contactInfos
                  .filter((item) => /^\+?\d{6,15}$/.test(String(item.phone || "").trim()))
                  .map((item) => ({
                    contactId: item.id,
                    destination: String(item.phone).trim(),
                  }));
                if (contactsLoaded) currentRecipients = phoneRows.map((row) => row.destination);
                const gatedPhones = await deliveryState.recipients(
                  client,
                  alert.workspace_id,
                  "whatsapp",
                  phoneRows,
                );
                if (gatedPhones.blocked.some((row) => row.shadow)) {
                  logger.warn(
                    JSON.stringify({
                      message: "recipient-verification-shadow",
                      channel: "whatsapp",
                      workspaceId: alert.workspace_id,
                      count: gatedPhones.blocked.filter((row) => row.shadow).length,
                    }),
                  );
                }
                const selectedPhones = selectDeliverableDestinations(gatedPhones.allowed);
                trimmed = selectedPhones.destinations;
                const contactIdByPhone = selectedPhones.contactIdByDestination;
                channelRecipients = {};
                for (const row of gatedPhones.blocked) {
                  if (!row?.destination || row.shadow || trimmed.includes(row.destination)) continue;
                  channelRecipients[String(row.destination).trim()] = row.code === "RECIPIENT_VERIFICATION_UNAVAILABLE"
                    ? { state: "unavailable", code: row.code }
                    : { state: "excluded", code: row.code || "RECIPIENT_NOT_VERIFIED" };
                }
                const firstNameByPhone = new Map();
                for (const destination of trimmed) {
                  const info = contactInfos.find((item) => item.id === contactIdByPhone.get(destination));
                  firstNameByPhone.set(destination, info?.first_name || "there");
                }

                if (errorMessage === "ORG_RATE_LIMIT") {
                  // Skip sending due to throttle; log for visibility
                  success = false;
                } else if (phoneRows.length > 0 && trimmed.length === 0 && gatedPhones.enforced) {
                  const infrastructure = gatedPhones.code === "RECIPIENT_VERIFICATION_UNAVAILABLE";
                  success = false;
                  eligibilityTerminal = !infrastructure;
                  errorCode = infrastructure
                    ? "RECIPIENT_VERIFICATION_UNAVAILABLE"
                    : (gatedPhones.code || "NO_VERIFIED_RECIPIENTS");
                  errorMessage = errorCode;
                  await client.query(
                    `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                     VALUES ($1,$2,$3,$4,'whatsapp',$5,$6,$7)`,
                    [
                      alert.id,
                      alert.owner_user_id,
                      alert.token_id,
                      alert.workspace_id,
                      infrastructure ? "failed" : "blocked",
                      errorCode,
                      JSON.stringify({ group_id: groupIdUsed, code: errorCode }),
                    ],
                  );
                } else if (trimmed.length === 0) {
                  success = false;
                  errorCode = eligibilityTerminal ? gated.code || "NO_VERIFIED_RECIPIENTS" : null;
                  errorMessage = errorCode || "No WhatsApp contacts are defined in the selected contact group";
                } else {
                  const isEndpointHealthWhatsApp =
                    alert.alert_key &&
                    alert.alert_key.startsWith("endpoint_health:");
                  const isExpired =
                    typeof daysLeft === "number" && daysLeft <= 0;
                  const daysText = isExpired ? Math.abs(daysLeft) : daysLeft;
                  const rawName = String(alert.name || "").trim();
                  const name =
                    rawName || String(alert.type || alert.category || "token");
                  // Prefer WhatsApp ContentSid if configured (outside-session safe)
                  const endpointTransition = isEndpointHealthWhatsApp
                    ? String(alert.alert_key || "").split(":")[2] || "down"
                    : null;
                  const selectedContentSid = isDistributionAlert(alert)
                    ? process.env.TWILIO_WHATSAPP_ALERT_CONTENT_SID_DISTRIBUTION || null
                    : isEndpointHealthWhatsApp
                    ? endpointTransition === "down"
                      ? contentSidEndpointDown
                      : contentSidEndpointRecovered
                    : isExpired
                      ? contentSidExpired
                      : contentSidExpires;
                  if ((isEndpointHealthWhatsApp || isDistributionAlert(alert)) && !selectedContentSid) {
                    success = false;
                    errorMessage = isDistributionAlert(alert)?"WHATSAPP_DISTRIBUTION_TEMPLATE_NOT_CONFIGURED":"WHATSAPP_ENDPOINT_TEMPLATE_NOT_CONFIGURED";
                    errorCode = errorMessage;
                    try {
                      await client.query(
                        `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                        [
                          alert.id,
                          alert.owner_user_id,
                          alert.token_id,
                          alert.workspace_id,
                          "whatsapp",
                          "failed",
                          errorMessage,
                          JSON.stringify({
                            group_id: groupIdUsed,
                            reason:
                              "Set TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN and TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED in environment variables or System Settings",
                          }),
                        ],
                      );
                    } catch (_logErr) {
                      logger.debug("Delivery log write failed", {
                        ...failureMetadata(_logErr),
                      });
                    }
                  } else {
                    // Build smart details based on token type and available information
                    const buildDetails = (tokenData) => {
                      const details = [];
                      if (tokenData.rotation_date_source)
                        details.push(rotationDeadlineLabel(tokenData.rotation_date_source));
                      if (tokenData.issuer)
                        details.push(`Issuer: ${tokenData.issuer}`);
                      if (tokenData.location)
                        details.push(`Location: ${tokenData.location}`);
                      if (tokenData.used_by)
                        details.push(`Used By: ${tokenData.used_by}`);
                      if (
                        tokenData.domains &&
                        Array.isArray(tokenData.domains) &&
                        tokenData.domains.length > 0
                      ) {
                        details.push(
                          `Domains: ${tokenData.domains.join(", ")}`,
                        );
                      }
                      if (tokenData.algorithm)
                        details.push(`Algorithm: ${tokenData.algorithm}`);
                      if (tokenData.key_size)
                        details.push(`Key Size: ${tokenData.key_size} bits`);
                      if (tokenData.vendor)
                        details.push(`Vendor: ${tokenData.vendor}`);
                      if (tokenData.cost)
                        details.push(`Cost: $${tokenData.cost}`);
                      if (tokenData.serial_number)
                        details.push(`Serial: ${tokenData.serial_number}`);
                      if (tokenData.subject)
                        details.push(`Subject: ${tokenData.subject}`);
                      if (tokenData.renewal_url)
                        details.push(`Renewal URL: ${tokenData.renewal_url}`);
                      if (tokenData.renewal_date)
                        details.push(`Renewal Date: ${tokenData.renewal_date}`);
                      if (tokenData.description)
                        details.push(`Description: ${tokenData.description}`);
                      if (tokenData.notes)
                        details.push(`Notes: ${tokenData.notes}`);
                      if (tokenData.contacts)
                        details.push(`Contacts: ${tokenData.contacts}`);
                      return details.length > 0
                        ? details.join(", ")
                        : "No additional details available";
                    };

                    // Format expiration date as a long, locale-stable string (UTC)
                    const expirationDatePretty = alert.expiration
                      ? (() => {
                          try {
                            const d = new Date(alert.expiration);
                            const fmt = new Intl.DateTimeFormat("en", {
                              timeZone: "UTC",
                              weekday: "long",
                              month: "long",
                              day: "numeric",
                              year: "numeric",
                            });
                            return fmt.format(d); // e.g., "Tuesday, November 11, 2025"
                          } catch (_) {
                            return String(alert.expiration).slice(0, 10);
                          }
                        })()
                      : "";

                    const daysTextForTemplate = isExpired
                      ? String(daysText)
                      : String(daysLeft);

                    // Token expiry and endpoint health use different Twilio ContentSids;
                    // only include placeholders defined for each template (see DocsAlerts).
                    const contentVariablesBase = selectedContentSid
                      ? isDistributionAlert(alert)
                        ? distributionWhatsAppVariables(alert,contactInfos[0]?.first_name)
                        : isEndpointHealthWhatsApp
                        ? buildEndpointHealthWhatsAppTemplateVariables(
                            alert,
                            contactInfos[0]?.first_name || "User",
                          )
                        : buildTokenExpiryWhatsAppTemplateVariables({
                            recipientName:
                              contactInfos[0]?.first_name || "User",
                            tokenName: name,
                            tokenType: String(alert.type || "security"),
                            expirationDatePretty,
                            daysText: daysTextForTemplate,
                            details: buildDetails(alert),
                          })
                      : null;

                    let allOk = true;
                    let whatsAppSends = 0;
                    let whatsAppEligibilitySkips = 0;
                    let verificationDeferred = Object.values(channelRecipients).some(row => row.state === "unavailable");
                    channelRecipients = channelRecipients || {};
                    for (const rcpt of trimmed) {
                      await assertStillOwnsDelivery(
                        client,
                        alert.id,
                        claimId,
                        CLAIM_MARKER_MS,
                      );
                      const endTimerWA = hLatency
                        .labels("whatsapp", "twilio")
                        .startTimer();
                      await deliveryState.assertRecipient(client, alert.workspace_id, "whatsapp", { contactId: contactIdByPhone.get(rcpt), destination: rcpt });
                      const perRecipientBase = contentVariablesBase
                        ? {
                            ...contentVariablesBase,
                            recipient_name:
                              firstNameByPhone.get(rcpt) ||
                              contentVariablesBase.recipient_name ||
                              "there",
                          }
                        : null;
                      // Sanitize all values before send; Twilio rejects invalid ContentVariables.
                      const contentVariables = perRecipientBase
                        ? sanitizeWhatsAppTemplateVars(perRecipientBase)
                        : null;
                      const liveWhatsApp = await recheckDestination(
                        client,
                        alert.workspace_id,
                        "whatsapp",
                        { contactId: contactIdByPhone.get(rcpt), destination: rcpt },
                      );
                      if (verificationMode() === "enforce" && !liveWhatsApp.allowed) {
                        const liveCode = liveWhatsApp.code || "RECIPIENT_NOT_VERIFIED";
                        errorCode = liveCode;
                        if (liveCode === "RECIPIENT_VERIFICATION_UNAVAILABLE") {
                          verificationDeferred = true;
                          channelRecipients[String(rcpt).trim()] = { state: "unavailable", code: liveCode };
                          await client.query(
                            `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                             VALUES ($1,$2,$3,$4,'whatsapp','failed',$5,$6)`,
                            [
                              alert.id,
                              alert.owner_user_id,
                              alert.token_id,
                              alert.workspace_id,
                              liveCode,
                              JSON.stringify({ group_id: groupIdUsed, code: liveCode, recipient: rcpt }),
                            ],
                          );
                          continue;
                        }
                        whatsAppEligibilitySkips += 1;
                        channelRecipients[String(rcpt).trim()] = { state: "excluded", code: liveCode };
                        continue;
                      }
                      const priorWhatsAppSuccess = priorDeliveryRows.some((row) => (
                        row.channel === "whatsapp"
                        && row.status === "success"
                        && String((row.metadata && row.metadata.recipient) || "") === String(rcpt)
                      ));
                      if (priorWhatsAppSuccess) {
                        whatsAppSends += 1;
                        channelRecipients[String(rcpt).trim()] = { state: "sent" };
                        continue;
                      }
                      whatsAppSends += 1;
                      const res = await sendWhatsApp({
                        to: rcpt,
                        body: null,
                        contentSid: selectedContentSid,
                        contentVariables,
                        idempotencyKey: `${alert.id}:${rcpt}`,
                      });
                      try {
                        endTimerWA();
                      } catch (error) {
                        logger.warn("WhatsApp operation failed", failureMetadata(error));
                      }
                      try {
                        cDelivery
                          .labels(
                            "whatsapp",
                            "twilio",
                            res.success ? "success" : "failed",
                          )
                          .inc();
                      } catch (_) {
                        logger.debug("Metrics recording failed", failureMetadata(_));
                      }
                      await client.query(
                        `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                        [
                          alert.id,
                          alert.owner_user_id,
                          alert.token_id,
                          alert.workspace_id,
                          "whatsapp",
                          res.success ? "success" : "failed",
                          res.success ? null : res.error || null,
                          JSON.stringify({
                            group_id: groupIdUsed,
                            recipient: rcpt,
                            messageSid: res.messageSid || null,
                            contentSid: selectedContentSid,
                            payload_type: isEndpointHealthWhatsApp
                              ? "endpoint_health"
                              : "token_expiry",
                            template_kind: isEndpointHealthWhatsApp
                              ? endpointTransition === "down"
                                ? "endpoint_down"
                                : "endpoint_recovered"
                              : isExpired
                                ? "token_expired"
                                : "token_expires",
                          }),
                        ],
                      );
                      channelRecipients[String(rcpt).trim()] = res.success
                        ? { state: "sent" }
                        : { state: "failed", code: res.error || "PARTIAL_FAILURE" };
                      if (!res.success) allOk = false;
                    }
                    if (verificationDeferred) {
                      success = false;
                      eligibilityTerminal = false;
                      errorCode = "RECIPIENT_VERIFICATION_UNAVAILABLE";
                      errorMessage = errorCode;
                    } else if (whatsAppSends === 0 && whatsAppEligibilitySkips > 0) {
                      success = false;
                      eligibilityTerminal = true;
                      errorCode = errorCode || "NO_VERIFIED_RECIPIENTS";
                      errorMessage = errorCode;
                    } else {
                      success = allOk && whatsAppSends > 0;
                      errorMessage = success ? null : "PARTIAL_FAILURE";
                    }
                  }
                }
              }

              // Eligibility already recorded a blocked row. A second failed row would
              // make a later replay treat the opt-out as retryable.
              if (!success && trimmed.length === 0 && !eligibilityTerminal) {
                try {
                  await client.query(
                    `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                    [
                      alert.id,
                      alert.owner_user_id,
                      alert.token_id,
                      alert.workspace_id,
                      "whatsapp",
                      errorMessage === "ORG_RATE_LIMIT" ? "deferred" : "failed",
                      errorMessage,
                      JSON.stringify({ group_id: groupIdUsed }),
                    ],
                  );
                } catch (error) {
                  logger.warn("WhatsApp operation failed", failureMetadata(error));
                }
                try {
                  cDelivery
                    .labels(
                      "whatsapp",
                      "whatsapp",
                      errorMessage === "ORG_RATE_LIMIT" ? "deferred" : "failed",
                    )
                    .inc();
                } catch (_) {
                  logger.debug("Metrics recording failed", failureMetadata(_));
                }
              }
            }
          } catch (e) {
            // Ownership loss must abort the whole row, not degrade into a
            // per-channel failure that still continues other recipients/channels.
            if (e instanceof DeliveryOwnershipLostError) throw e;
            success = false;
            errorMessage = e.message;
            if (e.message === "RECIPIENT_VERIFICATION_UNAVAILABLE") errorCode = e.message;
            logger.error("Alert channel delivery failed", {
              alertId: alert.id,
              workspaceId: alert.workspace_id,
              channel,
              ...failureMetadata(e),
            });
            // Catch-all: if an exception occurred during WhatsApp processing, log it
            if (channel === "whatsapp") {
              try {
                await client.query(
                  `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
                  [
                    alert.id,
                    alert.owner_user_id,
                    alert.token_id,
                    alert.workspace_id,
                    "whatsapp",
                    "failed",
                    e.message,
                  ],
                );
              } catch (error) {
                logger.warn("WhatsApp operation failed", failureMetadata(error));
              }
              try {
                cDelivery.labels("whatsapp", "whatsapp", "failed").inc();
              } catch (_) {
                logger.debug("Metrics recording failed", failureMetadata(_));
              }
            }
          }

          // Log delivery attempt (per-channel). For webhooks, WhatsApp, and email we already insert per-endpoint/per-recipient rows.
          // Skip the extra per-channel summary for these.
          if (
            channel !== "webhooks" &&
            channel !== "email" &&
            channel !== "whatsapp"
          ) {
            const endTimer = hLatency.labels(channel, channel).startTimer();
            await client.query(
              `INSERT INTO alert_delivery_log (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
              [
                alert.id,
                alert.owner_user_id,
                alert.token_id,
                alert.workspace_id,
                channel,
                success ? "success" : "failed",
                errorMessage,
              ],
            );
            try {
              endTimer();
            } catch (_err) {
              logger.debug("Non-critical operation failed", failureMetadata(_err));
            }
          }

          deliveryResults.push({
            channel,
            success,
            errorMessage,
            errorCode,
            eligibilityTerminal,
            terminal: channelTerminal || eligibilityTerminal,
            partialSuccess,
            endpoints: deliveryEndpoints,
            recipients: channelRecipients,
            currentRecipients,
          });
          // If WhatsApp failed and it's not a soft throttle, consider it permanent and block the queue entry
          const verificationUnavailable = String(errorCode || "") === "RECIPIENT_VERIFICATION_UNAVAILABLE"
            || (channelRecipients && Object.values(channelRecipients).some((row) => row && row.state === "unavailable"));
          if (
            channel === "whatsapp" &&
            !success &&
            !eligibilityTerminal &&
            !verificationUnavailable &&
            errorMessage !== "ORG_RATE_LIMIT" &&
            String(errorCode || "").toUpperCase() !== "RATE_LIMIT"
          ) {
            whatsappPermanentFailure = true;
          }
          // Note: Email and webhooks metrics are already incremented in their respective channel handlers above.
          // Only increment metrics here for other channels (e.g., slack, discord) that don't have dedicated handlers.
          if (channel !== "webhooks" && channel !== "email") {
            try {
              cDelivery
                .labels(channel, channel, success ? "success" : "failed")
                .inc();
            } catch (_) {
              logger.debug("Metrics recording failed", failureMetadata(_));
            }
          }
          if (!success) {
            allSucceeded = false;
          }
          if (!success && !eligibilityTerminal) {
            if (channel === "email") {
              newAttemptsEmail += 1;
              let ms = computeCooldownMs(newAttemptsEmail);
              // If rate-limited, enforce a visible cooldown even on first failures
              if (
                (errorCode && String(errorCode).includes("RATE_LIMIT")) ||
                /rate[- ]?limit|maximum number of sent emails/i.test(
                  String(errorMessage || ""),
                )
              ) {
                // At least 60 minutes cooldown to avoid hammering provider
                ms = Math.max(ms, 60 * 60 * 1000);
              }
              if (ms > 0) {
                const ts = new Date(Date.now() + ms);
                if (!nextAttemptTimestamp || ts > nextAttemptTimestamp)
                  nextAttemptTimestamp = ts;
              }
            } else if (channel === "webhooks") {
              newAttemptsWebhooks += 1;
              const ms = computeCooldownMs(newAttemptsWebhooks);
              if (ms > 0) {
                const ts = new Date(Date.now() + ms);
                if (!nextAttemptTimestamp || ts > nextAttemptTimestamp)
                  nextAttemptTimestamp = ts;
              }
            } else if (channel === "whatsapp") {
              newAttemptsWhatsApp += 1;
              let ms = computeCooldownMs(newAttemptsWhatsApp);
              // If org-level rate-limited, use a short cooldown (60-90 seconds) instead of exponential backoff
              if (
                errorMessage === "ORG_RATE_LIMIT" ||
                errorCode === "RATE_LIMIT"
              ) {
                // Retry in 60-90 seconds (per-minute rate limit)
                ms = process.env.NODE_ENV === "test" ? 2000 : 75 * 1000;
              }
              if (ms > 0) {
                const ts = new Date(Date.now() + ms);
                if (!nextAttemptTimestamp || ts > nextAttemptTimestamp)
                  nextAttemptTimestamp = ts;
              }
            }
            try {
              cRetry.labels(channel, "auto").inc();
            } catch (_) {
              logger.debug("Metrics recording failed", failureMetadata(_));
            }
          } else if (success) {
            if (channel === "email") newAttemptsEmail = 0;
            if (channel === "webhooks") newAttemptsWebhooks = 0;
            if (channel === "whatsapp") newAttemptsWhatsApp = 0;
          }
        }

        // If webhooks channel present and at least one endpoint succeeded, don't force overall failure.
        // Only force failure if all webhook endpoints failed (webhookSuccess === false) which is already
        // reflected in the channel result above. Here we avoid overriding a true allSucceeded due to partials.
        // allSucceeded remains as computed from per-channel success values.

        // Queue status comes from one disposition: sent, partial, failed, or blocked.
        const reachedMaxAttempts =
          MAX_ATTEMPTS_PER_CHANNEL > 0 &&
          (newAttemptsEmail >= MAX_ATTEMPTS_PER_CHANNEL ||
            newAttemptsWebhooks >= MAX_ATTEMPTS_PER_CHANNEL ||
            newAttemptsWhatsApp >= MAX_ATTEMPTS_PER_CHANNEL);
        const priorLedger = deliveryState.parse(alert.channels);
        const settlementChannels = priorLedger && !priorLedger.legacy
          ? [...new Set([...(deliveryState.channels(alert.channels) || []), ...liveChannels])]
          : liveChannels;
        const settlement = mergeDeliveryAttempt({
          prior: alert.channels,
          logRows: priorDeliveryRows,
          attempted: deliveryResults,
          liveChannels: settlementChannels,
        });
        const deliveryOutcome = queueDeliveryOutcome(settlement.results, {
          hasPartialIssues: false,
          whatsappPermanentFailure,
          reachedMaxAttempts,
        });
        const newStatus = deliveryOutcome.status;

        const attempts = alert.attempts + 1;
        let errorMessages = deliveryResults
          .filter((r) => !r.success)
          .map((r) => `${r.channel}: ${r.errorMessage}`)
          .join("; ");
        // If all channels succeeded but webhooks had partial failures, still surface them in error_message
        if (allSucceeded && webhookPartialErrors.length > 0) {
          const partialMsg = `webhooks(partial): ${webhookPartialErrors.join("; ")}`;
          errorMessages = errorMessages
            ? `${errorMessages}; ${partialMsg}`
            : partialMsg;
        }

        let queuePersisted = false;
        if (newStatus === "sent") {
          const sentRes = await client.query(
            `UPDATE alert_queue 
           SET status = $1, attempts = $2, last_attempt = NOW(), error_message = $3, updated_at = NOW(),
               attempts_email = $5, attempts_webhooks = $6, attempts_whatsapp = $7, next_attempt_at = NULL,
               channels = $9, delivery_claim_id = NULL
           WHERE id = $4 AND delivery_claim_id = $8`,
            [
              newStatus,
              attempts,
              errorMessages || null,
              alert.id,
              newAttemptsEmail,
              newAttemptsWebhooks,
              newAttemptsWhatsApp,
              claimId,
              JSON.stringify(settlement.ledger),
            ],
          );
          if (sentRes.rowCount === 0) {
            logger.warn(
              "Skipped sent terminal write: another worker took ownership",
              { alertId: alert.id },
            );
          } else {
            queuePersisted = true;
          }
          if (queuePersisted && alert.workspace_id) {
            await resolveOperationalNotification(
              client,
              alert.workspace_id,
              `delivery_blocked:${alert.id}`,
            );
            await resolveOperationalNotification(
              client,
              alert.workspace_id,
              `delivery_degraded:${alert.id}`,
            );
          }
        } else {
          if (deliveryOutcome.retry && !nextAttemptTimestamp && process.env.NODE_ENV === "test") {
            nextAttemptTimestamp = new Date(Date.now() + 1000);
          }
          if (reachedMaxAttempts) {
            nextAttemptTimestamp = null;
            errorMessages = errorMessages
              ? `${errorMessages}; MAX_ATTEMPTS`
              : "MAX_ATTEMPTS";
            try {
              await writeAlertAudit(client, alert, {
                subjectUserId: alert.user_id,
                action: "ALERT_BLOCKED_MAX_ATTEMPTS",
                targetId: alert.token_id,
                metadata: {
                  days: alert.threshold_days,
                  attempts_email: newAttemptsEmail,
                  attempts_webhooks: newAttemptsWebhooks,
                  attempts_whatsapp: newAttemptsWhatsApp,
                  workspace_name: alert.workspace_name,
                  token_name: alert.name,
                  contact_group_id: contactGroupId,
                  contact_group_name: contactGroupName,
                },
              });
            } catch (error) {
              logger.warn("WhatsApp operation failed", failureMetadata(error));
            }
          }
          const failedChannels = deliveryOutcome.channels;
          const channelsToStore = settlement.ledger;
          const blockDueToWhatsApp = whatsappPermanentFailure === true;
          const blockDueToEligibility = deliveryOutcome.notifyUnverified
            && !blockDueToWhatsApp
            && !reachedMaxAttempts;
          if (blockDueToEligibility && !deliveryOutcome.retry) {
            const eligibilityCode = deliveryOutcome.code === "RECIPIENT_OPTED_OUT"
              ? "RECIPIENT_OPTED_OUT"
              : "NO_VERIFIED_RECIPIENTS";
            errorMessages = errorMessages
              ? `${errorMessages}; ${eligibilityCode}`
              : eligibilityCode;
          }
          if (deliveryOutcome.notifyProviderTerminal && !blockDueToWhatsApp) {
            errorMessages = errorMessages
              ? `${errorMessages}; PERMANENT_DELIVERY_FAILURE`
              : "PERMANENT_DELIVERY_FAILURE";
          }
          let finalNextAttempt = deliveryOutcome.retry ? nextAttemptTimestamp : null;
          if (blockDueToWhatsApp) {
            if (settlement) channelsToStore.retry = [];
            finalNextAttempt = null;
            if (errorMessages)
              errorMessages = `${errorMessages}; WHATSAPP_PERMANENT_FAILURE`;
            else errorMessages = "WHATSAPP_PERMANENT_FAILURE";
            try {
              await writeAlertAudit(client, alert, {
                subjectUserId: alert.user_id,
                action: "ALERT_BLOCKED_WHATSAPP_ERROR",
                targetId: alert.token_id,
                channel: "whatsapp",
                metadata: {
                  days: alert.threshold_days,
                  workspace_name: alert.workspace_name,
                  token_name: alert.name,
                  contact_group_id: contactGroupId,
                  contact_group_name: contactGroupName,
                },
              });
            } catch (error) {
              logger.warn("WhatsApp operation failed", failureMetadata(error));
            }
          }
          const terminalRes = await client.query(
            `UPDATE alert_queue 
           SET status = $1, attempts = $2, last_attempt = NOW(), error_message = $3, updated_at = NOW(), channels = $5,
               attempts_email = $6, attempts_webhooks = $7, attempts_whatsapp = $8, next_attempt_at = $9,
               delivery_claim_id = NULL
           WHERE id = $4 AND delivery_claim_id = $10`,
            [
              newStatus,
              attempts,
              errorMessages || null,
              alert.id,
              JSON.stringify(channelsToStore),
              newAttemptsEmail,
              newAttemptsWebhooks,
              newAttemptsWhatsApp,
              finalNextAttempt ? finalNextAttempt.toISOString() : null,
              claimId,
            ],
          );
          if (terminalRes.rowCount === 0) {
            logger.warn(
              "Skipped failed/blocked terminal write: another worker took ownership",
              { alertId: alert.id },
            );
          } else {
            queuePersisted = true;
          }
          if (queuePersisted && blockDueToEligibility && alert.workspace_id) {
            await raiseOperationalNotification(client, {
              workspaceId: alert.workspace_id,
              tokenId: alert.token_id,
              category: "delivery",
              type: "delivery_unverified_recipients",
              severity: "warning",
              dedupeKey: `delivery_unverified:${alert.workspace_id}`,
              title: `Alerts need verified recipients: ${incidentAssetLabel(alert)}`,
              message: deliveryOutcome.code === "RECIPIENT_OPTED_OUT"
                ? "Email or WhatsApp was not sent because the recipient opted out."
                : (newStatus === "blocked"
                  ? "Email or WhatsApp delivery was not sent because no recipient has confirmed that destination."
                  : "Some Email or WhatsApp recipients were skipped because they have not confirmed that destination."),
              metadata: {
                alert_queue_id: alert.id,
                reason: "no_verified_recipients",
                workspace_name: alert.workspace_name,
                token_name: alert.name,
              },
            });
          }
          if (
            terminalRes.rowCount > 0
            && deliveryOutcome.notifyProviderTerminal
            && !blockDueToWhatsApp
            && alert.workspace_id
          ) {
            await raiseOperationalNotification(client, {
              workspaceId: alert.workspace_id,
              tokenId: alert.token_id,
              category: "delivery",
              type: "delivery_webhook_permanent",
              severity: "warning",
              dedupeKey: `delivery_webhook_permanent:${alert.id}`,
              title: `Webhook delivery failed: ${incidentAssetLabel(alert)}`,
              message: "A webhook endpoint rejected the alert. That endpoint is not retried until it is fixed and the channel is retried.",
              metadata: {
                alert_queue_id: alert.id,
                reason: "webhook_permanent_failure",
                workspace_name: alert.workspace_name,
                token_name: alert.name,
              },
            });
          }
          if (terminalRes.rowCount > 0 && (reachedMaxAttempts || blockDueToWhatsApp)) {
            await raiseDeliveryBlockedIncident(
              client,
              alert,
              errorMessages || "Maximum delivery attempts reached",
              failedChannels,
              blockDueToWhatsApp
                ? "whatsapp_permanent_failure"
                : "max_attempts",
              {
                email: newAttemptsEmail,
                webhooks: newAttemptsWebhooks,
                whatsapp: newAttemptsWhatsApp,
              },
            );
          } else if (
            terminalRes.rowCount > 0 &&
            alert.workspace_id &&
            !isPlanLimitError(errorMessages) &&
            (newAttemptsEmail >= DEGRADED_ATTEMPTS_THRESHOLD ||
              newAttemptsWebhooks >= DEGRADED_ATTEMPTS_THRESHOLD ||
              newAttemptsWhatsApp >= DEGRADED_ATTEMPTS_THRESHOLD)
          ) {
            await raiseOperationalNotification(client, {
              workspaceId: alert.workspace_id,
              tokenId: alert.token_id,
              category: "delivery",
              type: "delivery_degraded",
              severity: "warning",
              // The later blocked state updates this same incident row and
              // the escalation trigger makes a read warning unread again.
              dedupeKey: `delivery_blocked:${alert.id}`,
              title: `Delivery retrying: ${incidentAssetLabel(alert)}`,
              message: errorMessages || "Delivery attempts are still failing",
              metadata: {
                alert_queue_id: alert.id,
                failed_channels: failedChannels,
                attempts_email: newAttemptsEmail,
                attempts_webhooks: newAttemptsWebhooks,
                attempts_whatsapp: newAttemptsWhatsApp,
                ...(nextAttemptTimestamp
                  ? { next_attempt_at: nextAttemptTimestamp.toISOString() }
                  : {}),
                workspace_name: alert.workspace_name,
                token_name: alert.name,
              },
            });
          }
          if (!reachedMaxAttempts && nextAttemptTimestamp) {
            try {
              await writeAlertAudit(client, alert, {
                subjectUserId: alert.user_id,
                action: "ALERT_RETRY_SCHEDULED",
                targetId: alert.token_id,
                metadata: {
                  days: alert.threshold_days,
                  next_attempt_at: nextAttemptTimestamp.toISOString(),
                  channels_to_retry: deliveryOutcome.channels,
                  workspace_name: alert.workspace_name,
                  token_name: alert.name,
                  contact_group_id: contactGroupId,
                  contact_group_name: contactGroupName,
                },
              });
            } catch (_err) {
              logger.debug("Non-critical operation failed", failureMetadata(_err));
            }
          }
        }

        if (queuePersisted) {
          logger.info("Alert delivery status saved", {
            alertId: alert.id,
            status: newStatus,
          });
        }

        if (queuePersisted && partialWebhookFailureCount > 0) {
          try {
            await writeAlertAudit(client, alert, {
              subjectUserId: alert.user_id,
              action: "ALERT_PARTIAL_SUCCESS",
              targetId: alert.token_id,
              channel: "webhooks",
              metadata: {
                channel: "webhooks",
                failed_webhook_count: partialWebhookFailureCount,
                queue_status: newStatus,
                workspace_name: alert.workspace_name,
                token_name: alert.name,
                contact_group_id: contactGroupId,
                contact_group_name: contactGroupName,
              },
            });
          } catch (error) {
            logger.warn("Partial webhook audit write failed", {
              alertId: alert.id,
              code: error.code,
            });
          }
        }

        if (newStatus === "sent") {
          sent++;
          await writeAlertAudit(client, alert, {
            subjectUserId: alert.user_id,
            action: "ALERT_SENT",
            targetId: alert.token_id,
            metadata: {
              days: alert.threshold_days,
              channels: finalChannels,
              workspace_name: alert.workspace_name,
              token_name: alert.name,
              contact_group_id: contactGroupId,
              contact_group_name: contactGroupName,
            },
          });
        } else {
          failed++;
          await writeAlertAudit(client, alert, {
            subjectUserId: alert.user_id,
            action: "ALERT_SEND_FAILED",
            targetId: alert.token_id,
            metadata: {
              days: alert.threshold_days,
              error: errorMessages,
              attempts,
              workspace_name: alert.workspace_name,
              token_name: alert.name,
              contact_group_id: contactGroupId,
              contact_group_name: contactGroupName,
            },
          });
        }
      } catch (ownershipErr) {
        if (!(ownershipErr instanceof DeliveryOwnershipLostError)) {
          throw ownershipErr;
        }
        // Another worker reclaimed mid-row. Abort further external sends;
        // any terminal write below would also no-op on claim_id mismatch.
        logger.warn(
          "Aborting alert delivery: ownership lost mid-row (lease expired / reclaimed)",
          { alertId: alert.id },
        );
        continue;
      }
    }
  });

  // The alert queue excludes terminal plan-limited rows.
  try {
    await withClient(raiseTerminalPlanLimitedIncidents);
  } catch (err) {
    logger.warn("Plan-limited incident sweep failed", failureMetadata(err));
  }

  // Reconcile stale bell incidents even when no ordinary queue row was claimed.
  if (
    Date.now() - lastDeliveryIncidentReconcileAt >=
    DELIVERY_INCIDENT_RECONCILE_INTERVAL_MS
  ) {
    lastDeliveryIncidentReconcileAt = Date.now();
    try {
      await withClient(reconcileStaleDeliveryIncidents);
    } catch (err) {
      logger.warn("Delivery incident reconciliation failed", {
        ...failureMetadata(err),
      });
    }
  }

  // The alert queue excludes terminal blocked rows. Sweep their unsent incident
  // emails independently, including on runs with no claimable alerts.
  if (
    Date.now() - lastOperationalEmailSweepAt >=
    OPERATIONAL_EMAIL_SWEEP_INTERVAL_MS
  ) {
    lastOperationalEmailSweepAt = Date.now();
    try {
      await withClient((client) =>
        retryPendingOperationalIncidentEmails(client, incidentEmailSender),
      );
    } catch (err) {
      logger.warn("Operational incident email retry sweep failed", {
        ...failureMetadata(err),
      });
    }
  }

  const durationMs = Date.now() - startedAt;
  logger.info(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      message: "alert-delivery-worker-finished",
      processed,
      sent,
      failed,
      durationMs,
    }),
  );

  // Update gauges at end of run (best-effort)
  try {
    // Note: new clients here for simplicity; this is end-of-process anyway
    await withClient(async (client) => {
      const pending = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='pending'`,
      );
      const failedQ = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='failed'`,
      );
      const blocked = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='blocked'`,
      );
      gQueueDepth.labels("pending").set(pending.rows[0].c || 0);
      gQueueDepth.labels("failed").set(failedQ.rows[0].c || 0);
      gQueueDepth.labels("blocked").set(blocked.rows[0].c || 0);
      const dueNow = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE (status IS NULL OR status IN ('pending','failed')) AND due_date <= CURRENT_DATE AND (next_attempt_at IS NULL OR next_attempt_at <= NOW())`,
      );
      gQueueDueNow.set(dueNow.rows[0].c || 0);
      const cooldown = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE next_attempt_at > NOW()`,
      );
      gCooldownInEffect.set(cooldown.rows[0].c || 0);

      // Update global monthly channel usage gauges (email, webhooks, whatsapp)
      const usage = await client.query(
        `SELECT channel, COUNT(*)::int AS c
           FROM alert_delivery_log
          WHERE status='success'
            AND date_trunc('month', sent_at AT TIME ZONE 'UTC') = date_trunc('month', NOW() AT TIME ZONE 'UTC')
          GROUP BY channel`,
      );
      for (const r of usage.rows) {
        try {
          gMonthlyChannelUsage.labels(String(r.channel)).set(r.c || 0);
        } catch (_err) {
          logger.warn("DB operation failed", failureMetadata(_err));
        }
      }

      // Track last successful delivery timestamp from DB (used by ZeroSends48h alert)
      const lastSuccessRes = await client.query(
        `SELECT EXTRACT(EPOCH FROM MAX(sent_at))::bigint AS ts
           FROM alert_delivery_log
          WHERE status = 'success'`,
      );
      try {
        const ts = lastSuccessRes.rows[0]?.ts;
        if (ts) gDeliveryLastSuccessUnix.set(Number(ts));
      } catch (_err) {
        logger.debug("Metrics recording failed", failureMetadata(_err));
      }
    });
  } catch (_) {
    logger.debug("Metrics recording failed", failureMetadata(_));
  }

  // Only close pool for one-shot execution. Long-running runners keep it open.
  if (closePool && !isShuttingDown) {
    try {
      await pool.end();
    } catch (err) {
      logger.error(
        JSON.stringify({
          level: "ERROR",
          message: "delivery-worker-pool-end-error",
          ...failureMetadata(err),
        }),
      );
    }
  }

  try {
    gRunnerUp.labels("delivery-worker").set(1);
  } catch (_) {
    logger.debug("Metrics recording failed", failureMetadata(_));
  }
  try {
    await pushMetrics("delivery-worker");
  } catch (_) {
    logger.debug("Metrics recording failed", failureMetadata(_));
  }
}

// Run delivery worker if this file is executed directly
if (isNodeEntrypoint(import.meta.url)) {
  warnIfNodeUseEnvProxyUnsupported();
  logger.info(JSON.stringify({ message: "recipient verification mode", ...describeEnforcement() }));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  deliveryWorkerJob().catch(async () => {
    try {
      if (!isShuttingDown) {
        await pool.end();
      }
    } catch (err) {
      logger.error(
        JSON.stringify({
          level: "ERROR",
          message: "delivery-worker-error-cleanup-failed",
          ...failureMetadata(err),
        }),
      );
    }
    process.exit(1);
  });
}
