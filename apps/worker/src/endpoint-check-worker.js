import { isAllowedOutboundUrl, OUTBOUND_POLICY_DENIED } from "@tokentimer/config/network";
/**
 * Endpoint (SSL) Check Worker
 *
 * Periodically checks endpoint monitors for:
 * 1. SSL certificate changes (updates linked token expiration)
 * 2. Health checks (HTTP status, response time)
 * 3. Queues alerts for unhealthy endpoints or expiring certs
 */

import { pool, withClient } from "./db.js";
import { isNodeEntrypoint } from "./is-node-entrypoint.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import { failureMetadata } from "./failure-metadata.js";
import { logger, runWorkerJob } from "./logger.js";
import tls from "tls";
import https from "https";
import http from "http";
import { X509Certificate, randomUUID } from "node:crypto";
import { createRequire } from "module";
import {
  resolveContactGroupsForAsset,
  hasEmailContacts,
  hasWhatsAppContacts,
  hasWebhookNames,
  getWebhookNames,
} from "./shared/contactGroups.js";
import { loadAssignedGroupIds } from "./shared/replaceAssetContactGroups.js";
import groupReach from "../../../packages/recipient-verification/groupReach.js";
import { adoptOrCreateMonitorToken } from "./shared/adoptOrCreateMonitorToken.js";

const require = createRequire(import.meta.url);
const {
  bridgeEndpointCertificateObservation,
} = require("../../api/services/certops/monitorBridge.js");
const {
  shouldDeferCsrMonitorTokenUpdate,
} = require("../../api/services/certops/csrWorkflow.js");
const {
  evaluateCertOpsMonitorBridgeGate,
} = require("../../api/services/certops/bridgeGates.js");

function formatDateYmd(date) {
  if (!date) return null;
  const d = new Date(date);
  if (isNaN(d.getTime())) return null;
  return d.toISOString().split("T")[0];
}

function fetchSSLCert(hostname, port = 443) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        // Probe only: expired or privately-issued certs must still be readable.
        // codeql[js/disabling-certificate-validation]
        rejectUnauthorized: false,
        timeout: 15000,
      },
      () => {
        const peerCert = socket.getPeerCertificate(true);
        socket.destroy();
        resolve(peerCert);
      },
    );
    socket.on("error", reject);
    socket.on("timeout", () => {
      socket.destroy();
      reject(
        Object.assign(new Error("TLS connection timeout"), { code: "ETIMEDOUT" }),
      );
    });
  });
}

function checkHealth(url) {
  const startTime = Date.now();
  const parsedUrl = new URL(url);
  const client = parsedUrl.protocol === "https:" ? https : http;

  return new Promise((resolve) => {
    const req = client.get(
      url,
      // Probe only: health of the monitored URL, not a trust decision.
      // codeql[js/disabling-certificate-validation]
      { timeout: 15000, rejectUnauthorized: false },
      (response) => {
        const responseMs = Date.now() - startTime;
        const statusCode = response.statusCode;
        // Consume response to free socket
        response.resume();
        resolve({
          status:
            statusCode >= 200 && statusCode < 400 ? "healthy" : "unhealthy",
          statusCode,
          error: statusCode >= 400 ? `HTTP ${statusCode}` : null,
          responseMs,
        });
      },
    );
    req.on("error", (err) => {
      resolve({
        status: "error",
        statusCode: null,
        error: err.message,
        errorCode: failureMetadata(err).errorCode,
        responseMs: Date.now() - startTime,
      });
    });
    req.on("timeout", () => {
      req.destroy();
      resolve({
        status: "error",
        statusCode: null,
        error: "Request timeout",
        errorCode: "ETIMEDOUT",
        responseMs: Date.now() - startTime,
      });
    });
  });
}

/**
 * Queue an endpoint health alert into alert_queue for delivery.
 *
 * Full alert strategy (sequential):
 *
 *   1. The endpoint-check-worker detects STATE TRANSITIONS:
 *        healthy -> unhealthy/error   => queue a "down" alert
 *        unhealthy/error -> healthy   => queue a "recovered" alert (only if a "down" was sent)
 *        NULL -> anything             => no alert (first check, no baseline)
 *        same -> same                 => no alert (no transition)
 *
 *   2. Alert keys use NO date so there is exactly ONE row per endpoint per type:
 *        down:      endpoint_health:<id>:down
 *        recovered: endpoint_health:<id>:recovered
 *      This prevents duplicate alerts. A new "down" can only be queued after the
 *      previous "down" row is cleaned up (which happens on recovery).
 *
 *   3. The delivery worker gates "down" alerts on alert_after_failures:
 *      - If consecutive_failures < alert_after_failures, skip (defer to next run).
 *      - If consecutive_failures == 0 (endpoint recovered before threshold), discard.
 *      - Once consecutive_failures >= alert_after_failures, deliver the alert.
 *
 *   4. Recovery alerts are only queued if a "down" alert was previously SENT
 *      (status='sent' in alert_queue). If the "down" was never delivered (e.g. endpoint
 *      recovered before threshold), recovery is NOT sent because the user was never
 *      told it was down.
 *
 *   5. On recovery, the old "down" row is deleted so the next outage can queue fresh.
 */
async function queueEndpointAlert(
  client,
  domain,
  status,
  health,
  transitionType,
) {
  const { id, token_id, workspace_id } = domain;
  const monitorRef = { monitorId: id, workspaceId: workspace_id };
  if (!token_id) {
    logger.warn("Skipping endpoint alert without a linked asset", monitorRef);
    return;
  }

  // A malformed legacy URL is a skipped alert, not a storage failure.
  try {
    new URL(domain.url);
  } catch {
    return;
  }

  try {
    const downKey = `endpoint_health:${id}:down`;
    const recoveredKey = `endpoint_health:${id}:recovered`;
    const alertKey = transitionType === "down" ? downKey : recoveredKey;

    // --- Recovery: only notify if a "down" alert was actually delivered ---
    if (transitionType === "recovered") {
      const sentDown = await client.query(
        "SELECT id FROM alert_queue WHERE alert_key = $1 AND status = 'sent'",
        [downKey],
      );
      // Clean up the old "down" row regardless (so next outage can queue a new one)
      await client.query("DELETE FROM alert_queue WHERE alert_key = $1", [
        downKey,
      ]);

      if (sentDown.rows.length === 0) {
        // "down" was never delivered (recovered before threshold or still pending)
        // No point telling the user it recovered if they were never told it was down
        logger.info("Skipping recovery alert because the down alert was never delivered", monitorRef);
        return;
      }
      // Also clean up any previous "recovered" row so we can insert a fresh one
      await client.query("DELETE FROM alert_queue WHERE alert_key = $1", [
        recoveredKey,
      ]);
    }

    // --- Down: check if one is already queued/pending ---
    if (transitionType === "down") {
      const existing = await client.query(
        "SELECT id FROM alert_queue WHERE alert_key = $1",
        [alertKey],
      );
      if (existing.rows.length > 0) return; // already queued
    }

    // Resolve workspace user (owner/admin) for the alert
    const userRes = await client.query(
      `SELECT wm.user_id FROM workspace_memberships wm
       WHERE wm.workspace_id = $1 AND wm.role = 'admin'
       LIMIT 1`,
      [workspace_id],
    );
    if (userRes.rows.length === 0) return;
    const userId = userRes.rows[0].user_id;

    // Resolve channels using join-table membership (single-shot: all resolved groups).
    const settingsRes = await client.query(
      "SELECT email_alerts_enabled, contact_groups, default_contact_group_id, webhook_urls FROM workspace_settings WHERE workspace_id = $1",
      [workspace_id],
    );
    const settings = settingsRes.rows[0] || {};
    let assignedIds = [];
    try {
      assignedIds = await loadAssignedGroupIds({
        client,
        kind: "token",
        assetId: token_id,
        workspaceId: workspace_id,
      });
    } catch (_tokenErr) {
      logger.debug("Failed to resolve token contact groups", {
        tokenId: token_id,
        ...failureMetadata(_tokenErr),
      });
    }

    const resolvedGroups = resolveContactGroupsForAsset({
      contactGroups: settings.contact_groups,
      assignedIds,
      defaultContactGroupId: settings.default_contact_group_id,
      unreachableGroups: await groupReach.unreachableGroupsForAsset(client, {
        workspaceId: workspace_id,
        settings,
        assignedIds,
      }),
    });

    const channels = [];
    if (
      settings.email_alerts_enabled !== false &&
      resolvedGroups.some(hasEmailContacts)
    ) {
      channels.push("email");
    }

    const selectedWebhookNames = [];
    const seenWebhookNames = new Set();
    for (const group of resolvedGroups) {
      if (!hasWebhookNames(group)) continue;
      for (const name of getWebhookNames(group)) {
        if (!name || seenWebhookNames.has(name)) continue;
        seenWebhookNames.add(name);
        selectedWebhookNames.push(name);
      }
    }
    if (selectedWebhookNames.length > 0) {
      const workspaceWebhooks = Array.isArray(settings.webhook_urls)
        ? settings.webhook_urls
        : [];
      const matchingWebhookCount = workspaceWebhooks.filter((webhook) =>
        selectedWebhookNames.includes(String(webhook?.name || "").trim()),
      ).length;
      if (matchingWebhookCount > 0) {
        channels.push("webhooks");
      }
    }

    if (resolvedGroups.some(hasWhatsAppContacts)) {
      channels.push("whatsapp");
    }

    if (channels.length === 0) return;

    const inserted = await client.query(
      `INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
       VALUES ($1, $2, $3, $4, CURRENT_DATE, $5::jsonb, 'pending') RETURNING id`,
      [
        userId,
        token_id,
        alertKey,
        0, // threshold_days not applicable for health alerts, use 0
        JSON.stringify(channels),
      ],
    );

    return inserted.rows[0].id;
  } catch (error) {
    logger.error("Failed to queue endpoint alert", {
      ...monitorRef,
      ...failureMetadata(error),
    });
    // Roll back the transition too, so the next probe can notify once.
    throw error;
  }
}

function runEndpointChecks() {
  return runWorkerJob("endpoint-check", checkDueEndpoints);
}

async function checkDueEndpoints() {
  logger.info("Endpoint check worker started");

  // Owner identity for this run's claims. Lease renewals and releases are
  // conditional on still holding this claim id, so a worker whose lease
  // expired and was taken over cannot clear or extend the new owner's lease.
  const claimId = randomUUID();

  await withClient(async (client) => {
    // Claim-then-commit: hold the FOR UPDATE SKIP LOCKED locks only for a
    // short claim transaction, mark the claimed rows via check_claimed_until
    // (a dedicated concurrency lease) plus check_claim_id (owner identity)
    // so a concurrent worker's claim predicate skips them, then COMMIT
    // before any network I/O.
    // last_health_check_at stays pure scheduling state and is only advanced
    // when a check actually completes. Without BEGIN/COMMIT, autocommit mode
    // would release the lock the instant the SELECT finishes (making SKIP
    // LOCKED a no-op against a second concurrent worker); but one batch-wide
    // transaction spanning the live TLS/HTTP checks (15s timeouts x 50
    // domains) would pin row locks for minutes and let one late error roll
    // back every domain's committed progress. If the process dies after the
    // claim, the lease simply expires and the row becomes claimable again.
    // The lease is renewed per row (owner-scoped) right before each monitor
    // is processed, so it only has to outlive ONE monitor's checks, not the
    // whole batch (which can exceed the lease with 15s timeouts x 50 rows).
    const CHECK_CLAIM_LEASE_MS =
      process.env.NODE_ENV === "test" ? 5 * 1000 : 10 * 60 * 1000;
    let claimedMonitors;
    await client.query("BEGIN");
    try {
      const result = await client.query(
        `SELECT * FROM domain_monitors
         WHERE (check_claimed_until IS NULL OR check_claimed_until < NOW())
           AND (
           (check_interval = '1min'   AND (last_health_check_at IS NULL OR last_health_check_at < NOW() - INTERVAL '1 minute'))
           OR
           (check_interval = '5min'   AND (last_health_check_at IS NULL OR last_health_check_at < NOW() - INTERVAL '5 minutes'))
           OR
           (check_interval = '30min'  AND (last_health_check_at IS NULL OR last_health_check_at < NOW() - INTERVAL '30 minutes'))
           OR
           (check_interval = 'hourly' AND (last_health_check_at IS NULL OR last_health_check_at < NOW() - INTERVAL '1 hour'))
           OR
           (check_interval = 'daily'  AND (last_health_check_at IS NULL OR last_health_check_at < NOW() - INTERVAL '24 hours'))
         )
         ORDER BY last_health_check_at ASC NULLS FIRST
         LIMIT 50
         FOR UPDATE SKIP LOCKED`,
      );
      claimedMonitors = result.rows;
      if (claimedMonitors.length > 0) {
        // An expired lease is claimable regardless of any stale
        // check_claim_id left by a crashed/superseded worker; taking the
        // claim overwrites the owner id.
        await client.query(
          `UPDATE domain_monitors
              SET check_claimed_until = NOW() + ($2 * INTERVAL '1 millisecond'),
                  check_claim_id = $3,
                  updated_at = NOW()
            WHERE id = ANY($1::uuid[])`,
          [claimedMonitors.map((row) => row.id), CHECK_CLAIM_LEASE_MS, claimId],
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

    if (claimedMonitors.length === 0) {
      logger.info("No endpoint monitors due for check");
      return;
    }

    logger.info(`Checking ${claimedMonitors.length} endpoints`);

    // Network checks run outside transactions. Each result then commits its
    // endpoint, token, certificate and alert effects in one owner-locked
    // transaction, so a later domain cannot roll back an earlier result.
    for (const domain of claimedMonitors) {
      const { id, url, health_check_enabled } = domain;
      const monitorRef = { monitorId: id, workspaceId: domain.workspace_id };

      // Owner-scoped per-row lease renewal: the batch-wide lease taken at
      // claim time can expire before later rows are reached (each row's
      // TLS/HTTP checks can take ~15s x 50 rows > lease). Renewing right
      // before processing means the lease only has to outlive this one row.
      // If another worker meanwhile took over the expired lease (its claim
      // overwrote check_claim_id), the renewal matches 0 rows and we skip.
      let renewed;
      try {
        renewed = await client.query(
          `UPDATE domain_monitors
              SET check_claimed_until = NOW() + ($3 * INTERVAL '1 millisecond'),
                  updated_at = NOW()
            WHERE id = $1
              AND check_claim_id = $2
          RETURNING id`,
          [id, claimId, CHECK_CLAIM_LEASE_MS],
        );
      } catch (error) {
        logger.warn("Failed to renew endpoint check claim", {
          ...monitorRef,
          ...failureMetadata(error),
        });
        continue;
      }
      if (renewed.rows.length === 0) {
        logger.warn(
          "Skipping monitor because another worker took over the expired claim",
          monitorRef,
        );
        continue;
      }

      logger.info("Checking endpoint", monitorRef);

      let deferNextCheck = false;
      function healthWriteFailed(error) {
        // A failed write says nothing about the endpoint. In particular, do
        // not convert a failed recovery notification into a new outage.
        deferNextCheck = true;
        logger.error("Endpoint health update could not be confirmed", {
          ...monitorRef,
          ...failureMetadata(error),
        });
        return null;
      }

      try {
        const parsedUrl = new URL(url);
        if (!isAllowedOutboundUrl(parsedUrl, { proxyMode: health_check_enabled ? "node" : "direct" })) {
          deferNextCheck = true;
          logger.warn("Endpoint check skipped by outbound policy", { ...monitorRef, code: OUTBOUND_POLICY_DENIED });
          continue;
        }

        // 1. SSL cert check (for HTTPS URLs)
        if (parsedUrl.protocol === "https:") {
          try {
            const port = parsedUrl.port || 443;
            const cert = await fetchSSLCert(parsedUrl.hostname, port);

            if (cert && cert.raw) {
              const x509 = new X509Certificate(cert.raw);
              const publicCertificatePem =
                typeof x509.toString === "function" ? x509.toString() : null;
              const sslData = {
                ssl_issuer: x509.issuer || null,
                ssl_subject: x509.subject || null,
                ssl_valid_from: cert.valid_from
                  ? new Date(cert.valid_from)
                  : null,
                ssl_valid_to: cert.valid_to ? new Date(cert.valid_to) : null,
                ssl_serial: x509.serialNumber || null,
                ssl_fingerprint:
                  cert.fingerprint256 || cert.fingerprint || null,
                public_certificate_pem: publicCertificatePem,
              };

              const persisted = await persistEndpointCertificateResult(
                client,
                domain,
                claimId,
                sslData,
              );
              if (!persisted) continue;
              domain.token_id = persisted.tokenId;
            }
          } catch (error) {
            logger.warn("Endpoint TLS check failed", {
              ...monitorRef,
              ...failureMetadata(error),
            });
          }
        }

        // 2. Health check
        if (health_check_enabled) {
          const health = await checkHealth(url);
          const result = await withOwnedEndpointResult(
            client,
            domain,
            claimId,
            async (liveDomain) => {
              const isHealthy = health.status === "healthy";
              const newFailures = isHealthy
                ? 0
                : (liveDomain.consecutive_failures || 0) + 1;
              // last_health_status from the SELECT is the PREVIOUS check's result
              const prevStatus = liveDomain.last_health_status;

              const healthUpdated = await client.query(
                `UPDATE domain_monitors
             SET last_health_status = $1,
                 last_health_status_code = $2, last_health_error = $3,
                 last_health_response_ms = $4,
                 previous_health_status = last_health_status,
                 consecutive_failures = $5,
                 updated_at = NOW()
             WHERE id = $6 AND check_claim_id = $7`,
                [
                  health.status,
                  health.statusCode,
                  health.error,
                  health.responseMs,
                  newFailures,
                  id,
                  claimId,
                ],
              );
              if (!healthUpdated.rowCount) return null;

              // --- Alert on STATE TRANSITION only ---
              // Queue alert immediately on transition. The delivery worker will
              // check alert_after_failures before actually sending the "down" alert.
              const transitionedDown =
                prevStatus && prevStatus === "healthy" && !isHealthy;
              const transitionedUp =
                prevStatus && prevStatus !== "healthy" && isHealthy;

              const transition = transitionedDown ? "down" : transitionedUp ? "recovered" : null;
              const alertId = transition
                ? await queueEndpointAlert(client, liveDomain, health.status, health, transition)
                : null;
              return { alertId, transition };
            },
          ).catch(healthWriteFailed);
          if (result) {
            // Warn once per outage: an endpoint can stay down for days.
            logger.log(
              result.transition === "down" ? "warn" : "info",
              "Endpoint health status saved",
              {
                ...monitorRef,
                status: health.status,
                statusCode: health.statusCode,
                errorCode: health.errorCode,
              },
            );
            if (result.alertId) {
              logger.info("Endpoint alert queued", { ...monitorRef, ...result });
            }
          }
        }
      } catch (domainErr) {
        logger.error("Endpoint check failed", {
          ...monitorRef,
          ...failureMetadata(domainErr),
        });

        const alertId = await withOwnedEndpointResult(
          client,
          domain,
          claimId,
          async (liveDomain) => {
            const newFailures = (liveDomain.consecutive_failures || 0) + 1;
            const prevStatus = liveDomain.last_health_status;

            const errorUpdated = await client.query(
              `UPDATE domain_monitors
           SET last_health_status = 'error',
               last_health_error = $1,
               previous_health_status = last_health_status,
               consecutive_failures = $2,
               updated_at = NOW()
           WHERE id = $3 AND check_claim_id = $4`,
              [
                String(domainErr.message).substring(0, 500),
                newFailures,
                id,
                claimId,
              ],
            );

            // Queue alert on transition healthy -> error
            if (
              errorUpdated.rowCount &&
              prevStatus &&
              prevStatus === "healthy"
            ) {
              return queueEndpointAlert(
                client,
                liveDomain,
                "error",
                {
                  error: domainErr.message,
                  responseMs: null,
                  statusCode: null,
                },
                "down",
              );
            }
            return null;
          },
        ).catch(healthWriteFailed);
        if (alertId) {
          logger.info("Endpoint alert queued", { ...monitorRef, alertId, transition: "down" });
        }
      } finally {
        // A policy skip or unconfirmed write preserves the previous check
        // and defers the next claim by one interval. Release by owner so
        // a superseded worker cannot clear another worker's lease.
        try {
          await client.query(
            `UPDATE domain_monitors
                SET last_health_check_at = CASE WHEN $3 THEN last_health_check_at ELSE NOW() END,
                    check_claimed_until = CASE WHEN $3 THEN NOW() + CASE check_interval
                      WHEN '1min' THEN INTERVAL '1 minute'
                      WHEN '5min' THEN INTERVAL '5 minutes'
                      WHEN '30min' THEN INTERVAL '30 minutes'
                      WHEN 'hourly' THEN INTERVAL '1 hour'
                      WHEN 'daily' THEN INTERVAL '24 hours'
                    END END,
                    check_claim_id = NULL,
                    updated_at = NOW()
              WHERE id = $1
                AND check_claim_id = $2`,
            [id, claimId, deferNextCheck],
          );
        } catch (error) {
          logger.warn("Failed to release endpoint check claim", {
            ...monitorRef,
            ...failureMetadata(error),
          });
        }
      }
    }
  });

  logger.info("Endpoint check worker finished");
}

async function withOwnedEndpointResult(
  client,
  domain,
  claimId,
  applyResult,
  fingerprint = null,
) {
  let result;
  let commit;
  await client.query("BEGIN");
  try {
    if (fingerprint) {
      const source = await client.query(
        `SELECT fingerprint_sha256 FROM managed_certificates
          WHERE workspace_id = $1 AND source = 'endpoint_monitor' AND source_ref = $2`,
        [domain.workspace_id, String(domain.id)],
      );
      const normalized = String(fingerprint)
        .replace(/:/g, "")
        .trim()
        .toLowerCase();
      if (
        !source.rows.length ||
        source.rows[0].fingerprint_sha256 !== normalized
      ) {
        // Enrollment/rotation changes quota. Own that lock before the monitor
        // and token; ordinary unchanged captures need only their monitor claim.
        await client.query(
          "SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))",
          [domain.workspace_id],
        );
      }
    }
    const live = await client.query(
      "SELECT * FROM domain_monitors WHERE id = $1 AND workspace_id = $2 AND check_claim_id = $3 FOR UPDATE",
      [domain.id, domain.workspace_id, claimId],
    );
    if (!live.rows.length) {
      await client.query("COMMIT");
      return null;
    }
    result = await applyResult(live.rows[0]);
    commit = await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  }

  // PostgreSQL can acknowledge COMMIT with ROLLBACK if an earlier statement
  // aborted the transaction and a helper caught the error.
  if (commit?.command === "ROLLBACK") {
    throw new Error("Endpoint result transaction rolled back");
  }
  return result;
}

function persistEndpointCertificateResult(
  client,
  domain,
  claimId,
  sslData,
  capturedAt = new Date(),
) {
  return withOwnedEndpointResult(
    client,
    domain,
    claimId,
    async (liveDomain) => {
      const { id, workspace_id, url } = liveDomain;
      const parsedUrl = new URL(url);
      let currentTokenId = liveDomain.token_id;
      // Update endpoint monitor with cert data
      const monitorUpdated = await client.query(
        `UPDATE domain_monitors
                 SET ssl_issuer = $1, ssl_subject = $2, ssl_valid_from = $3,
                     ssl_valid_to = $4, ssl_serial = $5, ssl_fingerprint = $6,
                     validated = TRUE, validated_at = COALESCE(validated_at, NOW()),
                     updated_at = NOW()
                 WHERE id = $7 AND check_claim_id = $8`,
        [
          sslData.ssl_issuer,
          sslData.ssl_subject,
          sslData.ssl_valid_from,
          sslData.ssl_valid_to,
          sslData.ssl_serial,
          sslData.ssl_fingerprint,
          id,
          claimId,
        ],
      );
      if (!monitorUpdated.rowCount) return null;

      // Update linked token expiration if cert changed
      if (currentTokenId && sslData.ssl_valid_to) {
        const deferTokenUpdate = await shouldDeferCsrMonitorTokenUpdate(
          client,
          {
            workspaceId: workspace_id,
            domainMonitorId: id,
            tokenId: currentTokenId,
            fingerprintSha256: sslData.ssl_fingerprint,
          },
        );
        const newExpiry = deferTokenUpdate
          ? null
          : formatDateYmd(sslData.ssl_valid_to);
        if (newExpiry) {
          await client.query(
            `UPDATE tokens SET expiration = $1, issuer = $2, serial_number = $3,
                            subject = $4, updated_at = NOW()
                     WHERE id = $5 AND EXISTS (
                       SELECT 1 FROM domain_monitors dm
                        WHERE dm.id = $6 AND dm.check_claim_id = $7)`,
            [
              newExpiry,
              sslData.ssl_issuer,
              sslData.ssl_serial,
              sslData.ssl_subject,
              currentTokenId,
              id,
              claimId,
            ],
          );
        }
      }

      // Auto-create token if we got cert data but no token is linked yet
      if (!currentTokenId && sslData.ssl_valid_to) {
        try {
          await client.query("SAVEPOINT endpoint_token");
          // Resolve workspace default contact group for the new token
          let defaultCgId = null;
          try {
            const cgRes = await client.query(
              "SELECT default_contact_group_id FROM workspace_settings WHERE workspace_id = $1",
              [workspace_id],
            );
            if (cgRes.rows[0]?.default_contact_group_id) {
              defaultCgId = String(cgRes.rows[0].default_contact_group_id);
            }
          } catch (_err) {
            logger.warn("DB operation failed", failureMetadata(_err));
          }

          const tokenId = await adoptOrCreateMonitorToken(client, {
            workspaceId: workspace_id,
            hostname: parsedUrl.hostname,
            url,
            sslData,
            defaultContactGroupId: defaultCgId,
          });
          await client.query(
            "UPDATE domain_monitors SET token_id = $1 WHERE id = $2 AND check_claim_id = $3",
            [tokenId, id, claimId],
          );
          currentTokenId = tokenId;
          await client.query("RELEASE SAVEPOINT endpoint_token");
        } catch (tokenErr) {
          await client.query("ROLLBACK TO SAVEPOINT endpoint_token");
          await client.query("RELEASE SAVEPOINT endpoint_token");
          logger.warn("Failed to auto-create token for endpoint", {
            monitorId: id,
            workspaceId: workspace_id,
            ...failureMetadata(tokenErr),
          });
        }
      }

      if (currentTokenId) {
        try {
          await client.query("SAVEPOINT certops_bridge");
          const bridgeGate = await evaluateCertOpsMonitorBridgeGate({
            client,
            workspaceId: workspace_id,
            domainMonitorId: id,
            fingerprintSha256: sslData.ssl_fingerprint,
          });
          if (!bridgeGate.allowed) {
            logger.debug("CertOps monitor bridge skipped by gate", {
              workspaceId: workspace_id,
              domainMonitorId: id,
              code: bridgeGate.code || null,
              reason: bridgeGate.reason || null,
            });
          } else {
            await bridgeEndpointCertificateObservation({
              client,
              workspaceId: workspace_id,
              domainMonitorId: id,
              tokenId: currentTokenId,
              url,
              hostname: parsedUrl.hostname,
              source: "endpoint_monitor",
              sourceRef: id,
              observedAt: capturedAt,
              certificate: {
                issuer: sslData.ssl_issuer,
                subject: sslData.ssl_subject,
                serialNumber: sslData.ssl_serial,
                fingerprintSha256: sslData.ssl_fingerprint,
                notBefore: sslData.ssl_valid_from,
                notAfter: sslData.ssl_valid_to,
                certificatePem: sslData.public_certificate_pem,
              },
            });
          }
          await client.query("RELEASE SAVEPOINT certops_bridge");
        } catch (bridgeErr) {
          await client.query("ROLLBACK TO SAVEPOINT certops_bridge");
          await client.query("RELEASE SAVEPOINT certops_bridge");
          logger.warn("CertOps monitor bridge failed", {
            workspaceId: workspace_id,
            domainMonitorId: id,
            ...failureMetadata(bridgeErr),
          });
        }
      }
      return { tokenId: currentTokenId };
    },
    sslData.ssl_fingerprint,
  );
}

// Entry point
if (isNodeEntrypoint(import.meta.url)) {
  warnIfNodeUseEnvProxyUnsupported();
  void (async () => {
    try {
      await runEndpointChecks();
      await pool.end();
      process.exit(0);
    } catch {
      try {
        await pool.end();
      } catch (_err) {
        logger.debug("Non-critical operation failed", failureMetadata(_err));
      }
      process.exit(1);
    }
  })();
}

export {
  runEndpointChecks,
  adoptOrCreateMonitorToken,
  persistEndpointCertificateResult,
  withOwnedEndpointResult,
};
