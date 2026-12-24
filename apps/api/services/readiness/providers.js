"use strict";

/**
 * Built-in readiness sources. Each reads facts the product already stores and
 * returns checks for contract.js to judge. None of them contacts an agent, an
 * issuer or a provider: opening a page must never trigger an action.
 */

const {
  EVIDENCE_MAX_AGE_MS,
  READINESS_STATES,
  deriveCheck,
  latest,
  toMs,
} = require("./contract");
const {
  TEST_OUTCOMES,
  emailProviderFingerprint,
  webhookFingerprint,
  whatsAppProviderFingerprint,
} = require("./alertChannelTests");
const systemSettings = require("../systemSettings");
const {
  classifyAgentLiveness,
  resolveAgentOfflineAfterMs,
} = require("../certops/agentLiveness");
const {
  RENEWAL_PATH_REASONS,
  RENEWAL_PATH_STATES,
  resolveRenewalPathsForWorkspace,
} = require("../certops/renewalPathHealth");
const {
  getWebhookNames,
  hasEmailContacts,
  hasWhatsAppContacts,
} = require("../../src/shared/contactGroups");

// Jobs older than this cannot be proof any more, so they are never read.
const JOB_WINDOW_DAYS = 90;
// These jobs did not finish with an effect TokenTimer could confirm.
const UNCERTAIN_JOB_SQL = "j.needs_operator_reconciliation";
// Most of these jobs have no way to clear their flag. A later success of the
// same work on the same certificate settles the question; any other does not.
// Listed once, so the planner does not price the lookup for every job.
const UNSETTLED_JOBS_CTE = `unsettled AS MATERIALIZED (
  SELECT j.id FROM certificate_jobs j
   WHERE j.workspace_id = $1 AND j.needs_operator_reconciliation AND NOT EXISTS (
    SELECT 1 FROM certificate_jobs later
     WHERE later.workspace_id = j.workspace_id AND later.subject_type = j.subject_type AND later.subject_id = j.subject_id
     AND later.created_at > j.created_at AND later.mode = 'real'
     AND later.status = 'succeeded' AND NOT later.needs_operator_reconciliation
     AND (later.operation = j.operation
       OR (later.operation IN ('issue', 'renew', 'continue-enrollment')
         AND j.operation IN ('issue', 'renew', 'continue-enrollment', 'deploy', 'deploy-from-store', 'reload')))))`;
const UNSETTLED_JOB_SQL = "(j.needs_operator_reconciliation AND j.id IN (SELECT id FROM unsettled))";
// Reconciliation keeps the original status. It clears the flag only after an
// installation proof, so an orphaned job without the flag is a confirmed one.
const PROVEN_JOB_SQL =
  "(j.status IN ('succeeded', 'orphaned_unknown_effect') OR COALESCE(j.result_metadata ? 'reconciliationJobId', FALSE))";
const SUCCEEDED_JOB_SQL = `(${PROVEN_JOB_SQL} AND NOT j.needs_operator_reconciliation)`;
// A job rejected without a claim was declined by a person or never dispatched.
const FAILED_JOB_SQL = `((j.status IN ('failed', 'blocked') OR (j.status = 'rejected' AND j.claimed_by_agent_id IS NOT NULL))
  AND NOT ${PROVEN_JOB_SQL} AND NOT j.needs_operator_reconciliation)`;
// A renewal that waits for its issuer, or is recovered, ends in a continuation
// job. A continuation that only frees the key installs nothing. Most jobs have
// no enrollment: the IS NOT NULL checks keep the planner's row estimate right.
const RENEWAL_CONTINUATIONS_SQL = `
  SELECT j.id
    FROM certificate_enrollments e
    JOIN certificate_jobs origin ON origin.workspace_id = e.workspace_id AND origin.enrollment_id = e.id AND origin.operation = 'renew'
    JOIN certificate_jobs j ON j.workspace_id = e.workspace_id AND j.enrollment_id = e.id AND j.operation = 'continue-enrollment'
   WHERE e.workspace_id = $1 AND origin.enrollment_id IS NOT NULL AND j.enrollment_id IS NOT NULL
     AND e.state NOT IN ('cancelled', 'expired', 'abandoned')
     AND (e.state = 'installed' OR j.status <> 'succeeded')
  UNION
  SELECT j.id
    FROM certops_acme_store_enrollments e
    JOIN certificate_jobs origin ON origin.workspace_id = e.workspace_id AND origin.id = e.original_job_id AND origin.operation = 'renew'
    JOIN certificate_jobs j ON j.workspace_id = e.workspace_id AND j.subject_id = e.certificate_id::text AND j.operation = 'continue-enrollment'
   WHERE e.workspace_id = $1 AND starts_with(j.idempotency_key, 'acme-recovery:' || e.id::text || ':')`;
const JOB_ENDED_AT_SQL = "COALESCE(j.completed_at, j.updated_at)";

function after(value, durationMs) {
  const ms = toMs(value);
  return ms === null ? null : new Date(ms + durationMs);
}

function isNewer(a, b) {
  const left = toMs(a);
  return left !== null && left > (toMs(b) ?? -Infinity);
}

async function loadAssetImport({ db, workspaceId, autoSyncSupported }) {
  // Imports recorded before the trigger was stored are manual only when no
  // auto-sync could have run them. An edition without auto-sync has no table.
  const untaggedIsManual = autoSyncSupported
    ? "NOT EXISTS (SELECT 1 FROM auto_sync_configs WHERE workspace_id = $1)"
    : "TRUE";
  // Each kind of import stores its own counts; the domain checker has no error_count.
  const count = (field) => `COALESCE(NULLIF(metadata->>'${field}', '')::int, 0)`;
  const errors = `${count("error_count")} + ${count("skipped_unreachable")} + ${count("skipped_other_invalid")}`;
  // The dashboard sends domain checker results in batches that share an id.
  // A batch that never arrived leaves fewer hosts than the import announced.
  const { rows } = await db.query(
    `WITH last AS (
     SELECT occurred_at, action, metadata->>'import_id' AS import_id,
            ${count("cancelled_count")} AS cancelled, ${errors} AS errors
       FROM audit_events
      WHERE workspace_id = $1
        AND action IN ('TOKENS_IMPORTED', 'DOMAIN_CHECKER_IMPORT', 'CERTOPS_CERTIFICATE_IMPORTED')
        AND ((action = 'CERTOPS_CERTIFICATE_IMPORTED' AND metadata->>'source' = 'import')
          OR (action IN ('TOKENS_IMPORTED', 'DOMAIN_CHECKER_IMPORT')
            AND (metadata->>'trigger' = 'manual'
              OR (NOT metadata ? 'trigger' AND ${untaggedIsManual}))))
      ORDER BY occurred_at DESC, id DESC
      LIMIT 1
     )
     SELECT last.occurred_at::timestamptz AS occurred_at, last.action, last.cancelled,
            COALESCE(batches.errors, last.errors)::int AS errors
       FROM last
       LEFT JOIN LATERAL (
         SELECT SUM(${errors}) + GREATEST(MAX(${count("import_total")}) - SUM(${count("submitted")}), 0) AS errors
           FROM audit_events
          WHERE workspace_id = $1 AND action = last.action AND metadata->>'import_id' = last.import_id
            AND occurred_at > last.occurred_at - INTERVAL '1 day'
       ) batches ON last.import_id IS NOT NULL`,
    [workspaceId],
  );
  const last = rows[0];
  let problemCode = null;
  if (last?.cancelled > 0) problemCode = "import_cancelled";
  else if (last?.errors > 0) problemCode = "import_partial";
  return {
    checks: [
      {
        configured: Boolean(last),
        params: last ? { auditAction: last.action } : {},
        executedAt: last?.occurred_at,
        verifiedAt: problemCode ? null : last?.occurred_at,
        expiresAt: after(last?.occurred_at, EVIDENCE_MAX_AGE_MS.ASSET_IMPORT),
        problem: problemCode ? { code: problemCode, at: last.occurred_at } : null,
        codes: {
          ready: "import_verified",
          unverified: "import_partial",
          expired: "import_evidence_expired",
          notConfigured: "no_import",
        },
      },
    ],
  };
}

const AUTO_SYNC_CODES = Object.freeze({
  ready: "sync_verified",
  unverified: "sync_never_ran",
  expired: "sync_overdue",
  notConfigured: "no_auto_sync",
});

async function loadAutoSync({ db, workspaceId }) {
  const { rows } = await db.query(
    `SELECT c.id, c.provider, c.connection_key, c.enabled, c.last_sync_at, c.last_sync_status,
            c.next_sync_at, c.active_run_id, c.lease_until, run.run_id, interrupted.run_id AS interrupted_id, interrupted.finished_at AS interrupted_at
       FROM auto_sync_configs c
       LEFT JOIN LATERAL (
         SELECT r.run_id FROM auto_sync_runs r
          WHERE r.config_id_snapshot = c.id AND r.status IN ('failed', 'partial')
          ORDER BY r.started_at DESC, r.run_id DESC LIMIT 1
       ) run ON c.last_sync_status IN ('failed', 'partial')
       -- A run whose worker died is replaced without touching the last result.
       -- Changing the settings also replaces a run, but raises scan_version.
       LEFT JOIN LATERAL (
         SELECT r.run_id, r.finished_at FROM auto_sync_runs r
          WHERE r.config_id_snapshot = c.id AND r.status = 'superseded' AND r.scan_version = c.scan_version
            AND r.started_at > COALESCE(c.last_sync_at, '-infinity')
          ORDER BY r.started_at DESC, r.run_id DESC LIMIT 1
       ) interrupted ON TRUE
      WHERE c.workspace_id = $1`,
    [workspaceId],
  );
  if (rows.length === 0) return { checks: [{ configured: false, codes: AUTO_SYNC_CODES }] };
  // A paused connection is a choice. It only matters when nothing else runs.
  const enabled = rows.filter((row) => row.enabled !== false);
  const considered = enabled.length ? enabled : rows;
  return {
    checks: considered.map((row) => {
      const problemCode = row.interrupted_id
        ? "sync_interrupted"
        : { failed: "sync_failed", partial: "sync_partial" }[row.last_sync_status];
      const paused = row.enabled === false;
      // Starting a run moves the next one a day away, so a worker that died
      // shows in its lease, not in the schedule.
      const dueAt = row.active_run_id ? row.lease_until : row.next_sync_at;
      return {
        id: row.id,
        name: row.connection_key || row.provider,
        params: { provider: row.provider, autoSyncConfigId: row.id },
        executedAt: row.last_sync_at,
        verifiedAt: !paused && row.last_sync_status === "success" ? row.last_sync_at : null,
        expiresAt: after(dueAt, EVIDENCE_MAX_AGE_MS.AUTO_SYNC_GRACE) ||
          after(row.last_sync_at, EVIDENCE_MAX_AGE_MS.ASSET_IMPORT),
        problem: problemCode && !paused
          ? {
              code: problemCode,
              at: row.interrupted_at || row.last_sync_at,
              reference: row.interrupted_id || row.run_id,
            }
          : null,
        codes: paused ? { ...AUTO_SYNC_CODES, unverified: "sync_paused" } : AUTO_SYNC_CODES,
      };
    }),
  };
}

const AGENT_CODES = Object.freeze({
  ready: "agent_verified",
  unverified: "agent_job_missing",
  expired: "agent_evidence_expired",
  notConfigured: "no_agent",
});

async function loadAgents({ db, workspaceId, now, env }) {
  const [agents, jobs] = await Promise.all([
    db.query(
      `SELECT id, agent_id, name, hostname, last_seen_at, created_at
         FROM certops_agents
        WHERE workspace_id = $1 AND status <> 'retired' AND agent_kind = 'normal'`,
      [workspaceId],
    ),
    // Losing the lease clears claimed_by_agent_id; the assignment stays.
    db.query(
      `WITH ${UNSETTLED_JOBS_CTE}
       SELECT COALESCE(j.claimed_by_agent_id, j.assigned_agent_id) AS agent_id,
              MAX(${JOB_ENDED_AT_SQL}) FILTER (WHERE ${SUCCEEDED_JOB_SQL}) AS succeeded_at,
              MAX(${JOB_ENDED_AT_SQL}) FILTER (WHERE ${FAILED_JOB_SQL}) AS failed_at,
              (ARRAY_AGG(j.id ORDER BY ${JOB_ENDED_AT_SQL} DESC) FILTER (WHERE ${FAILED_JOB_SQL}))[1] AS failed_id,
              MAX(${JOB_ENDED_AT_SQL}) FILTER (WHERE ${UNSETTLED_JOB_SQL}) AS uncertain_at,
              (ARRAY_AGG(j.id ORDER BY ${JOB_ENDED_AT_SQL} DESC) FILTER (WHERE ${UNSETTLED_JOB_SQL}))[1] AS uncertain_id
         FROM certificate_jobs j
        WHERE j.workspace_id = $1 AND j.mode = 'real' AND j.executor_kind = 'agent'
          AND (j.claimed_by_agent_id IS NOT NULL OR j.needs_operator_reconciliation
            OR (j.assigned_agent_id IS NOT NULL AND j.error_code IN ('lease_expired', 'agent_offline')))
          AND j.created_at >= NOW() - make_interval(days => $2)
        GROUP BY 1`,
      [workspaceId, JOB_WINDOW_DAYS],
    ),
  ]);
  if (agents.rows.length === 0) return { checks: [{ configured: false, codes: AGENT_CODES }] };
  const jobsByAgent = new Map(jobs.rows.map((row) => [String(row.agent_id), row]));
  const offlineAfterMs = resolveAgentOfflineAfterMs(env);
  const uncertainJob = (job) => ({
    code: "agent_job_uncertain",
    at: job.uncertain_at,
    reference: job.uncertain_id,
    params: { jobId: job.uncertain_id },
  });
  // No agent is left on this job, but somebody still has to look at it.
  const unattributed = jobsByAgent.get("null");
  const orphaned = unattributed?.uncertain_id
    ? [{ uncertain: uncertainJob(unattributed), codes: AGENT_CODES }]
    : [];
  const checks = agents.rows.map((agent) => {
      const job = jobsByAgent.get(String(agent.id)) || {};
      const offline =
        classifyAgentLiveness({
          lastSeenAt: agent.last_seen_at,
          createdAt: agent.created_at,
          now,
          offlineAfterMs,
        }) !== "live";
      let problem = null;
      if (offline) {
        problem = { code: "agent_offline", at: agent.last_seen_at };
      } else if (isNewer(job.failed_at, job.succeeded_at)) {
        problem = {
          code: "agent_job_failed",
          at: job.failed_at,
          reference: job.failed_id,
          params: { jobId: job.failed_id },
        };
      }
      return {
        id: agent.id,
        name: agent.name || agent.hostname || agent.agent_id,
        params: { agentId: agent.id },
        executedAt: latest(agent.last_seen_at, job.succeeded_at),
        verifiedAt: job.succeeded_at,
        expiresAt: after(job.succeeded_at, EVIDENCE_MAX_AGE_MS.AGENT_JOB),
        uncertain: job.uncertain_id ? uncertainJob(job) : null,
        problem,
        codes: AGENT_CODES,
      };
    });
  return {
    checks: [...orphaned, ...checks],
    counts: {
      total: checks.length,
      ready: checks.filter((check) => deriveCheck(check, now).state === READINESS_STATES.READY).length,
    },
  };
}

const ISSUER_CODES = Object.freeze({
  ready: "issuer_verified",
  unverified: "issuance_missing",
  expired: "issuer_evidence_expired",
  notConfigured: "no_issuer",
});

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return "ACME";
  }
}

async function loadIssuers({ db, workspaceId }) {
  const [adcs, acme] = await Promise.all([
    db.query(
      `SELECT i.id, i.name, i.revalidation_required, i.updated_at,
              issued.at AS issued_at, refused.at AS refused_at, refused.current_job_id AS refused_job_id,
              uncertain.at AS uncertain_at, uncertain.current_job_id AS uncertain_job_id,
              preflight.id AS preflight_id, preflight.status AS preflight_status, preflight.at AS preflight_at
         FROM certificate_issuers i
         LEFT JOIN LATERAL (
           SELECT COALESCE(e.installed_at, e.updated_at) AS at FROM certificate_enrollments e
            WHERE e.workspace_id = i.workspace_id AND e.issuer_id = i.id
              AND e.state IN ('issued', 'validation_deferred', 'validated', 'installing', 'installed', 'install_failed')
            ORDER BY 1 DESC LIMIT 1
         ) issued ON TRUE
         LEFT JOIN LATERAL (
           SELECT e.updated_at AS at, e.current_job_id FROM certificate_enrollments e
            WHERE e.workspace_id = i.workspace_id AND e.issuer_id = i.id
              AND e.state IN ('denied', 'refused', 'rejected_invalid', 'validation_expired')
            ORDER BY 1 DESC LIMIT 1
         ) refused ON TRUE
         LEFT JOIN LATERAL (
           SELECT e.updated_at AS at, e.current_job_id FROM certificate_enrollments e
            WHERE e.workspace_id = i.workspace_id AND e.issuer_id = i.id AND e.state = 'submission_uncertain'
            ORDER BY 1 DESC LIMIT 1
         ) uncertain ON TRUE
         LEFT JOIN LATERAL (
           SELECT j.id, j.status, ${JOB_ENDED_AT_SQL} AS at FROM certificate_jobs j
            WHERE j.workspace_id = i.workspace_id AND j.subject_id = i.id::text
              AND j.operation = 'adcs-preflight'
              AND j.status IN ('succeeded', 'failed', 'blocked')
            ORDER BY j.preflight_seq DESC NULLS LAST, j.created_at DESC, j.id DESC LIMIT 1
         ) preflight ON TRUE
        WHERE i.workspace_id = $1 AND (i.kind <> 'adcs' OR i.current_version > 0)`,
      [workspaceId],
    ),
    // ACME authorities live in renewal profiles, not in the issuer table.
    db.query(
      `WITH ${UNSETTLED_JOBS_CTE}, endpoints AS (
         SELECT cp.id AS profile_id, cp.public_metadata->'renewalProfile'->'ca'->>'endpoint' AS endpoint
           FROM certificate_profiles cp
          WHERE cp.workspace_id = $1 AND cp.issuer_id IS NULL
            AND LOWER(COALESCE(cp.status, '')) NOT IN ('disabled', 'archived')
            AND cp.public_metadata->'renewalProfile'->'ca'->>'endpoint' IS NOT NULL
       ), jobs AS (
         -- The job names the authority it used; the profile may have moved on.
         SELECT COALESCE(NULLIF(j.payload->>'caEndpoint', ''), e.endpoint) AS endpoint, j.id, ${JOB_ENDED_AT_SQL} AS at,
                ${SUCCEEDED_JOB_SQL} AS succeeded, ${FAILED_JOB_SQL} AS failed, ${UNSETTLED_JOB_SQL} AS uncertain
           FROM certificate_jobs j
           JOIN managed_certificates mc ON mc.workspace_id = j.workspace_id AND mc.id::text = j.subject_id
           JOIN endpoints e ON e.profile_id = mc.profile_id
          WHERE j.workspace_id = $1 AND j.subject_type = 'managed_certificate' AND j.mode = 'real'
            AND (j.operation IN ('issue', 'renew')
              OR (j.operation = 'continue-enrollment' AND j.enrollment_id IS NULL))
            AND j.created_at >= NOW() - make_interval(days => $2)
       )
       SELECT known.endpoint,
              MAX(jobs.at) FILTER (WHERE jobs.succeeded) AS issued_at,
              MAX(jobs.at) FILTER (WHERE jobs.failed) AS failed_at,
              (ARRAY_AGG(jobs.id ORDER BY jobs.at DESC) FILTER (WHERE jobs.failed))[1] AS failed_id,
              MAX(jobs.at) FILTER (WHERE jobs.uncertain) AS uncertain_at,
              (ARRAY_AGG(jobs.id ORDER BY jobs.at DESC) FILTER (WHERE jobs.uncertain))[1] AS uncertain_id
         FROM (SELECT DISTINCT endpoint FROM endpoints) known
         LEFT JOIN jobs ON jobs.endpoint = known.endpoint
        GROUP BY known.endpoint`,
      [workspaceId, JOB_WINDOW_DAYS],
    ),
  ]);
  const failure = (code, at, jobId) => ({ code, at, reference: jobId, params: { jobId } });
  const checks = [
    ...adcs.rows.map((row) => {
      let problem = null;
      if (row.revalidation_required) {
        problem = { code: "issuer_revalidation_required", at: row.updated_at };
      } else if (row.preflight_id && row.preflight_status !== "succeeded") {
        problem = failure("issuer_preflight_failed", row.preflight_at, row.preflight_id);
      } else if (isNewer(row.refused_at, row.issued_at)) {
        problem = failure("issuance_failed", row.refused_at, row.refused_job_id);
      }
      return {
        id: row.id,
        name: row.name,
        params: { issuerId: row.id },
        executedAt: row.preflight_at,
        verifiedAt: row.issued_at,
        expiresAt: after(row.issued_at, EVIDENCE_MAX_AGE_MS.ISSUANCE),
        uncertain: row.uncertain_at
          ? failure("issuance_uncertain", row.uncertain_at, row.uncertain_job_id)
          : null,
        problem,
        codes: ISSUER_CODES,
      };
    }),
    ...acme.rows.map((row) => ({
      name: hostOf(row.endpoint),
      verifiedAt: row.issued_at,
      expiresAt: after(row.issued_at, EVIDENCE_MAX_AGE_MS.ISSUANCE),
      uncertain: row.uncertain_id
        ? failure("issuance_uncertain", row.uncertain_at, row.uncertain_id)
        : null,
      problem: isNewer(row.failed_at, row.issued_at)
        ? failure("issuance_failed", row.failed_at, row.failed_id)
        : null,
      codes: ISSUER_CODES,
    })),
  ];
  return { checks: checks.length ? checks : [{ configured: false, codes: ISSUER_CODES }] };
}

const RENEWAL_CODES = Object.freeze({
  ready: "renewal_verified",
  unverified: "renewal_missing",
  expired: "renewal_evidence_expired",
  notConfigured: "no_renewal",
});

const PATH_PROBLEMS = Object.freeze({
  [RENEWAL_PATH_STATES.UNAVAILABLE]: "renewal_path_unavailable",
  [RENEWAL_PATH_STATES.DEGRADED]: "renewal_path_degraded",
});

/**
 * Certificates renew months apart, so asking each for a recent renewal would
 * leave most of a healthy inventory unproven. One success proves the mechanism;
 * each certificate's own path is then checked for blockers.
 */
async function loadRenewals({ db, workspaceId, env }) {
  const [paths, automated, workspace, jobs] = await Promise.all([
    resolveRenewalPathsForWorkspace({ db, workspaceId, env }),
    // Same conditions as the renewal scheduler: only these certificates renew.
    db.query(
      `WITH retired AS MATERIALIZED (
         SELECT mc.id
           FROM certops_certificate_identities identity
           JOIN managed_certificates mc ON mc.workspace_id = identity.workspace_id
            AND certops_normalize_fingerprint(mc.fingerprint_sha256) = identity.fingerprint_sha256
          WHERE identity.workspace_id = $1 AND identity.lifecycle_status IN ('revoked', 'decommissioned'))
       SELECT mc.id
         FROM managed_certificates mc
         JOIN certops_management_periods period
           ON period.workspace_id = mc.workspace_id AND period.managed_certificate_id = mc.id
          AND period.ended_at IS NULL AND period.automation_enabled = TRUE
        WHERE mc.workspace_id = $1 AND mc.profile_id IS NOT NULL
          AND mc.id NOT IN (SELECT id FROM retired)`,
      [workspaceId],
    ),
    db.query("SELECT certops_paused FROM workspaces WHERE id = $1", [workspaceId]),
    // The last job of each certificate, beside the last success of any of them.
    db.query(
      `WITH continuations AS (${RENEWAL_CONTINUATIONS_SQL})
       SELECT DISTINCT ON (j.subject_id) j.id, j.subject_id, ${JOB_ENDED_AT_SQL} AS at,
              ${SUCCEEDED_JOB_SQL} AS succeeded, ${UNCERTAIN_JOB_SQL} AS uncertain,
              MAX(${JOB_ENDED_AT_SQL}) FILTER (WHERE ${SUCCEEDED_JOB_SQL}) OVER () AS last_success_at
         FROM certificate_jobs j
        WHERE j.workspace_id = $1 AND j.mode = 'real'
          AND (j.operation = 'renew' OR j.id IN (SELECT id FROM continuations))
          AND j.subject_type = 'managed_certificate'
          AND (${SUCCEEDED_JOB_SQL} OR ${FAILED_JOB_SQL} OR ${UNCERTAIN_JOB_SQL})
          AND j.created_at >= NOW() - make_interval(days => $2)
        ORDER BY j.subject_id, ${JOB_ENDED_AT_SQL} DESC, j.id DESC`,
      [workspaceId, JOB_WINDOW_DAYS],
    ),
  ]);
  const automatedIds = new Set(automated.rows.map((row) => String(row.id)));
  const applicable = paths.filter(
    (path) => path.renewalPathState !== null && automatedIds.has(path.certificateId),
  );
  if (applicable.length === 0) return { checks: [{ configured: false, codes: RENEWAL_CODES }] };

  const lastJobs = new Map(jobs.rows.map((row) => [String(row.subject_id), row]));
  const verifiedAt = jobs.rows[0]?.last_success_at ?? null;
  const expiresAt = after(verifiedAt, EVIDENCE_MAX_AGE_MS.RENEWAL);
  const affected = [];
  for (const path of applicable) {
    const job = lastJobs.get(path.certificateId);
    const base = {
      id: path.certificateId,
      name: path.commonName,
      params: { certificateId: path.certificateId },
      executedAt: job?.at,
      codes: RENEWAL_CODES,
    };
    const finding = (code) => ({ code, at: job.at, reference: job.id, params: { jobId: job.id } });
    if (job?.uncertain) {
      affected.push({ ...base, uncertain: finding("renewal_uncertain") });
    } else if (job && !job.succeeded) {
      affected.push({ ...base, problem: finding("renewal_failed") });
    } else if (path.renewalPathReason === RENEWAL_PATH_REASONS.WAITING_FOR_FRESH_PREFLIGHT) {
      // Normal between two renewals: the check is requested when one is due.
      continue;
    } else if (PATH_PROBLEMS[path.renewalPathState]) {
      affected.push({ ...base, problem: { code: PATH_PROBLEMS[path.renewalPathState] } });
    } else if (path.renewalPathState === RENEWAL_PATH_STATES.UNKNOWN) {
      affected.push({ ...base, codes: { ...RENEWAL_CODES, unverified: "renewal_path_unknown" } });
    }
  }
  const counts = { total: applicable.length, ready: applicable.length - affected.length };
  if (workspace.rows[0]?.certops_paused === true) {
    return {
      counts: { ...counts, ready: 0 },
      checks: [{ executedAt: verifiedAt, verifiedAt, expiresAt, problem: { code: "renewals_paused" }, codes: RENEWAL_CODES }],
    };
  }
  return {
    counts: verifiedAt ? counts : { ...counts, ready: 0 },
    checks: [{ executedAt: verifiedAt, verifiedAt, expiresAt, codes: RENEWAL_CODES }, ...affected],
  };
}

const CHANNEL_CODES = Object.freeze({
  ready: "channel_verified",
  unverified: "channel_untested",
  expired: "channel_untested",
  notConfigured: "no_alert_channel",
});

// Only a system administrator can send a test email, from the system settings.
const EMAIL_CODES = Object.freeze({
  ...CHANNEL_CODES,
  unverified: "email_untested",
  expired: "email_untested",
});

// In dry-run mode the sender reports success without contacting the provider.
const DRY_RUN_CODES = Object.freeze({
  ...CHANNEL_CODES,
  unverified: "whatsapp_dry_run",
  expired: "whatsapp_dry_run",
});

// WhatsApp accepts a message first and can report later that it never arrived.
const REFUSED_LATER_SQL =
  "(status = 'success' AND COALESCE(metadata->>'status', '') IN ('failed', 'undelivered'))";

// An edition with a monthly limit logs this for the alerts it did not send.
const OVER_LIMIT_SQL = "COALESCE(error_message, '') LIKE 'PLAN_LIMIT%'";

/** Combines real deliveries with channel tests; whichever is newer decides. */
function channelCheck({ id, name, providerReady, delivery, test, codes, overLimitAt, inPlan = true }) {
  const isEmail = id === "email";
  const accepted = test?.outcome === TEST_OUTCOMES.ACCEPTED ? test.tested_at : null;
  const verifiedAt = latest(delivery?.success, accepted);
  const failures = [
    { code: "channel_failed", at: delivery?.failed },
    { code: "channel_blocked", at: delivery?.blocked },
    {
      code: isEmail ? "email_test_failed" : "channel_failed",
      at: test?.outcome === TEST_OUTCOMES.FAILED ? test.tested_at : null,
    },
  ]
    .filter((failure) => isNewer(failure.at, verifiedAt))
    .sort((a, b) => toMs(b.at) - toMs(a.at));
  const uncertainAt = test?.outcome === TEST_OUTCOMES.UNCERTAIN ? test.tested_at : null;
  // A test does not count against the limit, so only a sent alert clears this.
  const overLimit = isNewer(overLimitAt, delivery?.success)
    ? { code: "channel_over_limit", at: overLimitAt }
    : null;
  if (!inPlan) {
    return { id, name, params: { channel: id }, problem: { code: "channel_not_in_plan" }, codes: CHANNEL_CODES };
  }
  return {
    id,
    name,
    params: { channel: id },
    executedAt: latest(delivery?.success, delivery?.failed, delivery?.blocked, test?.tested_at),
    verifiedAt,
    expiresAt: after(verifiedAt, EVIDENCE_MAX_AGE_MS.ALERT_CHANNEL),
    uncertain:
      providerReady && isNewer(uncertainAt, verifiedAt)
        ? { code: "channel_uncertain", at: uncertainAt }
        : null,
    problem: providerReady ? overLimit || failures[0] || null : { code: "channel_provider_missing" },
    codes: codes || (isEmail ? EMAIL_CODES : CHANNEL_CODES),
  };
}

async function loadAlertChannels({ db, workspaceId, env, channelsNotInPlan = [] }) {
  const settingsResult = await db.query(
    `SELECT email_alerts_enabled, contact_groups, webhook_urls
       FROM workspace_settings WHERE workspace_id = $1`,
    [workspaceId],
  );
  const settings = settingsResult.rows[0] || {};
  const groups = Array.isArray(settings.contact_groups) ? settings.contact_groups : [];
  const usesEmail = settings.email_alerts_enabled !== false && groups.some(hasEmailContacts);
  const usesWhatsApp = groups.some(hasWhatsAppContacts);
  // A saved webhook that no contact group names never receives an alert.
  const usedNames = new Set(groups.flatMap(getWebhookNames));
  const webhooks = (Array.isArray(settings.webhook_urls) ? settings.webhook_urls : []).filter(
    (webhook) => webhook?.url && usedNames.has(String(webhook.name || "").trim()),
  );
  if (!usesEmail && !usesWhatsApp && webhooks.length === 0) {
    return { checks: [{ configured: false, codes: CHANNEL_CODES }] };
  }

  const windowDays = EVIDENCE_MAX_AGE_MS.ALERT_CHANNEL / (24 * 60 * 60 * 1000);
  const deliveries = async (channel, perDestination) => {
    const { rows } = await db.query(
      `SELECT ${perDestination ? "COALESCE(metadata->>'urlHash', metadata->>'destination_id')" : "NULL::text"} AS destination,
              MAX(sent_at) FILTER (WHERE status = 'success' AND NOT ${REFUSED_LATER_SQL})::timestamptz AS success,
              MAX(sent_at) FILTER (WHERE status = 'failed' OR ${REFUSED_LATER_SQL})::timestamptz AS failed,
              MAX(sent_at) FILTER (WHERE status = 'blocked' AND NOT ${OVER_LIMIT_SQL})::timestamptz AS blocked,
              MAX(sent_at) FILTER (WHERE status = 'blocked' AND ${OVER_LIMIT_SQL}
                AND date_trunc('month', sent_at AT TIME ZONE 'UTC') = date_trunc('month', NOW() AT TIME ZONE 'UTC'))::timestamptz AS over_limit
         FROM alert_delivery_log
        WHERE workspace_id = $1 AND channel = $2 AND status IN ('success', 'failed', 'blocked')
          AND metadata->>'messageSid' IS DISTINCT FROM 'DRY_RUN_SID'
          AND sent_at >= LOCALTIMESTAMP - make_interval(days => $3)
        GROUP BY 1`,
      [workspaceId, channel, windowDays],
    );
    return new Map(rows.map((row) => [row.destination, row]));
  };
  const [email, whatsApp, webhook, emailReady, whatsAppReady, emailTarget, whatsAppTarget, tests] =
    await Promise.all([
      usesEmail ? deliveries("email", false) : new Map(),
      usesWhatsApp ? deliveries("whatsapp", false) : new Map(),
      webhooks.length ? deliveries("webhooks", true) : new Map(),
      usesEmail ? systemSettings.isSmtpConfigured(db) : false,
      usesWhatsApp
        ? Promise.all(
            ["twilio_account_sid", "twilio_auth_token", "twilio_whatsapp_from"].map((key) =>
              systemSettings.getSettingValue(db, key),
            ),
          ).then((values) => values.every(Boolean))
        : false,
      usesEmail ? emailProviderFingerprint(db) : null,
      usesWhatsApp ? whatsAppProviderFingerprint(db) : null,
      db.query(
        `SELECT workspace_id, channel, target_fingerprint, outcome, tested_at
           FROM alert_channel_tests
          WHERE workspace_id = $1 OR (workspace_id IS NULL AND channel = 'email')`,
        [workspaceId],
      ),
    ]);
  const testFor = (channel, fingerprint) =>
    tests.rows
      .filter((row) => row.channel === channel && row.target_fingerprint === fingerprint)
      .sort((a, b) => toMs(b.tested_at) - toMs(a.tested_at))[0];
  const checks = [];
  if (usesEmail) {
    checks.push(
      channelCheck({ id: "email", name: "Email", providerReady: emailReady, delivery: email.get(null), overLimitAt: email.get(null)?.over_limit, test: testFor("email", emailTarget), inPlan: !channelsNotInPlan.includes("email") }),
    );
  }
  for (const item of webhooks) {
    const fingerprint = webhookFingerprint(workspaceId, item);
    checks.push(
      // The limit covers all webhooks, so its rows name no destination.
      channelCheck({ id: "webhooks", name: item.name, providerReady: true, delivery: webhook.get(fingerprint), overLimitAt: webhook.get(null)?.over_limit, test: testFor("webhooks", fingerprint), inPlan: !channelsNotInPlan.includes("webhooks") }),
    );
  }
  if (usesWhatsApp && env.WHATSAPP_DRY_RUN === "true") {
    checks.push(channelCheck({ id: "whatsapp", name: "WhatsApp", providerReady: true, codes: DRY_RUN_CODES }));
  } else if (usesWhatsApp) {
    checks.push(
      channelCheck({ id: "whatsapp", name: "WhatsApp", providerReady: whatsAppReady, delivery: whatsApp.get(null), overLimitAt: whatsApp.get(null)?.over_limit, test: testFor("whatsapp", whatsAppTarget), inPlan: !channelsNotInPlan.includes("whatsapp") }),
    );
  }
  return { checks };
}

module.exports = {
  loadAgents,
  loadAlertChannels,
  loadAssetImport,
  loadAutoSync,
  loadIssuers,
  loadRenewals,
  _test: { channelCheck },
};
