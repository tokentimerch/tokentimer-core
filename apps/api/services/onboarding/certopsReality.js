"use strict";

// CertOps part of the verified onboarding summary. Reads the same agent
// metadata the fleet panel shows so the wizard and the Agents page cannot
// disagree. Returns null when the caller cannot see it or CertOps is off, and
// callers must treat null as "unknown", never as "nothing installed".

const { lookupAcmeStoreRecoveryByJob } = require("../certops/acmeStorePersistence");
const { listAgents } = require("../certops/agentRegistry");
const { consumerMatrix } = require("../certops/materialDistribution");
const { hasFreshCapability } = require("../certops/agentJobEligibility");
const { qualifiesAdcsPreflight, ADCS_PREFLIGHT_MAX_AGE_MS } = require("../certops/adcsPreflightGate");
const { CLOSED_WITHOUT_CERTIFICATE_SQL, endedBeforeSubmission } = require("../certops/certificateEnrollments");
const {
  CONTINUATION_STATES,
  DEFAULT_POLL_INTERVAL_SECONDS,
  TERMINAL: CLOSED_ENROLLMENT_STATES,
} = require("../certops/enrollmentLifecycle");

// Operations that only exist once execution is switched on in the agent.
const EXECUTION_OPERATIONS = new Set([
  "issue",
  "renew",
  "deploy",
  "reload",
  "revoke",
]);

function summarizeAgents(items, { now = Date.now(), since = null } = {}) {
  const agents = (items || []).filter(
    (a) => a.status !== "retired" && a.agentKind !== "diagnostic",
  );
  const sinceMs = since ? new Date(since).getTime() : null;
  const live = agents.filter((a) => a.livenessState === "live");
  const recent =
    sinceMs === null
      ? []
      : agents.filter((a) => new Date(a.createdAt).getTime() >= sinceMs);
  return {
    total: agents.length,
    live: live.length,
    registeredSinceToken: recent.length,
    executionEnabled: live.some((a) =>
      (a.supportedOperations || []).some((op) => EXECUTION_OPERATIONS.has(op)),
    ),
    items: agents.map((a) => ({
      id: a.id,
      wireAgentId: a.agentId,
      name: a.name,
      hostname: a.hostname,
      platform: a.platform,
      agentVersion: a.agentVersion,
      livenessState: a.livenessState,
      lastSeenAt: a.lastSeenAt,
      createdAt: a.createdAt || null,
      // True for an agent already in the workspace when the session began, so
      // the guide never counts it as installed by the session unless the
      // operator chose it ("My agent is already set up").
      existedBeforeSession:
        sinceMs !== null && new Date(a.createdAt).getTime() < sinceMs,
      compatibilityState: a.compatibilityState,
      clockDriftState: a.clockDriftState,
      ntpSynced: a.ntpSynced,
      declaredCapabilities: a.declaredCapabilities || [],
      claimEvidenceFresh: hasFreshCapability({ declaredCapabilities: a.declaredCapabilities,
        capabilitiesUpdatedAt: a.capabilitiesUpdatedAt, capability: "evidence-claim-binding-v1", now }),
      supportedOperations: a.supportedOperations || [],
      targetSelectors: a.targetSelectors || [],
      commandProfiles: a.commandProfiles || [],
    })),
    nowIso: new Date(now).toISOString(),
  };
}

// Job payloads and agent settings name the same key type differently.
const AGENT_KEY_ALGORITHMS = new Map([["ecdsa", "ec"], ["rsa", "rsa"]]);

/**
 * Service distribution is verified only with live consumer evidence. Files-only
 * installation can complete its policy without claiming a served certificate.
 * Existing groups or a publication alone prove neither result.
 * Each group carries session facts so the guide can ignore a distribution that
 * was already verified before the session began, unless the operator opts in.
 */
async function loadDistributionReality(
  pool,
  workspaceId,
  { now = Date.now(), since = null, groupId = null } = {},
) {
  const sinceMs = since ? new Date(since).getTime() : null;
  const selectedId = typeof groupId === "string" && UUID_PATTERN.test(groupId) ? groupId : null;
  const { rows } = await pool.query(
    `SELECT (SELECT COUNT(*)::int FROM certops_distribution_groups WHERE workspace_id = $1) AS groups,
            (SELECT COUNT(*)::int FROM certops_consumer_bindings WHERE workspace_id = $1) AS bindings`,
    [workspaceId],
  );
  const row = rows[0] || {};
  const items = await pool.query(
    `SELECT g.id, g.material_store_ref, g.created_at, g.material_store_provider,
            g.issuer_agent_id, g.issuance_profile_ref, g.profile_revision,
            (g.state='active' AND period.ended_at IS NULL) AS active,
            publication.id AS material_version_id, publication.published_at, publication.valid_to,
            publication.certificate_names, publication.certificate_key_algorithm,
            latest.generation AS latest_generation, latest.state AS latest_rollout_state,
            latest.verification_only,
            CASE WHEN latest.state='verified' THEN latest.observed_at END AS last_verified_at,
            CASE WHEN latest.state IN ('installed','verified') THEN latest.observed_at END AS last_completed_at
       FROM certops_distribution_groups g
       JOIN certops_management_periods period ON period.workspace_id=g.workspace_id AND period.id=g.management_period_id
       LEFT JOIN LATERAL (
         SELECT v.id,v.published_at,v.valid_to,
           job.payload->'sans' AS certificate_names,job.payload->>'keyAlgorithm' AS certificate_key_algorithm
         FROM certops_material_versions v
         JOIN certops_certificate_identities identity ON identity.workspace_id=v.workspace_id AND identity.id=v.certificate_identity_id
         JOIN certificate_jobs job ON job.workspace_id=v.workspace_id AND job.id=v.publishing_job_id
         WHERE v.workspace_id=g.workspace_id AND v.group_id=g.id AND v.management_period_id=period.id
           AND v.state='published' AND identity.lifecycle_status='active' AND v.valid_to>clock_timestamp()
         ORDER BY v.published_at DESC,v.id DESC LIMIT 1
       ) publication ON true
       LEFT JOIN LATERAL (
         SELECT r.generation,r.state,r.verification_only,
           COALESCE((SELECT MAX(d.observed_at) FROM certops_consumer_deployments d
             WHERE d.workspace_id=r.workspace_id AND d.rollout_id=r.id),r.created_at) AS observed_at
         FROM certops_distribution_rollouts r WHERE r.workspace_id=g.workspace_id AND r.group_id=g.id
         ORDER BY r.generation DESC,r.created_at DESC,r.id DESC LIMIT 1
       ) latest ON true
      WHERE g.workspace_id = $1
      ORDER BY ${selectedId ? "(g.id=$2::uuid) DESC," : ""} g.created_at DESC
      LIMIT 20`,
    selectedId ? [workspaceId, selectedId] : [workspaceId],
  );
  const consumers = items.rows.length ? await consumerMatrix({ client: pool, workspaceId, groupIds: items.rows.map(g => g.id) }) : [];
  const facts = items.rows.map((g) => {
      const bindings = consumers.filter(c => c.group_id === g.id && c.binding_state === "active");
      // A read-only verification can prove the already installed version.
      // Current consumer evidence, rather than whether work mutated the host,
      // determines completion; a coordinator result alone is insufficient.
      const completed = g.active !== false && ["installed", "verified"].includes(g.latest_rollout_state) &&
        bindings.length > 0 && bindings.every(c => c.converged === true && Number(c.desired_generation) === Number(g.latest_generation) &&
          !["failed", "orphaned_unknown_effect"].includes(c.latest_deployment?.stage));
      const verified = completed && g.latest_rollout_state === "verified" && bindings.every(c => c.live_verified === true);
      const createdMs = g.created_at ? new Date(g.created_at).getTime() : null;
      const lastVerifiedMs = g.last_verified_at
        ? new Date(g.last_verified_at).getTime()
        : null;
      const lastCompletedMs = g.last_completed_at
        ? new Date(g.last_completed_at).getTime()
        : null;
      // Work of this session: the group was created after the session began, or
      // a verified rollout was recorded after it began.
      const sessionWork =
        sinceMs === null ||
        (createdMs !== null && createdMs >= sinceMs) ||
        (lastVerifiedMs !== null && lastVerifiedMs >= sinceMs) ||
        (lastCompletedMs !== null && lastCompletedMs >= sinceMs);
      return {
        id: g.id,
        materialStoreRef: g.material_store_ref,
        provider: g.material_store_provider || "vault-kv2",
        issuerAgentId: g.issuer_agent_id,
        issuanceProfileRef: g.issuance_profile_ref,
        profileRevision: g.profile_revision,
        active: g.active === true,
        publication: g.active === true && g.material_version_id && g.published_at ? {
          materialVersionId: g.material_version_id,
          publishedAt: new Date(g.published_at).toISOString(),
          validTo: new Date(g.valid_to).toISOString(),
          // Destinations must allow exactly these names and this key type.
          // Both come from the approved publication: the inventory record can
          // describe another certificate after a later discovery.
          names: Array.isArray(g.certificate_names) ? g.certificate_names : [],
          keyAlgorithm: AGENT_KEY_ALGORITHMS.get(g.certificate_key_algorithm) || null,
        } : null,
        createdAt:
          createdMs === null ? null : new Date(createdMs).toISOString(),
        verified,
        completed,
        lastVerifiedAt:
          lastVerifiedMs === null
            ? null
            : new Date(lastVerifiedMs).toISOString(),
        lastCompletedAt:
          lastCompletedMs === null ? null : new Date(lastCompletedMs).toISOString(),
        // True when nothing about this group is work of the current session, so
        // the guide never counts it unless the operator chose it.
        existedBeforeSession: sinceMs !== null && !sessionWork,
      };
    });
  return {
    groups: row.groups || 0,
    bindings: row.bindings || 0,
    verified: facts.some(item => item.verified),
    completed: facts.some(item => item.completed),
    items: facts,
    outboxBacklog: await loadOutboxBacklog(pool, workspaceId, { now }),
  };
}

// Pending outbox rows that have been due for a while with nobody working on
// them. A deferred or backing-off row has a future next_retry_at, and a row a
// live worker holds has an unexpired lease, so neither counts. The window is
// generous (the worker defers for 60 s) because under Helm the worker starts
// fresh once a minute.
const OUTBOX_BACKLOG_MIN_AGE_MS = 5 * 60 * 1000;

async function loadOutboxBacklog(pool, workspaceId, { now = Date.now() } = {}) {
  const cutoff = new Date(now - OUTBOX_BACKLOG_MIN_AGE_MS);
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS n, MIN(next_retry_at) AS oldest
       FROM certops_outbox
      WHERE workspace_id = $1
        AND status = 'pending'
        AND next_retry_at <= $2
        AND (claimed_until IS NULL OR claimed_until < $3)`,
    [workspaceId, cutoff, new Date(now)],
  );
  const row = rows[0] || {};
  const count = row.n || 0;
  return {
    count,
    oldestAt: count > 0 && row.oldest ? new Date(row.oldest).toISOString() : null,
  };
}

/**
 * Status of a job the wizard created, scoped to this workspace. Reading it
 * from the database means a dry run only counts when it really ended as
 * dry_run_complete.
 */
async function loadJobStatus(pool, workspaceId, jobId, { since = null } = {}) {
  if (typeof jobId !== "string" || !/^[0-9a-f-]{36}$/i.test(jobId)) return null;
  const { rows } = await pool.query(
    `SELECT j.id, j.operation, j.status, j.mode, j.error_code, j.error_message,
            j.created_at,
            j.assigned_agent_id, j.payload->'target'->>'type' AS target_type,
            mc.status AS certificate_status, mc.id AS certificate_id,
            mc.token_id AS certificate_token_id
       FROM certificate_jobs j
       LEFT JOIN managed_certificates mc
         ON mc.workspace_id = j.workspace_id AND j.subject_type = 'managed_certificate' AND mc.id::text = j.subject_id
      WHERE j.workspace_id = $1 AND j.id = $2`,
    [workspaceId, jobId],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    id: row.id,
    operation: row.operation,
    agentId: row.assigned_agent_id || null,
    targetType: row.target_type || null,
    status: row.status,
    mode: row.mode,
    // An identical request returns the job it created the first time. True when
    // that was before the session began, so the guide does not count it.
    existedBeforeSession: Boolean(since && row.created_at) &&
      new Date(row.created_at).getTime() < new Date(since).getTime(),
    errorCode: row.error_code || null,
    // Shown in the wizard, so bounded; the full text stays in the job log.
    errorMessage: row.error_message ? String(row.error_message).slice(0, 300) : null,
    certificateStatus: row.certificate_status || null,
    certificateId: row.certificate_id || null,
    // Set once the issued certificate has an inventory token to carry groups.
    tokenId: row.certificate_token_id ?? null,
  };
}

/** Current installation evidence for the original Windows Store order. */
async function loadAcmeStoreIssuance(pool, workspaceId, { job, agentId, since }) {
  if (
    job?.operation !== "issue" ||
    job.mode !== "real" ||
    job.targetType !== "windows-cert-store" ||
    !job.agentId ||
    (agentId && job.agentId !== agentId)
  ) return null;

  const { rows } = await pool.query(
    `SELECT e.id, e.agent_id, e.certificate_id, e.state, e.current_job_id,
            current_job.status AS current_job_status,
            (mc.status = 'active' AND mc.fingerprint_sha256 = e.fingerprint_sha256) AS material_matches
       FROM certops_acme_store_enrollments e
       JOIN certificate_jobs original ON original.workspace_id=e.workspace_id AND original.id=e.original_job_id
       JOIN certificate_jobs current_job ON current_job.workspace_id=e.workspace_id AND current_job.id=e.current_job_id
       JOIN managed_certificates mc ON mc.workspace_id=e.workspace_id AND mc.id=e.certificate_id
      WHERE e.workspace_id=$1 AND e.original_job_id=$2::uuid
        AND e.agent_id=$3::uuid AND original.assigned_agent_id=e.agent_id
        AND original.subject_type='managed_certificate' AND original.subject_id=e.certificate_id::text
        AND original.operation='issue' AND original.mode='real'
        AND original.payload->'target'->>'type'='windows-cert-store'
        AND original.payload->'target'->>'store'='My'
        AND current_job.assigned_agent_id=e.agent_id
        AND current_job.subject_type=original.subject_type AND current_job.subject_id=original.subject_id
        AND current_job.mode='real'
        AND (current_job.id=original.id OR current_job.operation='continue-enrollment')
        AND ($4::timestamptz IS NULL OR original.created_at >= $4::timestamptz)`,
    [workspaceId, job.id, job.agentId, since],
  );
  const row = rows[0];
  if (!row) return null;
  const recovery = row.current_job_status === "orphaned_unknown_effect"
    ? await lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId: row.current_job_id })
    : null;
  return {
    jobId: job.id,
    currentJobId: row.current_job_id,
    agentId: row.agent_id,
    enrollmentId: row.id,
    certificateId: row.certificate_id,
    enrollmentState: row.state,
    installed: row.state === "installed" && row.material_matches === true && row.current_job_status === "succeeded",
    outcomeUncertain: row.state === "uncertain" || recovery?.outcomeUncertain === true,
    recoveryAvailable: recovery?.recoveryAvailable === true,
  };
}

const MAX_SESSION_CERTIFICATES = 20;

/**
 * The managed certificates this guide session produced: the issue and publish
 * jobs it created, AD CS enrollments started since the session began, and the
 * certificates an AD CS renewal profile of this session is attached to (the
 * chosen issuer's profiles when the operator reuses an issuer, else profiles
 * created since the session began). The last kind exists long before the
 * first enrollment. tokenId is null until the certificate has an inventory
 * token, and only tokens that still exist are returned. A request that closed
 * without a certificate is left out: the guide would wait for its token.
 */
async function loadSessionCertificates(
  pool,
  workspaceId,
  { jobs = [], since = null, adcsIssuerId = null, agentId = null } = {},
) {
  const found = new Map();
  const add = (certificateId, tokenId, source) => {
    if (!certificateId || found.has(certificateId)) return;
    found.set(certificateId, {
      certificateId,
      tokenId: tokenId ?? null,
      source,
    });
  };
  for (const { job, source } of jobs) {
    add(job?.certificateId, job?.tokenId, source);
  }
  const issuerId = typeof adcsIssuerId === "string" && UUID_PATTERN.test(adcsIssuerId) ? adcsIssuerId : null;
  const selectedAgent = typeof agentId === "string" && UUID_PATTERN.test(agentId) ? agentId : null;
  if (since) {
    const { rows } = await pool.query(
      `SELECT mc.id AS certificate_id, mc.token_id
         FROM certificate_enrollments e
         JOIN managed_certificates mc
           ON mc.workspace_id = e.workspace_id AND mc.id = e.certificate_id
        WHERE e.workspace_id = $1 AND e.created_at >= $2
          AND ($3::uuid IS NULL OR e.issuer_id = $3::uuid)
          AND ($4::uuid IS NULL OR e.agent_id = $4::uuid)
          AND mc.status NOT IN ('decommissioned')
          AND NOT (mc.token_id IS NULL AND ${CLOSED_WITHOUT_CERTIFICATE_SQL})
        ORDER BY e.created_at DESC
        LIMIT ${MAX_SESSION_CERTIFICATES}`,
      [workspaceId, since, issuerId, selectedAgent],
    );
    for (const row of rows) add(row.certificate_id, row.token_id, "enrollment");
  }
  if (since || issuerId) {
    const { rows } = await pool.query(
      `SELECT mc.id AS certificate_id, mc.token_id
         FROM managed_certificates mc
         JOIN certificate_profiles p
           ON p.workspace_id = mc.workspace_id AND p.id = mc.profile_id
         JOIN certificate_issuers i
           ON i.workspace_id = p.workspace_id AND i.id = p.issuer_id
        WHERE mc.workspace_id = $1
          AND i.kind = 'adcs'
          AND mc.status NOT IN ('decommissioned')
          AND (
            ($2::uuid IS NOT NULL AND i.id = $2::uuid)
            OR ($2::uuid IS NULL AND p.created_at >= $3::timestamptz)
          )
        ORDER BY mc.created_at DESC
        LIMIT ${MAX_SESSION_CERTIFICATES}`,
      [workspaceId, issuerId, since],
    );
    for (const row of rows) add(row.certificate_id, row.token_id, "profile");
  }
  return Array.from(found.values()).slice(0, MAX_SESSION_CERTIFICATES);
}

const MAX_OBSERVED_CERTIFICATES = 50;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CLUSTER_ID_PATTERN = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;

/**
 * Certificates that agents or the Kubernetes controller reported, narrowed to
 * what this session can own: those of the agent the operator chose, else of
 * agents enrolled since the session began; those of the named cluster, else
 * reported since the session began. The client narrows further by platform.
 * `total` counts the whole match, `items` is capped. tokenId is null until
 * the certificate has an inventory token to carry groups.
 */
async function loadObservedCertificates(
  pool,
  workspaceId,
  { since = null, agentId = null, clusterId = null } = {},
) {
  const agent =
    typeof agentId === "string" && UUID_PATTERN.test(agentId) ? agentId : null;
  const cluster =
    typeof clusterId === "string" && CLUSTER_ID_PATTERN.test(clusterId)
      ? clusterId
      : null;
  if (!since && !agent && !cluster) return { total: 0, items: [] };
  const { rows } = await pool.query(
    `SELECT mc.id AS certificate_id, mc.token_id, mc.source,
            mc.deployed_agent_id AS agent_id,
            split_part(mc.source_ref, '/', 1) AS cluster_id,
            COUNT(*) OVER()::int AS total
       FROM managed_certificates mc
       LEFT JOIN certops_agents a
         ON a.workspace_id = mc.workspace_id AND a.id = mc.deployed_agent_id
      WHERE mc.workspace_id = $1
        AND mc.status NOT IN ('decommissioned')
        AND (
          (mc.source IN ('agent_filesystem', 'agent_windows')
            AND (
              ($2::uuid IS NOT NULL AND mc.deployed_agent_id = $2::uuid)
              OR ($2::uuid IS NULL AND $3::timestamptz IS NOT NULL
                  AND a.created_at >= $3::timestamptz)
            ))
          OR (mc.source = 'cert_manager'
            AND (
              ($4::text IS NOT NULL AND split_part(mc.source_ref, '/', 1) = $4::text)
              OR ($4::text IS NULL AND $3::timestamptz IS NOT NULL
                  AND mc.created_at >= $3::timestamptz)
            ))
        )
      ORDER BY mc.created_at DESC
      LIMIT ${MAX_OBSERVED_CERTIFICATES}`,
    [workspaceId, agent, since, cluster],
  );
  return {
    total: rows[0]?.total || 0,
    items: rows.map((row) => ({
      certificateId: row.certificate_id,
      tokenId: row.token_id ?? null,
      source: row.source,
      agentId: row.agent_id || null,
      clusterId: row.source === "cert_manager" ? row.cluster_id || null : null,
    })),
  };
}

const PREFLIGHT_REASON_LIMIT = 6;

// What the guide needs to tell a draft from a failed check: whether a check
// has reported, the CA and template it ran against, and why it was unsafe.
function preflightFacts(row) {
  const pre = row.last_preflight;
  const reasons = [pre?.templateCheck, pre?.caCheck]
    .flatMap((check) => (Array.isArray(check?.reasons) ? check.reasons : []))
    .filter((r) => typeof r === "string" && r)
    .map((r) => r.slice(0, 200))
    .slice(0, PREFLIGHT_REASON_LIMIT);
  return {
    configured: Number(row.current_version) > 0,
    checked: Boolean(pre),
    caConfig: typeof pre?.caConfig === "string" ? pre.caConfig : null,
    template: typeof pre?.template === "string" ? pre.template : null,
    reasons,
  };
}

/**
 * AD CS issuers and profiles, by name and state only. An issuer counts as
 * confirmed once its current version has a pinned CA certificate, and as safe
 * once the last check found both the template and the CA safe. The check after
 * pinning counts only from an agent the guide may use: the chosen one, else one
 * enrolled since the session began. Another server's check proves nothing here.
 */
async function loadAdcsReality(
  pool,
  workspaceId,
  { now = Date.now(), since = null, issueJobId = null, agentId = null, issuerId = null } = {},
) {
  const sinceMs = since ? new Date(since).getTime() : null;
  const issuers = await pool.query(
    `SELECT i.id, i.name, i.last_preflight, i.current_version, i.created_at,
            i.revalidation_required, v.version, v.confirmed_at, v.ca_config, v.template, v.ca_key_sha256,
            j.status AS preflight_status,j.result_metadata AS preflight_metadata,j.created_at AS preflight_created_at,
            (v.confirmed_at IS NOT NULL AND v.ca_key_sha256 IS NOT NULL) AS confirmed,
            (SELECT COUNT(*)::int FROM certificate_profiles p
              WHERE p.workspace_id = i.workspace_id AND p.issuer_id = i.id) AS profile_count,
            (SELECT COUNT(*)::int FROM managed_certificates mc
               JOIN certificate_profiles p
                 ON p.workspace_id = mc.workspace_id AND p.id = mc.profile_id
              WHERE mc.workspace_id = i.workspace_id AND p.issuer_id = i.id
                AND mc.status NOT IN ('decommissioned')) AS attached_certificates,
            (SELECT COUNT(*)::int FROM certificate_enrollments e
              WHERE e.workspace_id=i.workspace_id AND e.issuer_id=i.id AND e.state='installed'
                AND e.deploy_target->>'type'='windows-iis'
                AND ($2::uuid IS NULL OR e.agent_id=$2::uuid)) AS installed_iis_enrollments,
            (j.id IS NOT NULL AND v.confirmed_at IS NOT NULL
              AND COALESCE(j.completed_at, j.updated_at) >= v.confirmed_at) AS checked_after_pin
       FROM certificate_issuers i
       LEFT JOIN certificate_issuer_versions v
         ON v.issuer_id = i.id AND v.version = i.current_version
       LEFT JOIN LATERAL (
         SELECT candidate.status,candidate.result_metadata,candidate.created_at,candidate.id,candidate.completed_at,candidate.updated_at
           FROM certificate_jobs candidate
          WHERE candidate.workspace_id=i.workspace_id AND candidate.operation='adcs-preflight'
            AND candidate.subject_id=i.id::text
            AND CASE WHEN $2::uuid IS NOT NULL THEN candidate.assigned_agent_id=$2::uuid
              ELSE $3::timestamptz IS NULL OR EXISTS (SELECT 1 FROM certops_agents checker
                WHERE checker.workspace_id=candidate.workspace_id AND checker.id=candidate.assigned_agent_id
                  AND checker.created_at >= $3::timestamptz) END
          ORDER BY candidate.preflight_seq DESC NULLS LAST,candidate.created_at DESC,candidate.id DESC LIMIT 1
       ) j ON TRUE
      WHERE i.workspace_id = $1 AND i.kind = 'adcs'
      ORDER BY i.created_at DESC
      LIMIT 20`,
    [workspaceId, typeof agentId === "string" && UUID_PATTERN.test(agentId) ? agentId : null, since],
  );
  const profiles = await pool.query(
    `SELECT COUNT(*)::int AS n
       FROM certificate_profiles p
       JOIN certificate_issuers i ON i.id = p.issuer_id
      WHERE p.workspace_id = $1 AND i.kind = 'adcs'`,
    [workspaceId],
  );
  const enrollments = await pool.query(
    `SELECT COUNT(*) FILTER (WHERE state = 'installed')::int AS installed
       FROM certificate_enrollments
      WHERE workspace_id = $1`,
    [workspaceId],
  );
  const overdue = await loadOverdueEnrollments(pool, workspaceId, { now });
  let storeIssuance = null;
  if ([issueJobId, agentId, issuerId].every((id) => typeof id === "string" && UUID_PATTERN.test(id))) {
    const result = await pool.query(
      `SELECT j.id AS job_id, j.status AS job_status, j.error_code, j.error_message, j.claimed_by_agent_id, j.attempt_count, j.mode,
              j.needs_operator_reconciliation, e.id AS enrollment_id, e.state AS enrollment_state,
              e.current_job_id, e.request_id, e.operator_request_id, e.next_poll_at, latest.status AS latest_job_status,
              e.certificate_id, e.agent_id, e.issuer_id, mc.status AS certificate_status, mc.fingerprint_sha256
         FROM certificate_jobs j
         JOIN certificate_enrollments e ON e.workspace_id=j.workspace_id AND e.id=j.enrollment_id
         JOIN managed_certificates mc ON mc.workspace_id=e.workspace_id AND mc.id=e.certificate_id
         LEFT JOIN certificate_jobs latest ON latest.workspace_id=e.workspace_id AND latest.id=e.current_job_id
        WHERE j.workspace_id=$1 AND j.id=$2::uuid AND j.operation='issue'
          AND e.agent_id=$3::uuid AND j.assigned_agent_id=e.agent_id
          AND e.issuer_id=$4::uuid AND e.deploy_target->>'type'='windows-cert-store'
          AND ($5::timestamptz IS NULL OR j.created_at >= $5::timestamptz)`,
      [workspaceId, issueJobId, agentId, issuerId, since],
    );
    const row = result.rows[0];
    if (row) storeIssuance = {
      jobId: row.job_id, certificateId: row.certificate_id, enrollmentId: row.enrollment_id,
      agentId: row.agent_id, issuerId: row.issuer_id, jobStatus: row.job_status,
      enrollmentState: row.enrollment_state, requested: true,
      installed: row.enrollment_state === "installed" && row.certificate_status === "active" && Boolean(row.fingerprint_sha256),
      // True only when nothing can have reached the CA, so asking again is safe.
      neverSubmitted: endedBeforeSubmission({
        enrollment: { state: row.enrollment_state, currentJobId: row.current_job_id,
          requestId: row.request_id, operatorRequestId: row.operator_request_id },
        job: { id: row.job_id, status: row.job_status, mode: row.mode, attemptCount: row.attempt_count, errorCode: row.error_code, errorMessage: row.error_message,
          claimedByAgentId: row.claimed_by_agent_id, needsOperatorReconciliation: row.needs_operator_reconciliation },
      }),
      // Later attempts run in jobs of their own, so jobStatus cannot tell this:
      // with no attempt active or planned, only an operator can move it on. The
      // scheduler never replaces a lost attempt, even when a date is planned.
      stalled: !CLOSED_ENROLLMENT_STATES.has(row.enrollment_state) &&
        !ACTIVE_JOB_STATUSES.includes(row.latest_job_status) &&
        (row.next_poll_at == null || row.latest_job_status === LOST_JOB_STATUS),
      // Job approval holds the later attempts too, not only the first job.
      awaitingApproval: row.latest_job_status === "pending_approval",
      served: null,
    };
  }
  return {
    issuers: issuers.rows.map((row) => {
      const confirmed = row.confirmed === true;
      const createdMs = row.created_at
        ? new Date(row.created_at).getTime()
        : null;
      return {
        id: row.id,
        name: row.name,
        confirmed,
        safe:
          row.last_preflight?.templateCheck?.verdict === "safe" &&
          row.last_preflight?.caCheck?.verdict === "safe",
        ...preflightFacts(row),
        createdAt:
          createdMs === null ? null : new Date(createdMs).toISOString(),
        // True for an issuer already in the workspace when the session began,
        // so the guide never counts it as created by the session unless the
        // operator chose it ("My Microsoft CA issuer is already set up").
        existedBeforeSession:
          sinceMs !== null && createdMs !== null && createdMs < sinceMs,
        profileCount: Number(row.profile_count) || 0,
        attachedCertificates: Number(row.attached_certificates) || 0,
        installedIisEnrollments: Number(row.installed_iis_enrollments) || 0,
        revalidationRequired: row.revalidation_required === true,
        // Renewal waits for a CA check taken after the CA certificate was
        // pinned. Null until a certificate is pinned.
        checkedAfterPin: confirmed ? qualifiesAdcsPreflight({
          status: row.preflight_status,result_metadata: row.preflight_metadata,created_at: row.preflight_created_at,
        },row,now) : null,
        preflightExpiresAt: row.preflight_created_at ? new Date(new Date(row.preflight_created_at).getTime() +
          ADCS_PREFLIGHT_MAX_AGE_MS).toISOString() : null,
      };
    }),
    profiles: profiles.rows[0]?.n || 0,
    installedEnrollments: enrollments.rows[0]?.installed || 0,
    storeIssuance,
    enrollments: { overdue },
  };
}

// Enrollments the CertOps worker should have picked up by now. The worker
// claims a due row (next_poll_at <= now) and clears next_poll_at, so a poll
// date that stays in the past with no job running means nobody is scheduling.
// A row waiting on the CA has a future poll date, and one waiting on a human
// (an approved job, a lost job, or an uncertain submission with no operator
// request id) is skipped. The 2x poll interval and 5 minute floor absorb a
// worker that starts fresh every minute (Helm) and a slow sweep.
const ENROLLMENT_OVERDUE_MIN_SECONDS = 5 * 60;
const ENROLLMENT_OVERDUE_SCAN_LIMIT = 200;
const ACTIVE_JOB_STATUSES = [
  "pending_approval",
  "approved",
  "pending",
  "claimed",
  "running",
];
const LOST_JOB_STATUS = "orphaned_unknown_effect";

function snapshotPollSeconds(bytes) {
  try {
    const snapshot = JSON.parse(Buffer.from(bytes).toString("utf8"));
    const seconds = Number(snapshot?.pollInterval);
    if (Number.isFinite(seconds) && seconds > 0) return seconds;
  } catch (_) {
    // Fall through to the default poll interval.
  }
  return DEFAULT_POLL_INTERVAL_SECONDS;
}

async function loadOverdueEnrollments(
  pool,
  workspaceId,
  { now = Date.now() } = {},
) {
  const nowMs = typeof now === "number" ? now : new Date(now).getTime();
  const floor = new Date(nowMs - ENROLLMENT_OVERDUE_MIN_SECONDS * 1000);
  const { rows } = await pool.query(
    `SELECT e.next_poll_at, e.snapshot_bytes
       FROM certificate_enrollments e
       LEFT JOIN certificate_jobs j
         ON j.workspace_id = e.workspace_id AND j.id = e.current_job_id
      WHERE e.workspace_id = $1
        AND e.state = ANY($2::text[])
        AND e.next_poll_at IS NOT NULL
        AND e.next_poll_at <= $3
        AND (j.status IS NULL OR NOT (j.status = ANY($4::text[])))
        AND (e.state <> 'submission_uncertain' OR e.operator_request_id IS NOT NULL)
      ORDER BY e.next_poll_at ASC
      LIMIT ${ENROLLMENT_OVERDUE_SCAN_LIMIT}`,
    [workspaceId, [...CONTINUATION_STATES], floor, [...ACTIVE_JOB_STATUSES, LOST_JOB_STATUS]],
  );
  let count = 0;
  let oldest = null;
  for (const row of rows) {
    const dueMs = new Date(row.next_poll_at).getTime();
    const graceSeconds = Math.max(
      2 * snapshotPollSeconds(row.snapshot_bytes),
      ENROLLMENT_OVERDUE_MIN_SECONDS,
    );
    if (!Number.isFinite(dueMs) || nowMs - dueMs < graceSeconds * 1000) continue;
    count += 1;
    if (oldest === null || dueMs < oldest) oldest = dueMs;
  }
  return {
    count,
    oldestDueAt: oldest === null ? null : new Date(oldest).toISOString(),
  };
}

async function loadControllerReality(pool, workspaceId) {
  const { rows } = await pool.query(
    `SELECT controller_cluster_id AS cluster_id, MAX(created_at) AS last_reported_at
       FROM certificate_controller_observations
      WHERE workspace_id = $1
      GROUP BY controller_cluster_id
      ORDER BY MAX(created_at) DESC
      LIMIT 10`,
    [workspaceId],
  );
  return {
    clusters: rows.map((row) => ({
      clusterId: row.cluster_id,
      lastReportedAt: row.last_reported_at
        ? new Date(row.last_reported_at).toISOString()
        : null,
    })),
  };
}

async function loadCertopsReality(
  pool,
  {
    workspaceId,
    role,
    enabled,
    since,
    dryRunJobId,
    issueJobId,
    storeIssueJobId,
    windowsDestination,
    publishJobId,
    chosenAgentId,
    adcsIssuerId,
    clusterId,
    distributionGroupId,
  },
) {
  if (enabled !== true) return null;
  if (role !== "admin" && role !== "workspace_manager") return null;
  const agents = await listAgents({ workspaceId, client: pool });
  // A row in "provisioning" only means an order was requested. It becomes an
  // observed certificate once it holds real material.
  const certs = await pool.query(
    `SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE status = 'active')::int AS active,
            COUNT(*) FILTER (
              WHERE status IN ('discovered', 'active', 'renewing', 'expiring', 'expired')
            )::int AS observed
       FROM managed_certificates
      WHERE workspace_id = $1 AND status NOT IN ('decommissioned')`,
    [workspaceId],
  );
  const distribution = await loadDistributionReality(pool, workspaceId, {
    since,
    groupId: distributionGroupId,
  });
  const dryRun = await loadJobStatus(pool, workspaceId, dryRunJobId);
  const issueJob = await loadJobStatus(pool, workspaceId, issueJobId, { since });
  const acmeStoreIssuance = windowsDestination === "store"
    ? await loadAcmeStoreIssuance(pool, workspaceId, { job: issueJob, agentId: chosenAgentId, since })
    : null;
  const publishJob = await loadJobStatus(pool, workspaceId, publishJobId);
  const adcs = await loadAdcsReality(pool, workspaceId, { since, issueJobId: storeIssueJobId, agentId: chosenAgentId, issuerId: adcsIssuerId });
  const sessionCertificates = await loadSessionCertificates(pool, workspaceId, {
    jobs: [
      { job: issueJob, source: "issue" },
      { job: publishJob, source: "publish" },
    ],
    since,
    adcsIssuerId,
    agentId: chosenAgentId,
  });
  const controllers = await loadControllerReality(pool, workspaceId);
  const observed = await loadObservedCertificates(pool, workspaceId, {
    since,
    agentId: chosenAgentId,
    clusterId,
  });
  return {
    adcs,
    controllers,
    agents: summarizeAgents(agents.items, { since }),
    distribution,
    dryRun,
    issueJob,
    acmeStoreIssuance,
    sessionCertificates,
    observedCertificates: observed,
    certificates: {
      total: certs.rows[0]?.total || 0,
      active: certs.rows[0]?.active || 0,
      observed: certs.rows[0]?.observed || 0,
    },
  };
}

module.exports = {
  summarizeAgents,
  loadCertopsReality,
  loadAdcsReality,
  loadControllerReality,
  loadDistributionReality,
  loadOutboxBacklog,
  loadOverdueEnrollments,
  loadJobStatus,
  loadAcmeStoreIssuance,
  loadSessionCertificates,
  loadObservedCertificates,
  EXECUTION_OPERATIONS,
};
