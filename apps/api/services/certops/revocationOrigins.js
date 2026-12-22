"use strict";

const { pool } = require("../../db/database");

const MAX_AGENTS = 200;
const MAX_ORIGINS = 1000;

// The latest result for each place an agent currently observes. A slot row is
// used only when the same observation has no certificate instance.
const OBSERVED = `
  SELECT split_part(observed.source_ref, '/', 1) AS agent_id,
         certops_normalize_fingerprint(observed.observed_fingerprint_sha256) AS fingerprint,
         observed.public_metadata->'observedRevocation' AS result, observed.observed_at AS seen_at, observed.id
    FROM certificate_instances observed
   WHERE observed.workspace_id = $1 AND observed.source IN ('agent_filesystem', 'agent_windows')
     AND observed.presence_state IS DISTINCT FROM 'confirmed_absent'
     AND observed.public_metadata ? 'observedRevocation'
  UNION ALL
  SELECT split_part(observed.source_ref, '/', 1), observed.fingerprint_sha256,
         observed.observed_revocation, observed.captured_at, observed.id
    FROM certops_slot_observations observed
   WHERE observed.workspace_id = $1 AND observed.source IN ('agent_filesystem', 'agent_windows')
     AND observed.observed_revocation IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM certificate_instances instance
       WHERE instance.workspace_id = observed.workspace_id AND instance.target_id = observed.target_id
         AND instance.source = observed.source AND instance.source_ref = observed.source_ref
         AND certops_normalize_fingerprint(instance.observed_fingerprint_sha256) = observed.fingerprint_sha256
         AND instance.presence_state IS DISTINCT FROM 'confirmed_absent')`;

const iso = (value) => (value ? new Date(value).toISOString() : null);

function monitoringState(verdict) {
  if (verdict === "disabled" || verdict === "not_configured") return verdict;
  return verdict === "invalid_observation" || !verdict ? "unknown" : "enabled";
}

/**
 * Lists the responder origins that observed certificates advertise, for each
 * agent that observes them. It is read-only: approval lives in the agent's own
 * configuration, and nothing here contacts an address or reaches an agent.
 */
async function listRevocationOrigins({ client = pool, workspaceId, fingerprintSha256 = null }) {
  const fingerprint = fingerprintSha256 || null;
  const { rows: agents } = await client.query(
    `WITH observed AS (${OBSERVED}),
     latest AS (
       SELECT DISTINCT ON (agent_id) agent_id, result, seen_at FROM observed
        ORDER BY agent_id, seen_at DESC NULLS LAST, id DESC)
     SELECT agent.agent_id, agent.name, agent.hostname, agent.platform, agent.status, latest.seen_at,
            latest.result->>'verdict' AS verdict,
            latest.result->'diagnostics'->'approvedOriginCount' AS approved_origin_count,
            latest.result ? 'diagnostics' AS reports_addresses
       FROM latest JOIN certops_agents agent
         ON agent.workspace_id = $1 AND agent.agent_id = latest.agent_id AND agent.status <> 'retired'
      WHERE $2::text IS NULL OR EXISTS (
        SELECT 1 FROM observed WHERE observed.agent_id = latest.agent_id AND observed.fingerprint = $2)
      ORDER BY COALESCE(agent.name, agent.hostname, agent.agent_id), agent.agent_id
      LIMIT ${MAX_AGENTS + 1}`,
    [workspaceId, fingerprint],
  );
  const listed = agents.slice(0, MAX_AGENTS);
  const ids = listed.map((agent) => agent.agent_id);
  if (!ids.length) return { items: [], truncated: false };

  // An origin is described by the most recent observation that names it.
  const { rows: origins } = await client.query(
    `WITH observed AS (${OBSERVED}),
     advertised AS (
       SELECT observed.agent_id, observed.fingerprint, observed.seen_at, entry
         FROM observed CROSS JOIN LATERAL jsonb_array_elements(
           CASE WHEN jsonb_typeof(observed.result->'diagnostics'->'endpoints') = 'array'
             THEN observed.result->'diagnostics'->'endpoints' ELSE '[]'::jsonb END) AS entry
        WHERE observed.agent_id = ANY($3::text[]) AND entry->>'origin' IS NOT NULL)
     SELECT agent_id, entry->>'origin' AS origin,
            (array_agg(entry->>'approval' ORDER BY seen_at DESC NULLS LAST))[1] AS approval,
            array_agg(DISTINCT entry->>'kind') AS kinds,
            (array_agg(DISTINCT entry->>'ca') FILTER (WHERE entry->>'ca' IS NOT NULL))[1:10] AS cas,
            array_agg(DISTINCT entry->>'outcome') AS outcomes,
            count(DISTINCT fingerprint)::int AS certificate_count,
            COALESCE(bool_or(fingerprint = $2::text), false) AS used_by_certificate,
            max(seen_at) AS last_seen_at
       FROM advertised GROUP BY agent_id, entry->>'origin'
      ORDER BY agent_id, entry->>'origin' LIMIT ${MAX_ORIGINS + 1}`,
    [workspaceId, fingerprint, ids],
  );
  let certificateRows = [];
  if (fingerprint) {
    ({ rows: certificateRows } = await client.query(
      `WITH observed AS (${OBSERVED})
       SELECT DISTINCT ON (agent_id) agent_id, result FROM observed
        WHERE fingerprint = $2 AND agent_id = ANY($3::text[])
        ORDER BY agent_id, seen_at DESC NULLS LAST, id DESC`,
      [workspaceId, fingerprint, ids],
    ));
  }
  const certificates = new Map(certificateRows.map((row) => [row.agent_id, row.result?.diagnostics]));
  const byAgent = new Map(ids.map((id) => [id, []]));
  for (const row of origins.slice(0, MAX_ORIGINS)) {
    byAgent.get(row.agent_id).push({
      origin: row.origin, approval: row.approval, kinds: row.kinds, certificateAuthorities: row.cas || [],
      outcomes: row.outcomes, certificateCount: row.certificate_count,
      ...(fingerprint ? { usedByCertificate: row.used_by_certificate } : {}),
      lastSeenAt: iso(row.last_seen_at),
    });
  }
  return {
    items: listed.map((agent) => ({
      agentId: agent.agent_id, name: agent.name, hostname: agent.hostname, platform: agent.platform, status: agent.status,
      monitoring: monitoringState(agent.verdict),
      // Older agents report a verdict but neither addresses nor an origin count.
      reportsAddresses: agent.reports_addresses === true,
      approvedOriginCount: agent.approved_origin_count ?? null,
      reportedAt: iso(agent.seen_at),
      origins: byAgent.get(agent.agent_id),
      ...(fingerprint ? {
        certificateEndpoints: certificates.get(agent.agent_id)?.endpoints || [],
        certificateEndpointCount: certificates.get(agent.agent_id)?.endpointCount ?? 0,
      } : {}),
    })),
    truncated: agents.length > MAX_AGENTS || origins.length > MAX_ORIGINS,
  };
}

module.exports = { listRevocationOrigins };
