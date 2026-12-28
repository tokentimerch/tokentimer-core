"use strict";

/**
 * Record a user's request to run a configuration now.
 *
 * The flag survives a failed background dispatch. Requests made before the
 * worker claims one share the same run. The next claim always increments the
 * generation by one and consumes the flag, so run_generation identifies the
 * run that will answer this request even before it exists.
 *
 * @returns {Promise<object|null>} null when the configuration is missing or disabled
 */
async function requestAutoSyncRun(db, { configId, workspaceId }) {
  const { rows } = await db.query(
    `WITH requested AS (
       UPDATE auto_sync_configs SET pending_manual_run = TRUE,
              next_sync_at = CASE WHEN active_run_id IS NULL THEN NOW() ELSE next_sync_at END,
              updated_at = NOW()
        WHERE id = $1 AND workspace_id = $2 AND enabled = TRUE
        RETURNING id, provider, next_sync_at, pending_manual_run, run_generation,
                  run_generation + 1 AS expected_generation,
                  CASE WHEN lease_until > NOW() THEN active_run_id END AS live_run_id
     )
     SELECT requested.*, NOW() AS requested_at FROM requested`,
    [configId, workspaceId],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    state: row.live_run_id ? "queued" : "starting",
    run_generation: String(row.expected_generation),
    requested_at: row.requested_at,
    active_run: row.live_run_id
      ? { run_id: row.live_run_id, generation: String(row.run_generation) }
      : null,
    config: {
      id: row.id,
      provider: row.provider,
      next_sync_at: row.next_sync_at,
      pending_manual_run: row.pending_manual_run,
    },
  };
}

module.exports = { requestAutoSyncRun };
