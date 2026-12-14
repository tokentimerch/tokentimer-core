-- Previous attempts have no reliable claim-time capability snapshot.
ALTER TABLE certops_agent_log_stream
  ADD COLUMN IF NOT EXISTS disabled_reason TEXT
    CHECK (disabled_reason IS NULL OR (
      status = 'disabled' AND NOT streaming_enabled
      AND disabled_reason IN ('capability_stale', 'capability_not_declared')
    ));
