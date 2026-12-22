-- Latest result of each alert channel test, one row per destination.
-- workspace_id is NULL for a deployment-wide provider test (SMTP).
-- target_fingerprint is a digest: no URL, address or credential is stored.
CREATE TABLE IF NOT EXISTS alert_channel_tests (
  id BIGSERIAL PRIMARY KEY,
  workspace_id UUID REFERENCES workspaces(id) ON DELETE CASCADE,
  channel TEXT NOT NULL CHECK (channel IN ('email', 'webhooks', 'whatsapp')),
  target_fingerprint TEXT NOT NULL CHECK (target_fingerprint ~ '^[a-f0-9]{64}$'),
  outcome TEXT NOT NULL CHECK (outcome IN ('accepted', 'failed', 'uncertain')),
  error_code TEXT CHECK (error_code IS NULL OR char_length(error_code) BETWEEN 1 AND 128),
  tested_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  tested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_channel_tests_workspace_target
  ON alert_channel_tests (workspace_id, channel, target_fingerprint)
  WHERE workspace_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_alert_channel_tests_deployment_target
  ON alert_channel_tests (channel, target_fingerprint)
  WHERE workspace_id IS NULL;

-- Latest delivery per workspace and channel without reading other workspaces.
CREATE INDEX IF NOT EXISTS idx_delivery_log_workspace_channel_status_time
  ON alert_delivery_log (workspace_id, channel, status, sent_at DESC);

-- Latest import per workspace without reading its whole audit history.
CREATE INDEX IF NOT EXISTS idx_audit_import_workspace_time
  ON audit_events (workspace_id, occurred_at DESC)
  WHERE action IN ('TOKENS_IMPORTED', 'DOMAIN_CHECKER_IMPORT', 'CERTOPS_CERTIFICATE_IMPORTED');
