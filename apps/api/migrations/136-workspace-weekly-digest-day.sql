ALTER TABLE workspace_settings
  ADD COLUMN IF NOT EXISTS weekly_digest_day SMALLINT NOT NULL DEFAULT 1
  CHECK (weekly_digest_day BETWEEN 1 AND 7);
