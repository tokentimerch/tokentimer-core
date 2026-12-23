CREATE TABLE workspace_automation_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 3 AND 100),
  token_prefix TEXT NOT NULL UNIQUE CHECK (token_prefix ~ '^ttauto_[a-f0-9]{16}$'),
  token_hash TEXT NOT NULL CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  scopes TEXT[] NOT NULL CHECK (
    cardinality(scopes) > 0 AND scopes <@ ARRAY['scan', 'import', 'cleanup']::TEXT[]
  ),
  inventory_token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '8760 hours')
);

CREATE INDEX workspace_automation_tokens_workspace_idx
  ON workspace_automation_tokens (workspace_id, created_at DESC, id);
