ALTER TABLE workspace_automation_tokens
  DROP CONSTRAINT workspace_automation_tokens_scopes_check,
  ADD CONSTRAINT workspace_automation_tokens_scopes_check CHECK (
    cardinality(scopes) > 0 AND scopes <@ ARRAY['scan', 'import', 'cleanup', 'renew']::TEXT[]
  ),
  ADD UNIQUE (workspace_id, id);

ALTER TABLE operator_action_plans
  ALTER COLUMN connection_id DROP NOT NULL,
  ADD COLUMN automation_token_id UUID,
  ADD FOREIGN KEY (workspace_id, automation_token_id)
    REFERENCES workspace_automation_tokens(workspace_id, id) ON DELETE CASCADE,
  ADD CHECK (
    (connection_id IS NOT NULL AND automation_token_id IS NULL) OR
    (connection_id IS NULL AND automation_token_id IS NOT NULL AND operation = 'renew')
  );

ALTER TABLE operator_action_requests
  ALTER COLUMN connection_id DROP NOT NULL,
  ALTER COLUMN user_id DROP NOT NULL,
  ADD COLUMN automation_token_id UUID,
  ADD FOREIGN KEY (workspace_id, automation_token_id)
    REFERENCES workspace_automation_tokens(workspace_id, id) ON DELETE CASCADE,
  ADD UNIQUE (automation_token_id, request_id),
  ADD CHECK (
    (connection_id IS NOT NULL AND user_id IS NOT NULL AND automation_token_id IS NULL) OR
    (connection_id IS NULL AND user_id IS NULL AND automation_token_id IS NOT NULL AND operation = 'renew')
  );
