ALTER TABLE workspace_contacts
  ADD COLUMN automatic_owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;

-- Existing contacts may be manually maintained even if they match a creator's email.
CREATE INDEX workspace_contacts_automatic_owner_user_idx
  ON workspace_contacts (automatic_owner_user_id)
  WHERE automatic_owner_user_id IS NOT NULL;
