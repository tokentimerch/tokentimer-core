-- Record memberships that the system admin role created or raised, so that
-- removing the role can undo them. Existing rows stay NULL: their origin is
-- unknown and they are never changed automatically.
ALTER TABLE workspace_memberships ADD COLUMN IF NOT EXISTS system_admin_grant TEXT;

ALTER TABLE workspace_memberships DROP CONSTRAINT IF EXISTS workspace_memberships_system_admin_grant_check;
ALTER TABLE workspace_memberships ADD CONSTRAINT workspace_memberships_system_admin_grant_check
  CHECK (system_admin_grant IS NULL
    OR (system_admin_grant IN ('created', 'raised') AND role = 'workspace_manager'));

-- Any other statement that sets the role takes the membership over. This covers
-- accepted invitations, role changes, group mappings and direct SQL.
CREATE OR REPLACE FUNCTION workspace_memberships_release_system_admin_grant()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.system_admin_grant IS NOT DISTINCT FROM OLD.system_admin_grant THEN
    NEW.system_admin_grant := NULL;
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_workspace_memberships_release_system_admin_grant ON workspace_memberships;
CREATE TRIGGER trg_workspace_memberships_release_system_admin_grant
  BEFORE UPDATE OF role ON workspace_memberships
  FOR EACH ROW WHEN (OLD.system_admin_grant IS NOT NULL)
  EXECUTE FUNCTION workspace_memberships_release_system_admin_grant();
