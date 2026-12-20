ALTER TABLE certops_certificate_identities ADD COLUMN IF NOT EXISTS restore_audit_event_id INTEGER;

CREATE OR REPLACE FUNCTION certops_restore_audit_matches(event_id INTEGER, workspace UUID, identity UUID, fingerprint TEXT)
RETURNS BOOLEAN LANGUAGE sql VOLATILE AS $$
  SELECT EXISTS (SELECT 1 FROM audit_events a
    WHERE a.id = event_id AND a.workspace_id = workspace
      AND a.action = 'CERTOPS_CERTIFICATE_RESTORED'
      AND a.metadata->>'identityId' = identity::text
      AND a.metadata->>'fingerprintSha256' = fingerprint
      AND jsonb_typeof(a.metadata->'reason') = 'string'
      AND length(btrim(a.metadata->>'reason')) BETWEEN 1 AND 512
      AND a.metadata->>'reason' !~ '[[:cntrl:]]'
      AND a.actor_user_id IS NOT NULL
      AND a.metadata ? 'actorUserId'
      AND a.metadata->'actorUserId' = to_jsonb(a.actor_user_id)
      AND a.xmin = ((pg_current_xact_id()::text::numeric % 4294967296)::text)::xid)
$$;

CREATE OR REPLACE FUNCTION certops_keep_certificate_identity_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.fingerprint_sha256 := certops_normalize_fingerprint(NEW.fingerprint_sha256);
    IF NEW.restore_audit_event_id IS NOT NULL THEN
      RAISE EXCEPTION 'Invalid restore proof' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.fingerprint_sha256 IS DISTINCT FROM OLD.fingerprint_sha256 THEN
      RAISE EXCEPTION 'CertOps certificate identity is immutable' USING ERRCODE = '23514';
    END IF;
    IF OLD.lifecycle_status = 'decommissioned' AND NEW.lifecycle_status = 'active' THEN
      IF NEW.restore_audit_event_id IS NULL OR NEW.restore_audit_event_id IS NOT DISTINCT FROM OLD.restore_audit_event_id
        OR NOT certops_restore_audit_matches(NEW.restore_audit_event_id, NEW.workspace_id, NEW.id, NEW.fingerprint_sha256) THEN
        RAISE EXCEPTION 'CertOps restore requires a matching audit event' USING ERRCODE = '23514';
      END IF;
    ELSIF NEW.restore_audit_event_id IS DISTINCT FROM OLD.restore_audit_event_id THEN
      RAISE EXCEPTION 'Invalid restore proof change' USING ERRCODE = '23514';
    ELSIF (OLD.lifecycle_status = 'revoked' AND NEW.lifecycle_status IN ('active', 'decommissioned')) THEN
      RAISE EXCEPTION 'CertOps retired lifecycle is terminal' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION certops_verify_restore_audit_at_commit()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.lifecycle_status = 'decommissioned' AND NEW.lifecycle_status = 'active'
    AND NOT certops_restore_audit_matches(NEW.restore_audit_event_id, NEW.workspace_id, NEW.id, NEW.fingerprint_sha256) THEN
    RAISE EXCEPTION 'CertOps restore audit event missing at commit' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS certops_restore_audit_at_commit ON certops_certificate_identities;
CREATE CONSTRAINT TRIGGER certops_restore_audit_at_commit
  AFTER UPDATE ON certops_certificate_identities DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (OLD.lifecycle_status = 'decommissioned' AND NEW.lifecycle_status = 'active')
  EXECUTE FUNCTION certops_verify_restore_audit_at_commit();
