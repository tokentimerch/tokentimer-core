ALTER TABLE certops_consumer_bindings ADD COLUMN connector text
  CHECK (connector IS NULL OR (connector = 'windows-material-store-only-v1' AND verification_policy = 'installed'));
ALTER TABLE certops_consumer_deployments ADD COLUMN connector text
  CHECK (connector IS NULL OR (connector = 'windows-material-store-only-v1' AND verification_policy = 'installed'));

-- Connector changes require a fresh authorization revision, and every rollout
-- snapshot is tied to the binding that was approved.
CREATE FUNCTION certops_guard_store_connector_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.connector IS DISTINCT FROM OLD.connector
     AND NEW.authorization_revision <= OLD.authorization_revision THEN
    RAISE EXCEPTION 'Invalid consumer authorization' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_certops_guard_store_connector_binding BEFORE UPDATE ON certops_consumer_bindings
  FOR EACH ROW EXECUTE FUNCTION certops_guard_store_connector_binding();

CREATE FUNCTION certops_guard_store_connector_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE source_connector text;
BEGIN
  SELECT connector INTO source_connector FROM certops_consumer_bindings
    WHERE workspace_id=NEW.workspace_id AND group_id=NEW.group_id AND id=NEW.binding_id
      AND assigned_agent_id=NEW.assigned_agent_id AND authorization_revision=NEW.authorization_revision;
  IF NOT FOUND OR source_connector IS DISTINCT FROM NEW.connector THEN
    RAISE EXCEPTION 'Invalid consumer authorization' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_certops_guard_store_connector_snapshot BEFORE INSERT ON certops_consumer_deployments
  FOR EACH ROW EXECUTE FUNCTION certops_guard_store_connector_snapshot();

CREATE FUNCTION certops_guard_store_connector_job() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE intent jsonb; snapshot_connector text;
BEGIN
  IF NEW.operation='deploy-from-store' THEN
    intent := NEW.payload->'materialDeployment';
  ELSIF NEW.operation='reconcile-from-store' THEN
    intent := NEW.payload->'materialReconciliation'->'intent';
  ELSE
    RETURN NEW;
  END IF;
  IF intent IS NULL THEN RETURN NEW; END IF;
  SELECT d.connector INTO snapshot_connector FROM certops_consumer_deployments d
    WHERE d.workspace_id=NEW.workspace_id AND d.rollout_id::text=intent->>'rolloutId'
      AND d.binding_id::text=intent->>'bindingId';
  IF FOUND AND snapshot_connector IS DISTINCT FROM intent->>'connector' THEN
    RAISE EXCEPTION 'Invalid consumer authorization' USING ERRCODE='23514';
  END IF;
  IF NOT FOUND AND intent->>'connector' IS NOT NULL THEN
    RAISE EXCEPTION 'Invalid consumer authorization' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_certops_guard_store_connector_job BEFORE INSERT OR UPDATE OF payload,operation ON certificate_jobs
  FOR EACH ROW EXECUTE FUNCTION certops_guard_store_connector_job();

CREATE FUNCTION certops_guard_store_connector_snapshot_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.connector IS DISTINCT FROM OLD.connector THEN
    RAISE EXCEPTION 'Invalid consumer authorization' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_certops_guard_store_connector_snapshot_change BEFORE UPDATE OF connector ON certops_consumer_deployments
  FOR EACH ROW EXECUTE FUNCTION certops_guard_store_connector_snapshot_change();
