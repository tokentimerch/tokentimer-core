CREATE TABLE certops_acme_file_issuance_receipts (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  job_id UUID NOT NULL,
  claim_id UUID NOT NULL,
  attempt_count INTEGER NOT NULL CHECK (attempt_count > 0),
  agent_id UUID NOT NULL REFERENCES certops_agents(id),
  managed_certificate_id UUID NOT NULL,
  certificate_identity_id UUID NOT NULL,
  issuer_pem TEXT NOT NULL CHECK (octet_length(issuer_pem) <= 32768),
  operation_id TEXT NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 128),
  fingerprint_sha256 TEXT NOT NULL CHECK (fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  issuer_fingerprint_sha256 TEXT NOT NULL CHECK (issuer_fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  certificate_pem TEXT NOT NULL CHECK (octet_length(certificate_pem) <= 32768),
  directory_url TEXT NOT NULL CHECK (length(directory_url) <= 2048),
  account_id TEXT NOT NULL CHECK (length(account_id) BETWEEN 1 AND 512),
  account_uri TEXT NOT NULL CHECK (length(account_uri) <= 2048),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (workspace_id, job_id),
  UNIQUE (workspace_id, job_id, fingerprint_sha256, issuer_fingerprint_sha256),
  FOREIGN KEY (workspace_id, managed_certificate_id) REFERENCES managed_certificates(workspace_id, id),
  FOREIGN KEY (workspace_id, certificate_identity_id) REFERENCES certops_certificate_identities(workspace_id, id),
  FOREIGN KEY (workspace_id, job_id) REFERENCES certificate_jobs(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_certops_acme_file_issuance_receipts_certificate
  ON certops_acme_file_issuance_receipts (workspace_id, managed_certificate_id, fingerprint_sha256);

ALTER TABLE certificate_jobs DROP CONSTRAINT certificate_jobs_operation_check;
ALTER TABLE certificate_jobs ADD CONSTRAINT certificate_jobs_operation_check CHECK (operation IN
  ('issue','renew','deploy','deploy-from-store','cleanup-from-store','reconcile-from-store','reload','revoke','noop',
   'protocol_smoke','distribute-trust','revoke-trust','continue-enrollment','adcs-preflight','adcs-installation-proof',
   'revoke-from-issuer','verify-issuer-revocation'));

ALTER TABLE certificate_jobs ADD CONSTRAINT certops_issuer_revocation_leaf_required CHECK (
  operation <> 'revoke-from-issuer' OR
  COALESCE(payload->'issuerRevocation'->>'certificateSha256', '') ~ '^[a-f0-9]{64}$'
);

-- started_at is kept from the first lease confirmation, which precedes any work
-- on the agent. release records why a finished request no longer blocks the leaf.
ALTER TABLE certificate_jobs
  ADD COLUMN issuer_revocation_started_at TIMESTAMPTZ,
  ADD COLUMN issuer_revocation_release TEXT,
  ADD CONSTRAINT certops_issuer_revocation_release_check CHECK (
    (operation = 'revoke-from-issuer' OR
      (issuer_revocation_started_at IS NULL AND issuer_revocation_release IS NULL)) AND
    (issuer_revocation_release IS NULL OR
      (issuer_revocation_release IN ('not_sent', 'ca_rejected') AND status = 'blocked'))
  );

CREATE FUNCTION certops_guard_issuer_revocation_start() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.issuer_revocation_release IS NOT NULL AND
     NEW.issuer_revocation_release IS DISTINCT FROM OLD.issuer_revocation_release THEN
    RAISE EXCEPTION 'Issuer revocation release is immutable' USING ERRCODE = '23514';
  END IF;
  NEW.issuer_revocation_started_at := COALESCE(OLD.issuer_revocation_started_at, NEW.lease_renewed_at);
  RETURN NEW;
END $$;
CREATE TRIGGER trg_certops_issuer_revocation_start BEFORE UPDATE ON certificate_jobs
  FOR EACH ROW WHEN (NEW.operation = 'revoke-from-issuer')
  EXECUTE FUNCTION certops_guard_issuer_revocation_start();

-- A new request for a leaf needs proof that the previous one did not revoke it:
-- it ended before any work started, nothing was sent, or the CA rejected it.
CREATE UNIQUE INDEX uq_certops_issuer_revocation_leaf
  ON certificate_jobs (workspace_id, (payload->'issuerRevocation'->>'certificateSha256'))
  WHERE operation = 'revoke-from-issuer' AND issuer_revocation_release IS NULL
    AND NOT (issuer_revocation_started_at IS NULL AND status IN ('cancelled', 'rejected', 'failed', 'blocked'));

-- The subject of a status check is the revocation request it verifies.
CREATE UNIQUE INDEX uq_certops_live_issuer_revocation_check
  ON certificate_jobs (workspace_id, subject_id)
  WHERE operation = 'verify-issuer-revocation' AND status IN ('pending', 'claimed', 'running');

-- One row per review of the exact certificate by the requester. A policy or
-- permission change clears the live review together with its approval.
CREATE TABLE certops_issuer_revocation_reviews (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  job_id UUID NOT NULL,
  sequence INTEGER NOT NULL CHECK (sequence > 0),
  confirmed_by_user_id INTEGER NOT NULL,
  confirmed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  policy_revision BIGINT NOT NULL CHECK (policy_revision > 0),
  requires_independent_approval BOOLEAN NOT NULL,
  approved_by_user_id INTEGER,
  approved_at TIMESTAMPTZ,
  cleared_at TIMESTAMPTZ,
  cleared_reason TEXT CHECK (cleared_reason IN
    ('approval_setting_changed', 'permission_changed', 'workspace_policy_changed')),
  PRIMARY KEY (workspace_id, job_id, sequence),
  FOREIGN KEY (workspace_id, job_id) REFERENCES certificate_jobs(workspace_id, id),
  CHECK ((approved_at IS NULL) = (approved_by_user_id IS NULL)),
  CHECK (approved_by_user_id IS NULL OR
    (requires_independent_approval AND approved_by_user_id <> confirmed_by_user_id)),
  CHECK ((cleared_at IS NULL) = (cleared_reason IS NULL))
);
CREATE UNIQUE INDEX uq_certops_issuer_revocation_live_review
  ON certops_issuer_revocation_reviews (workspace_id, job_id) WHERE cleared_at IS NULL;

-- These states describe the CA submission only.
CREATE TABLE certops_issuer_revocation_submissions (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  job_id UUID NOT NULL,
  claim_id UUID NOT NULL,
  attempt_count INTEGER NOT NULL CHECK (attempt_count > 0),
  agent_id UUID NOT NULL REFERENCES certops_agents(id),
  issuance_job_id UUID NOT NULL,
  certificate_identity_id UUID NOT NULL,
  fingerprint_sha256 TEXT NOT NULL CHECK (fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  approved_by_user_id INTEGER,
  approved_at TIMESTAMPTZ,
  approved_payload_hash TEXT,
  submission_state TEXT NOT NULL CHECK (submission_state IN ('accepted', 'rejected', 'unknown', 'refused_before_send')),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (workspace_id, job_id),
  FOREIGN KEY (workspace_id, job_id) REFERENCES certificate_jobs(workspace_id, id),
  FOREIGN KEY (workspace_id, issuance_job_id) REFERENCES certops_acme_file_issuance_receipts(workspace_id, job_id),
  FOREIGN KEY (workspace_id, certificate_identity_id) REFERENCES certops_certificate_identities(workspace_id, id)
);

-- One row per request that may have reached the CA. It keeps pointing to the
-- original leaf and issuer, whatever the registration contains later.
CREATE TABLE certops_issuer_revocation_verifications (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  job_id UUID NOT NULL,
  issuance_job_id UUID NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  issuer_fingerprint_sha256 TEXT NOT NULL,
  basis TEXT NOT NULL CHECK (basis IN ('accepted', 'unknown')),
  state TEXT NOT NULL DEFAULT 'checking' CHECK (state IN ('checking', 'confirmed', 'deadline_passed')),
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deadline_at TIMESTAMPTZ NOT NULL,
  next_check_at TIMESTAMPTZ,
  confirmed_observation_id UUID,
  confirmed_verdict TEXT CHECK (confirmed_verdict = 'revoked'),
  confirmed_at TIMESTAMPTZ,
  PRIMARY KEY (workspace_id, job_id),
  UNIQUE (workspace_id, job_id, fingerprint_sha256, issuer_fingerprint_sha256),
  FOREIGN KEY (workspace_id, job_id) REFERENCES certificate_jobs(workspace_id, id),
  FOREIGN KEY (workspace_id, issuance_job_id, fingerprint_sha256, issuer_fingerprint_sha256)
    REFERENCES certops_acme_file_issuance_receipts(workspace_id, job_id, fingerprint_sha256, issuer_fingerprint_sha256),
  CHECK (deadline_at >= started_at),
  CHECK ((state = 'checking') = (next_check_at IS NOT NULL)),
  CHECK ((state = 'confirmed') = (confirmed_observation_id IS NOT NULL)),
  CHECK ((state = 'confirmed') = (confirmed_verdict IS NOT NULL)),
  CHECK ((state = 'confirmed') = (confirmed_at IS NOT NULL))
);
CREATE INDEX idx_certops_issuer_revocation_checks_due
  ON certops_issuer_revocation_verifications (next_check_at) WHERE state = 'checking';

-- Signed OCSP or CRL evidence reported by the issuing agent for that exact pair.
CREATE TABLE certops_issuer_revocation_observations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  request_job_id UUID NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  issuer_fingerprint_sha256 TEXT NOT NULL,
  source_job_id UUID NOT NULL,
  claim_id UUID NOT NULL,
  attempt_count INTEGER NOT NULL CHECK (attempt_count > 0),
  agent_id UUID NOT NULL REFERENCES certops_agents(id),
  verdict TEXT NOT NULL CHECK (verdict IN
    ('revoked', 'good', 'issuer_revoked', 'unknown', 'not_configured', 'disabled')),
  chain_status TEXT NOT NULL CHECK (chain_status IN ('valid', 'invalid', 'unknown')),
  checked_at TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ,
  detail TEXT CHECK (length(detail) <= 256),
  revoked_issuer_fingerprint_sha256 TEXT CHECK (revoked_issuer_fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, source_job_id),
  UNIQUE (workspace_id, request_job_id, id, verdict),
  FOREIGN KEY (workspace_id, request_job_id, fingerprint_sha256, issuer_fingerprint_sha256)
    REFERENCES certops_issuer_revocation_verifications(workspace_id, job_id, fingerprint_sha256, issuer_fingerprint_sha256),
  FOREIGN KEY (workspace_id, source_job_id) REFERENCES certificate_jobs(workspace_id, id),
  -- A definite verdict needs a valid chain and evidence that was still current on receipt.
  CHECK (verdict NOT IN ('revoked', 'good', 'issuer_revoked') OR
    (chain_status = 'valid' AND valid_until IS NOT NULL AND valid_until > checked_at AND valid_until > received_at))
);
CREATE INDEX idx_certops_issuer_revocation_observations_request
  ON certops_issuer_revocation_observations (workspace_id, request_job_id, received_at DESC);
ALTER TABLE certops_issuer_revocation_verifications
  ADD CONSTRAINT certops_issuer_revocation_confirming_observation_fk
  FOREIGN KEY (workspace_id, job_id, confirmed_observation_id, confirmed_verdict)
  REFERENCES certops_issuer_revocation_observations(workspace_id, request_job_id, id, verdict);

-- History stays until its workspace is deleted. A review can only be approved
-- once and cleared once; a verification can only move towards its conclusion.
CREATE FUNCTION certops_guard_issuer_revocation_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF NOT EXISTS (SELECT 1 FROM workspaces WHERE id = OLD.workspace_id) THEN RETURN OLD; END IF;
  ELSIF TG_TABLE_NAME = 'certops_issuer_revocation_reviews' THEN
    IF OLD.cleared_at IS NULL
       AND (OLD.approved_at IS NULL OR
         (NEW.approved_at, NEW.approved_by_user_id) IS NOT DISTINCT FROM (OLD.approved_at, OLD.approved_by_user_id))
       AND to_jsonb(NEW) - ARRAY['approved_at', 'approved_by_user_id', 'cleared_at', 'cleared_reason']
         = to_jsonb(OLD) - ARRAY['approved_at', 'approved_by_user_id', 'cleared_at', 'cleared_reason'] THEN
      RETURN NEW;
    END IF;
  ELSIF TG_TABLE_NAME = 'certops_issuer_revocation_verifications' THEN
    IF OLD.state <> 'confirmed' AND NOT (OLD.state = 'deadline_passed' AND NEW.state = 'checking')
       AND to_jsonb(NEW) - ARRAY['state', 'next_check_at', 'confirmed_observation_id', 'confirmed_verdict', 'confirmed_at']
         = to_jsonb(OLD) - ARRAY['state', 'next_check_at', 'confirmed_observation_id', 'confirmed_verdict', 'confirmed_at'] THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'Issuer revocation history is immutable' USING ERRCODE = '23514';
END $$;
CREATE TRIGGER trg_certops_issuer_revocation_reviews_history BEFORE UPDATE OR DELETE
  ON certops_issuer_revocation_reviews FOR EACH ROW EXECUTE FUNCTION certops_guard_issuer_revocation_history();
CREATE TRIGGER trg_certops_issuer_revocation_submissions_history BEFORE UPDATE OR DELETE
  ON certops_issuer_revocation_submissions FOR EACH ROW EXECUTE FUNCTION certops_guard_issuer_revocation_history();
CREATE TRIGGER trg_certops_issuer_revocation_verifications_history BEFORE UPDATE OR DELETE
  ON certops_issuer_revocation_verifications FOR EACH ROW EXECUTE FUNCTION certops_guard_issuer_revocation_history();
CREATE TRIGGER trg_certops_issuer_revocation_observations_history BEFORE UPDATE OR DELETE
  ON certops_issuer_revocation_observations FOR EACH ROW EXECUTE FUNCTION certops_guard_issuer_revocation_history();
