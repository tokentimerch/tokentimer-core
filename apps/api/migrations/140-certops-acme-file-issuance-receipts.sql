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
   'revoke-from-issuer'));

ALTER TABLE certificate_jobs ADD CONSTRAINT certops_issuer_revocation_leaf_required CHECK (
  operation <> 'revoke-from-issuer' OR
  COALESCE(payload->'issuerRevocation'->>'certificateSha256', '') ~ '^[a-f0-9]{64}$'
);

CREATE UNIQUE INDEX uq_certops_issuer_revocation_leaf
  ON certificate_jobs (workspace_id, (payload->'issuerRevocation'->>'certificateSha256'))
  WHERE operation = 'revoke-from-issuer' AND (attempt_count > 0 OR status NOT IN ('cancelled', 'rejected'));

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
