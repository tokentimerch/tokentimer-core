-- Keep every physical-domain owner, including after workspace deletion.
-- A verified, committed successor becomes the only active owner.
ALTER TABLE certops_deployment_destination_operations
  DROP CONSTRAINT certops_deployment_destination_operations_pkey,
  DROP CONSTRAINT certops_destination_mutation_domain_unique,
  ADD PRIMARY KEY (operation_id),
  ADD COLUMN superseded_by_operation_id text UNIQUE CHECK (superseded_by_operation_id ~ '^[a-f0-9]{64}$'),
  ADD COLUMN predecessor_operation_id text UNIQUE CHECK (predecessor_operation_id ~ '^[a-f0-9]{64}$'),
  ADD COLUMN handoff_observation_job_id uuid UNIQUE,
  ADD COLUMN handoff_evidence_sha256 text CHECK (handoff_evidence_sha256 ~ '^[a-f0-9]{64}$'),
  ADD UNIQUE (workspace_id, mutation_domain_sha256, operation_id),
  ADD FOREIGN KEY (workspace_id, mutation_domain_sha256, superseded_by_operation_id)
    REFERENCES certops_deployment_destination_operations(workspace_id, mutation_domain_sha256, operation_id)
    DEFERRABLE INITIALLY DEFERRED,
  ADD FOREIGN KEY (workspace_id, mutation_domain_sha256, predecessor_operation_id)
    REFERENCES certops_deployment_destination_operations(workspace_id, mutation_domain_sha256, operation_id),
  ADD CHECK (superseded_by_operation_id IS DISTINCT FROM operation_id),
  ADD CHECK (predecessor_operation_id IS DISTINCT FROM operation_id),
  ADD CHECK ((predecessor_operation_id IS NULL) = (handoff_observation_job_id IS NULL)
         AND (predecessor_operation_id IS NULL) = (handoff_evidence_sha256 IS NULL));

CREATE UNIQUE INDEX certops_destination_active_mutation_domain_unique
  ON certops_deployment_destination_operations (mutation_domain_sha256)
  WHERE superseded_by_operation_id IS NULL;

-- With workspace Job approval off, an appliance deployment is authorized by
-- the workspace policy instead of a second person.
ALTER TABLE certificate_jobs
  DROP CONSTRAINT certificate_jobs_approval_authority_check,
  ADD CONSTRAINT certificate_jobs_approval_authority_check CHECK (approval_authority = 'solo_confirmation'
    OR (approval_authority = 'workspace_policy' AND operation = 'execute-deployment-destination'));

ALTER TABLE certops_job_approvals
  DROP CONSTRAINT certops_job_approvals_approval_authority_check,
  ADD CONSTRAINT certops_job_approvals_approval_authority_check
    CHECK (approval_authority IN ('solo_confirmation', 'workspace_policy'));
