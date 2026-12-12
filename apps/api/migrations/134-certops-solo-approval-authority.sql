ALTER TABLE certificate_jobs
  ADD COLUMN approval_authority TEXT
  CHECK (approval_authority = 'solo_confirmation');

ALTER TABLE certops_job_approvals
  ADD COLUMN approval_authority TEXT
  CHECK (approval_authority = 'solo_confirmation');
