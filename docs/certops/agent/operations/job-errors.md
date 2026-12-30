# Diagnose an agent job

Check the local service log before retrying. Setting `TT_AGENT_LOG_STREAM=off` stops streaming without changing registration. A later heartbeat cannot recover output for an attempt that began with streaming disabled.

Log lines are prefixed `tokentimer-agent:` on stderr. Evidence for rejected
jobs arrives as `policy.checked` items; execution steps report
`validation.passed`/`validation.failed`/`deployment.updated` items with a
`step` metadata entry (`acme`, `deploy`, `reload`, `verify`).

## Uncertain results

- **`orphaned_unknown_effect` / `needsOperatorReconciliation`**: live host
  state is uncertain (failed multi-target rollback, first-ever deploy with
  no prior backup after a post-deploy failure, unresolved local side-effect
  journal on restart, or lease reaper expiry after renewal in the
  side-effect-risk window). Inspect the host paths and the job's
  `reconciliation_reason`, and reconcile the actual host state before
  requesting replacement work for the same certificate/target. There is no
  general dashboard action to clear this flag. Preserve the job evidence and
  obtain support for the affected recovery path rather than editing database
  flags or deleting local journals. This is not a policy rejection.

  For shared certificates in the Windows Certificate Store without IIS,
  follow [Recover a consumer](../../wildcard-vault-operations.md#recover-a-consumer).

  For Windows ACME store jobs, a failure before the order, such as an
  unreachable CA or a refused account, ends as **Failed**. Fix the cause and
  renew again. An uncertain order blocks later renewals of that certificate with
  `CERTOPS_ACME_STORE_ORDER_UNCERTAIN`. Open the job details and choose **Recover
  on original agent** after entering a reason and acknowledging uncertainty.
  Keep that agent and its protected state in place. If the continuation verifies
  the installation, **Jobs** shows the original job as **Reconciled** and its
  details identify the resolving job. If the agent confirms that no order was
  placed, the original job is also **Reconciled**: start a new renewal yourself.
  If the outcome stays uncertain, preserve the journal and inspect the original
  order with the CA before requesting replacement work.
  If **Recover on original agent** is unavailable, preserve the agent journal,
  original CA order and local key. Contact support before requesting a replacement.

## Dispatch and policy

- **`dry_run_complete`**: expected terminal for `mode:"dry_run"` jobs. If a
  real job somehow reports it, the control plane rejects the result
  (`CERTOPS_AGENT_RESULT_STATUS_INVALID`).
- **Job `blocked`, "no control-plane signing key is pinned yet"**: execution
  is enabled but `signing-key-pin.json` is absent (the register response did
  not carry `signingKeyId`/`signingPublicKeyPem`). Restore the verified pin or
  replace registration using separate protected state against a control plane
  that dispatches signing key info. A new bootstrap token alone does not
  re-pin an existing registration. The heartbeat's
  `pinnedSigningKeyId` will be null until then.
- **Agent registers and heartbeats, but never claims a pending job**: check
  `execution.enabled`. When it is not true, the agent is observe-only and
  never polls for jobs, so no job result is expected from it. Enable claims
  with `execution.enabled: true` while retaining `execution.dryRun: true`
  to test signed dry-run jobs before allowing real work.
- **No result at all, lease expired, `job_integrity_failed` in the agent log**:
  missing/malformed signed fields, a signing key id mismatch (rotation lag or
  forgery), a signature that does not verify against the canonical payload, or
  a malformed validity window (`expiresAt` before `issuedAt`). This is
  deliberate: an integrity verdict is terminal and silent, so there is no
  `rejected` result and no `policy.checked` evidence item to read. Look for the
  detail in the agent's own log. If it persists after a control-plane key
  rotation, inspect the verified pin and supported signing-key rotation path;
  a fresh bootstrap token does not re-pin an existing credential.
- **`rejected` with `clock_drift_suspected`**: the adjusted time fell
  outside `[issuedAt - tolerance, expiresAt + tolerance]`. Check NTP sync on
  the agent host, and compare the heartbeat's `clockOffsetMs` against
  `execution.clockDriftToleranceMs`. Stale dispatches (jobs queued longer
  than their validity window) produce the same reason.
- **`rejected` with `job_replay_rejected`**: the nonce+jobId pair was
  already consumed, or the replay cache is full of unexpired entries (the
  detail string distinguishes the two). A full cache means the control plane
  is dispatching faster than nonces expire; it never silently evicts.
- **`rejected` with a policy reason** (`target_out_of_scope`,
  `command_not_allowlisted`, `path_not_allowlisted`,
  `ca_endpoint_not_allowlisted`, `dns_zone_not_allowlisted`,
  `dns_provider_not_allowlisted`, `key_export_requested`): the agent-local
  allowlist does not cover the job's reference. Fix the agent's `policy`
  block (or `declaredTargetSelectors`); the control plane cannot override this.

## Delivery and service errors

- **`could not verify the live endpoint` or `fingerprint mismatch`**: check the
  service on the agent's configured verification host and port. A connection
  refusal, timeout, TLS error or missing peer certificate means no fingerprint
  was available. A mismatch means a different certificate was served.
  `default site:` identifies the check without SNI. If the job shows a name
  starting with `tokentimer-probe.` and the server requires a configured name,
  use the exact hostname in the [deployment check](../execution.md#renewal-execution-chain).
- **`could not read a valid certificate from the deployed file`**: check that
  the agent can read the deployed PEM after reload. Check the rollback
  evidence and [recover the job](../operations.md#recover-a-failed-job) before
  retrying.

- **`acme step failed` with "the command was killed (SIGKILL) before it
  finished"**: something stopped the ACME client, usually the memory limit of
  the Linux service. The agent itself keeps running. [Find the cause and raise
  the limit](../linux/installer.md#memory-limit) if needed, then
  [recover the job](../operations.md#recover-a-failed-job).
- **The agent ran a job to completion but the control plane never shows a
  result**: the result is most likely still sitting in the local outbox
  (`<configDir>/outbox/`), retrying delivery with backoff and jitter. Check
  the agent log for outbox-transmission-failure lines. See [outbox retention and quarantine](../configuration/state.md#state-files). Inspect a quarantined result and [reconcile the original job](../operations.md#recover-a-failed-job) before submitting work.
- **`distribute-trust`/`revoke-trust` settles, but a later `revoke-trust` on
  the same target fails with the agent's own `receipt_pending_install`**:
  the prior job's OS mutation actually succeeded, but the agent's local
  receipt-finalize write failed afterward (`receipt_finalize_conflict`,
  recorded in the installation row's `last_error` on the control plane
  rather than unwinding the row). Re-run `distribute-trust` for that same
  target; this retries the finalize write and clears the stale receipt
  state, after which `revoke-trust` will proceed normally.
- **Startup failure mentioning the replay store**: the store file exists but
  is corrupted or unreadable. This is treated as a tamper signal; inspect
  the file before deleting it manually.
- **Startup failure mentioning the signing key pin**: `signing-key-pin.json`
  is corrupted. Preserve state and restore a verified pin or use a separate replacement registration.
- **Heartbeat stops and the process exits with a "retired" log line**: the
  control plane returned HTTP 410; this is a clean, intentional shutdown.
  The exit status is **86**, paired with `RestartPreventExitStatus=86` in the
  unit; `systemctl status` shows `inactive (dead)` with `status=86`. Do not
  confuse this with `activating (auto-restart)` + `status=1/FAILURE`, which
  *is* a real startup/registration failure and needs
  `journalctl -u tokentimer-agent -n 50 --no-pager`.
- **A job stays `pending` and this agent never claims it**: the job is pinned
  to a different agent (normally the one that discovered the certificate) or
  requires a target selector this agent does not declare. See [job assignment](../../../../.github/maintainers/certops/agent/protocol.md#which-agent-gets-a-job-exclusivity-vs-assignment); this is routing, not an agent fault.
- **Renew job creation refused for a certificate visible in inventory**:
  `409 CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE`. The certificate was only
  observed (endpoint/domain monitor), so no agent holds its key. Install an
  agent on the host that serves it.
- **Agent healthy but automatic renewals never happen**: a control-plane
  problem, not an agent one. The `certops` worker target
  (`worker-certops` / `cronjob-certops`) creates renewal jobs; without it,
  or with `CERTOPS_ENABLED` out of sync between API and worker, the
  scheduler counts every certificate as skipped and nothing renews.

[Return to troubleshooting](../operations.md#troubleshooting)
