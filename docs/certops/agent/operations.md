# Agent operations and troubleshooting

Use this guide after installation for upgrades, compatibility, logs, failed jobs, and retirement. Preserve the state directory: it contains the agent credential, pinned signing key, custody state, and recovery journals. Issuer bundles under `material-artifacts` and consumer staging under `material-consumer-staging` can contain private keys and persist across renewals or generations. Restrict access and manage their retention as sensitive recovery evidence; resolve uncertain jobs and preserve needed evidence before disposal.

<a id="9-troubleshooting"></a>

## Troubleshooting

[Registration and heartbeat](#registration-replacement-and-declaration-refresh) · [Agent logs and job errors](operations/job-errors.md) · [Linux memory limit](linux/installer.md#memory-limit) · [Windows recovery](windows/recovery.md) · [Compatibility](operations/compatibility.md)

## Registration replacement and declaration refresh

A registered agent reuses its stored credential and `agentId` on restart. Supplying a fresh bootstrap token to that same state directory does not replace its identity or signing-key pin; the agent scrubs the unnecessary token. Preserve the original protected state directory, including recovery journals and key-custody receipts.

Configuration changes do not require a replacement registration. After restart, authenticated heartbeats publish the configured command-profile names, including an explicit empty list to remove stale profiles. Observe-only agents publish no supported execution operations and never claim jobs. Setting `TT_AGENT_LOG_STREAM=off` withdraws the log-stream capability while retaining the registered identity and credential.

After a restart the agent waits for a successful heartbeat before claiming jobs. If jobs stay pending, check heartbeat errors in the agent service log. Job output distinguishes an outdated heartbeat from an agent that did not advertise streaming. A later heartbeat cannot recover output from an attempt that started with streaming disabled.

A retired identity cannot register again with a new bootstrap token: the control plane returns `CERTOPS_AGENT_REGISTRATION_CONFLICT` without consuming that token or overwriting working state. A replacement needs a new `agentId` and separate protected state. Coordinate any installed Windows service handoff and custody migration separately; registering an independent replacement process does not transfer the predecessor's jobs, journals, or keys.

## Recover a failed job

Check the agent log, protected journal, CA order and live endpoint. Record the original job ID and any certificate fingerprint.

- **The result is awaiting delivery.** Restore connectivity or restart the same enrolled agent. Let its outbox deliver the original result while the control plane can still accept it.
- **An automatic ACME renewal failed.** Fix the cause. Client exits 1–127 and lease expiry or agent loss before execution allow retries after 1, 3, 6 and 12 hours, then daily for three days. Shared publications and **Windows Certificate Store only** jobs require manual recovery.
- **An automatic retry is blocked.** TokenTimer sends one alert per certificate expiry when a later retry cannot start because the CA limit is reached or its assigned agent is offline or retired. Check the job, then wait for capacity or reconnect the agent: the retry continues when the block clears. If the agent was retired and **Jobs** still shows a pending retry for this certificate, select **Cancel job** and wait for **Job cancelled**. Then [replace the agent](#replace-a-lost-host) and renew manually.
- **A job shows `Automatic renewal is off`.** No agent can take it until you switch automatic renewal back on. To renew now, cancel the job, then renew manually.
- **The timeline shows `automatic_retry_scheduled`.** This intermediate failure qualified for another attempt. Approval, a pause or a disabled profile can delay it without another alert. Check Audit for the attempt number and previous job. Lifting a pause allows retries to resume.
- **No retry applies or all seven failed.** Before you submit new work, open the certificate's timeline in **Jobs**. If it shows `automatic_retry_scheduled` or a running attempt, wait. Otherwise, resolve the cause first. When the evidence shows `clientStarted=false`, the ACME client did not start, so there is no CA order to check. In any other case, check the CA order and confirm that the job ended without issuance or deployment. A successful manual renewal ends the series. A retryable manual failure restarts the current delay.
- **The certificate was issued for a file target.** Deploy the existing certificate when its key is usable. If it is already installed, finish the missing reload and verify the live endpoint. If the endpoint already serves it, re-scan and record the result.
- **IIS issuance or binding was interrupted.** The agent rejects standalone `deploy` for `windows-iis`. Preserve the CA order, agent journal and CNG key. After the original attempt ends, inspect the machine store and existing binding. If the correct certificate is installed with its private key and the binding still serves the old certificate, use your approved IIS binding procedure on that host and verify the result over TLS. If you cannot confirm that the certificate and key match, reconcile the original request with the issuer before retrying. For AD CS, follow [installation recovery](adcs/recovery.md#installation-recovery).
- **The effects are uncertain.** Hold new work for the affected certificate until you can reconcile the evidence.

### Replace a lost host

If the original host is recoverable with its protected state intact, repair that agent and reconcile its jobs. For a lost host, hold affected renewals and check surviving CA, inventory and endpoint evidence. Retire the old fleet row after its jobs finish. If the host is gone and a lease blocks retirement, [force-retire with a reason](operations/retirement.md#forced-agent-retirement-and-in-flight-work) and reconcile the orphaned jobs. Enroll the replacement with a new `agentId` and separate protected state, then retarget renewal and deployment. For HTTP-01, have the new agent discover the certificate file and choose **Set up automatic renewal** on the new record. Recover keys through approved custody procedures. Reissue if the old key is unavailable, including a non-exportable key on the lost host. [Verify the live endpoint](../verify-live-service.md) before resuming renewals.

<a id="fleet-compatibility-clock-drift-and-liveness-control-plane"></a>
<a id="supported-platform--tool-version-matrix"></a>
<a id="wire-contract-compatibility-upgrade-ordering"></a>

## Upgrade and uninstall

[Supported versions](operations/compatibility.md#supported-platform--tool-version-matrix) · [Upgrade order](operations/compatibility.md#wire-contract-compatibility-upgrade-ordering) · [Controlled Windows reinstall](windows/recovery.md#reinstall-an-enrolled-agent)

Upgrade the control plane before agents. Download and verify the new package, then re-run the platform installer using the original settings. On Linux, reapply the original write-path, ACME webroot, CA, trust-store and service reload options. The installer keeps a custom [memory limit](linux/installer.md#memory-limit). Preserve the original state directory and verify the same agent appears in the fleet. The installer still asks for a bootstrap token on an upgrade: a registered agent keeps its credential and does not use it, so paste any value that starts with `ttboot_` (or set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused`). Preserve config, credentials, signing pins, keys, and journals. Confirm a fresh heartbeat and compatibility before dispatching real work.

**Linux rollback.** Before returning to an agent older than 0.24.0, clear any custom memory limit. Run the current installer with your original options and `--memory-max default`, then run the older installer without `--memory-max`. If you already rolled back, repeat these steps in the same order. Otherwise, the older service retains the limit and can stop when a child process exceeds it.

<a id="forced-agent-retirement-and-in-flight-work"></a>
<a id="clean-exit-on-retirement-exit-code-86"></a>

Retire the agent in the fleet panel after its jobs finish. `install-agent.sh --uninstall` or `install-agent.ps1 --uninstall` removes the service and app while preserving state. Review and back up custody and recovery state before any manual deletion.

[Forced retirement](operations/retirement.md#forced-agent-retirement-and-in-flight-work) · [Exit code 86](operations/retirement.md#clean-exit-on-retirement-exit-code-86)

### Unattended Windows upgrades

[Verify and extract the classic package](windows/verify-archive.md#check-the-package) in a separate folder. Run the installer elevated and noninteractively with the enrolled API URL and workspace ID. With the enrolled credential present, set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused` for the installer process. Advance from a small batch after exit `0` and a fresh, compatible heartbeat from each original fleet row at the target version. Pause the wave on a nonzero exit or interruption. A failed classic upgrade health check can restore the previous package, service command and environment and still return exit `1`. Check the service and confirm a fresh heartbeat at the previous version on the original fleet row before counting the rollback as recovered. Preserve state and package recovery directories, and [reconcile uncertain jobs](#recover-a-failed-job) before retrying.

### Linux removal behavior

`install-agent.sh --uninstall` stops and disables the service, then removes the app directory, unit file, generated drop-ins, and polkit rule. It preserves the state directory and system user. Retire the agent in the dashboard too; otherwise the fleet continues to list it until the stale-agent sweep marks it offline. Manually delete state only after preserving required credentials, custody keys, and recovery journals.

## Deploy and update agents at scale

[Unattended Windows installation](windows/rollout.md#unattended-classic-installation) · [Worked Windows rollout](windows/rollout.md#worked-rollout-for-500-windows-agents) · [Unattended upgrades](#unattended-windows-upgrades)

### Try an update on a Linux VM

Upgrade the control plane before agents. Download and verify the new package, then re-run the platform installer using the same settings. Preserve config, credentials, signing pins, keys, and journals. Confirm a fresh heartbeat and compatibility before dispatching real work.

[Linux installation](install-linux.md#install-and-run) · [Upgrade and uninstall](#upgrade-and-uninstall) · [Test a signed job](../agent.md#test-a-signed-job)

## Unusable custody key

A renewal can stop with `agent custody key does not match the deployed certificate` or `agent custody key is quarantined after a failed promotion`, and no staging key remains. The agent refuses to reuse a key it cannot prove belongs to the deployed certificate.

A rotation that is rolled back after a failed reload or verify restores the previous key into custody automatically. A promotion whose outcome is unknown stays quarantined, and so does a host affected before that fix. To recover, stop renewals for the certificate, delete the custody key named in the error (`<state>/keys/<certificate id>.key.pem`) and, when present, its `.custody-quarantine` marker. The next renewal issues a new key and installs it with the new certificate.

## Related

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Linux installation](install-linux.md) · [Windows installation](install-windows.md)
