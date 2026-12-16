# Agent operations and troubleshooting

Protect the agent's state directory. It holds credentials, signing pins, keys, receipts and recovery journals. Issuer bundles in `material-artifacts` and consumer files in `material-consumer-staging` can contain private keys across renewals. Resolve uncertain jobs and preserve recovery evidence before disposing of these files.

<a id="9-troubleshooting"></a>

## Troubleshooting

| Symptom | First check |
|---|---|
| Registration failed | Check the API URL, workspace, token and private CA settings. Preserve [registration state](configuration/state.md#encrypted-registration-recovery). |
| No heartbeat | Check `Get-Service TokenTimerAgent` and the Windows Application log, or `sudo journalctl -u tokentimer-agent -n 50 --no-pager` on Linux. [Exit 86](operations/retirement.md#clean-exit-on-retirement-exit-code-86) means the agent retired. |
| Heartbeat but no jobs | Check approval, `execution.enabled`, assigned agent and target selectors. After a restart, check for a new heartbeat before [testing signed dispatch](../agent.md#test-a-signed-job). |
| Job rejected or result missing | Check the [agent log and error codes](operations/job-errors.md) before submitting more work. |
| Automatic renewals stopped | Check `worker-certops` or the CertOps CronJob and ensure the API and worker agree on `CERTOPS_ENABLED`. |

## Registration replacement and declaration refresh

Restart the same enrolled agent after [editing its configuration](configuration.md#config-directory). Its next successful heartbeat publishes command profiles, including an empty list to remove old profiles. The agent waits for that heartbeat before claiming jobs. A new bootstrap token cannot replace a stored identity or signing pin.

If **Agent output** is missing, check whether the heartbeat was stale or the agent did not advertise streaming. `TT_AGENT_LOG_STREAM=off` disables streaming without changing the agent's identity. A later heartbeat cannot recover output from an attempt that started without streaming.

A retired identity cannot register again (`CERTOPS_AGENT_REGISTRATION_CONFLICT`). The token remains unused. For a replacement, use a new `agentId` and separate protected state. Arrange Windows service handoff and key migration separately.

## Recover a failed job

Check the agent log, protected journal, CA order and live endpoint. Record the original job ID and any certificate fingerprint.

- **The result is awaiting delivery.** Restore connectivity or restart the same enrolled agent. Let its outbox deliver the original result while the control plane can still accept it.
- **The job failed before making changes.** Fix the cause, confirm the original attempt is terminal and no issuance or deployment occurred, then submit new work.
- **The certificate was issued for a file target.** Deploy the existing certificate when its key is usable. If it is already installed, finish the missing reload and verify the live endpoint. If the endpoint already serves it, re-scan and record the result.
- **IIS issuance or binding was interrupted.** The agent rejects standalone `deploy` for `windows-iis`. Preserve the CA order, agent journal and CNG key. After the original attempt ends, inspect the machine store and existing binding. If the correct certificate is installed with its private key and the binding still serves the old certificate, use your approved IIS binding procedure on that host and verify the result over TLS. If you cannot confirm that the certificate and key match, reconcile the original request with the issuer before retrying. For AD CS, follow [installation recovery](adcs/recovery.md#installation-recovery).
- **The effects are uncertain.** Hold new work for the affected certificate until you can reconcile the evidence.

### Replace a lost host

If the original host is recoverable with its protected state intact, repair that agent and reconcile its jobs. For a lost host, hold affected renewals and check surviving CA, inventory and endpoint evidence. Retire the old fleet row after its jobs finish. If the host is gone and a lease blocks retirement, [force-retire with a reason](operations/retirement.md#forced-agent-retirement-and-in-flight-work) and reconcile the orphaned jobs. Enroll the replacement with a new `agentId` and separate protected state, then retarget renewal and deployment. Recover keys through approved custody procedures. Reissue if the old key is unavailable, including a non-exportable key on the lost host. [Verify the live endpoint](../verify-live-service.md) before resuming renewals.

<a id="fleet-compatibility-clock-drift-and-liveness-control-plane"></a>
<a id="supported-platform--tool-version-matrix"></a>
<a id="wire-contract-compatibility-upgrade-ordering"></a>

## Upgrade and uninstall

1. Check [supported versions](operations/compatibility.md#supported-platform--tool-version-matrix) and [upgrade order](operations/compatibility.md#wire-contract-compatibility-upgrade-ordering). Upgrade the control plane first. Confirm the existing agents still report fresh heartbeats.
2. Wait for jobs to finish. Record the original fleet row and `agentId` for each host. Preserve its [configuration and state](configuration/state.md#state-files), including credentials, signing pins, keys and journals. For the published v0.20.0 Windows layout, use [controlled reinstall](windows/recovery.md#reinstall-an-enrolled-agent) instead of an in-place upgrade.
3. For an in-place upgrade, verify the new [Windows](windows/verify-archive.md) or [Linux](install-linux.md#install-and-run) package. Rerun its installer with the enrolled API URL, workspace and existing settings. Only for an enrolled agent with its credential intact, supply `ttboot_unused` at the token prompt or set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused` for the installer process. Do not create a new identity.
4. Check that the original fleet row shows the target version, a fresh heartbeat and [compatibility](operations/compatibility.md#fleet-compatibility-clock-drift-and-liveness-control-plane). If the identity changed or the heartbeat is missing, pause the rollout and [check registration](#troubleshooting). Verify a [signed simulation](../agent.md#test-a-signed-job) before real work.

<a id="forced-agent-retirement-and-in-flight-work"></a>
<a id="clean-exit-on-retirement-exit-code-86"></a>

To remove an agent, wait for its jobs to finish and retire it in the fleet panel. [Exit 86](operations/retirement.md#clean-exit-on-retirement-exit-code-86) confirms retirement, not a service failure. [Forced retirement](operations/retirement.md#forced-agent-retirement-and-in-flight-work) can leave jobs with unknown effects. Then run `install-agent.sh --uninstall` or `install-agent.ps1 --uninstall`. Both preserve state. Back up key and recovery files before manual deletion.

### Unattended Windows upgrades

Use the [verified classic archive](windows/verify-archive.md) in a separate protected directory.

Use the [unattended command](windows/rollout.md#unattended-classic-installation) in an elevated session with the enrolled API URL and workspace ID. With the enrolled credential present, set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused` for the installer process instead of supplying a new token. Start with a small batch. Require exit `0` and a fresh compatible heartbeat on each original fleet row at the new version.

Stop on interruption or a nonzero exit. A failed classic health check can restore the previous package, service command and environment while returning `1`. Confirm `Get-Service TokenTimerAgent` shows `Running` and the original fleet row reports a fresh heartbeat at the previous version. [Keep recovery files](windows/recovery.md#retained-staging-or-recovery_required) and [reconcile uncertain jobs](#recover-a-failed-job) before retrying.

### Linux removal behavior

The uninstaller stops and disables the service. It removes the app, unit, drop-in and polkit rule. The state directory and system user remain. Without retirement, the agent stays in the fleet and the worker eventually marks it offline.

## Deploy and update agents at scale

Use your deployment tool to run the [Linux](install-linux.md#install-and-run) or [Windows](windows/rollout.md) installer on one host, then in small batches.

1. Verify the package and check that your API supports it. Supply a different single-use token for each new host through a protected channel.
2. For an [update](#upgrade-and-uninstall), wait for jobs to finish. Keep each host's state, credentials and `agentId`.
3. For each host, check for exit code `0`, then confirm the target version, compatibility and a fresh heartbeat in **Agent fleet**. If execution is on, run a [signed no-op](../agent.md#test-a-signed-job) in simulation mode. Stop the rollout if any check fails or the result is unclear.

### Try an update on a Linux VM

On a fresh Linux VM with systemd, choose two supported agent releases that work with your test workspace. Verify each archive and extract it into a separate directory.

Set `API_URL` to the HTTPS API address and `WORKSPACE_ID` to the test workspace ID. Supply the single-use token in the `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN` environment variable for the first run only. Run this as root from the older release's `package/` directory.

```bash
bash ./scripts/install-agent.sh --api-url "$API_URL" --workspace-id "$WORKSPACE_ID" </dev/null
```

After the first heartbeat, record `agentId` from `/opt/tokentimer-agent/state/config.json`. Keep the stored credential and set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused` for the update. Repeat the command from the newer release's `package/` directory. Check for the same `agentId`, the new version and a fresh heartbeat.

Follow [Test a signed job](../agent.md#test-a-signed-job) to enable dry-run execution and run a signed **No-op**. Expect **Dry-run complete** (`dry_run_complete`).

## Unusable custody key

A renewal can stop with `agent custody key does not match the deployed certificate` or `agent custody key is quarantined after a failed promotion`, and no staging key remains. The agent refuses to reuse a key it cannot prove belongs to the deployed certificate.

A rotation that is rolled back after a failed reload or verify restores the previous key into custody automatically. A promotion whose outcome is unknown stays quarantined, and so does a host affected before that fix. To recover, stop renewals for the certificate, delete the custody key named in the error (`<state>/keys/<certificate id>.key.pem`) and, when present, its `.custody-quarantine` marker. The next renewal issues a new key and installs it with the new certificate.

## Related

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Linux installation](install-linux.md) · [Windows installation](install-windows.md)
