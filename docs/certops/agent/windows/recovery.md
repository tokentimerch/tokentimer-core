# Windows agent registration and recovery

## Check an existing installation

If the server is already registered, follow [Upgrade and uninstall](../operations.md#upgrade-and-uninstall). For the v0.20.0 package, read [Reinstall an enrolled agent](#reinstall-an-enrolled-agent) before changing anything.

## No heartbeat

Run `Get-Service TokenTimerAgent` in elevated PowerShell. If the service is stopped, check the Windows Application log for a startup or permissions error. If it shows `Running`, compare the configured API URL and workspace with the intended deployment.

- For a private CA or approved TLS-inspecting proxy, [edit `caBundlePath`](../../windows-maintenance.md#edit-configuration-without-losing-identity), restart and check the original fleet row.
- If the first registration lost its response, preserve the original token and `registration-id.json`. Restart the same agent within the [registration replay window](../configuration/state.md#encrypted-registration-recovery) (15 minutes by default). Do not issue another token until you have checked the original fleet record and state. For an expired, unused token on a new host, request a new one.
- For an enrolled agent, preserve credentials, keys and state. If an elevated editor cannot save `config.json`, follow [Windows maintenance](../../windows-maintenance.md#edit-configuration-without-losing-identity). Never delete the identity or widen access to fix an editor error.

After correction, verify `Running` and a fresh heartbeat on the original fleet row. If the identity does not match, stop before submitting jobs. Keep the agent version, time of failure and relevant log entries for support. Redact tokens, credentials and keys.

## Reinstall an enrolled agent

The published v0.20.0 Windows package lacks an installation fingerprint. An in-place upgrade stops before changing the service. Back up and verify the enrolled state. **Do not retire the agent in Agent fleet.** Retirement invalidates the credential you need to keep.

If the local app or service still exists and you have no supported procedure to remove it while preserving state, stop and contact support. Continue only when both are absent and you have verified the restored state, API URL and workspace.

Use `--prepare-only` from a [verified generic archive](verify-archive.md) in a protected directory. Leave `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN` unset, even for `ttboot_unused`. Do not combine this mode with `--dry-run`, `--uninstall` or `--ca-bundle`.

The installer keeps the restored state and leaves the LocalSystem service disabled. The service uses the verified API origin at startup. After interruption, keep the staged files and inspect the disabled registration. Verify the installed package and state before enabling the service.

Wait for a fresh heartbeat on the original fleet row before resuming unattended upgrades. Keep current state during rollback. An older disk may have a signed request sequence behind the controller's.

## Retained staging or `recovery_required`

Stop retries and contact support. Keep staging directories, `.intent` records and `state\upgrade-recovery.json` in place. A launcher upgrade retains its backup and journal even after a successful health check. A failed check requires review.

Administrators can use the authenticated launcher for read-only inspection.

- `--inspect-upgrade-recovery` collects a report for support. Inspection can fail if another installer account still has access.
- `--inspect-quarantine` shows retained staging.
- `--inspect-scm-recovery` shows service failure actions without revealing their command.

Inspection does not authorize recovery. Quarantine release is unavailable. Windows may still run queued recovery commands after a service is disabled or changed. Process checks and operator acknowledgement cannot rule this out.

[Return to verification](../install-windows.md#verify)
