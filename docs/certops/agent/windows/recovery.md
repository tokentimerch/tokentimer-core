# Windows agent registration and recovery

## Check an existing installation

If the server is already registered, follow [Upgrade and uninstall](../operations.md#upgrade-and-uninstall). For the v0.20.0 package, read [Reinstall an enrolled agent](#reinstall-an-enrolled-agent) before changing anything.

## No heartbeat

Check `Get-Service TokenTimerAgent`, the Windows Application log, API URL and workspace. Redact tokens, credentials and keys from logs before sharing them.

- For a private CA or approved TLS-inspecting proxy, [edit `caBundlePath`](../../windows-maintenance.md#edit-configuration-without-losing-identity), restart and check the original fleet row.
- For an expired or rejected token on a new host, request a new token. If enrollment may have consumed the token, inspect the fleet record and [registration state](../configuration.md#encrypted-registration-recovery) first.
- For an enrolled agent, preserve credentials, keys and state. Never delete them to clear an access error. [Upgrade instructions](../operations.md#unattended-windows-upgrades) require a verified existing app.

## Reinstall an enrolled agent

Use `--prepare-only` from a [verified generic archive](verify-archive.md) in a protected directory. First verify the restored state, matching API URL and workspace, and an empty application and service slot.

The installer keeps the restored state and leaves the LocalSystem service disabled. The service uses the verified API origin at startup. After interruption, keep the staged files and inspect the disabled registration. Verify the installed package and state before enabling the service.

The published v0.20.0 Windows package lacks an installation fingerprint. An in-place upgrade stops before changing the service. Back up and verify the enrolled state, then use the controlled reinstall above. Wait for a fresh heartbeat on the original fleet row before resuming unattended upgrades. Keep current state during rollback. An older disk may have a signed request sequence behind the controller's.

## Retained staging or `recovery_required`

Stop retries and contact support. Keep staging directories, `.intent` records and `state\upgrade-recovery.json` in place. A launcher upgrade retains its backup and journal even after a successful health check. A failed check requires review.

Administrators can use the authenticated launcher for read-only inspection.

- `--inspect-upgrade-recovery` collects a report for support. Inspection can fail if another installer account still has access.
- `--inspect-quarantine` shows retained staging.
- `--inspect-scm-recovery` shows service failure actions without revealing their command.

Inspection does not authorize recovery. Quarantine release is unavailable. Windows may still run queued recovery commands after a service is disabled or changed. Process checks and operator acknowledgement cannot rule this out.

[Return to verification](../install-windows.md#verify)
