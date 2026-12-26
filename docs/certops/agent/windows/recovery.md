# Windows agent registration and recovery

## Check an existing installation

If the server is already registered, follow [Upgrade and uninstall](../operations.md#upgrade-and-uninstall). For the v0.20.0 package, read [Reinstall an enrolled agent](#reinstall-an-enrolled-agent) before changing anything.

## No heartbeat

If registration or heartbeat fails, check `Get-Service TokenTimerAgent`, `host.log` in the agent configuration directory, and the configured URL and workspace. For a private CA or an approved TLS-inspecting proxy, update `caBundlePath` in the existing configuration using [Windows maintenance](../../windows-maintenance.md#edit-configuration-without-losing-identity). Restart and check the original fleet row for an enrolled agent. For a rejected or expired token on a new host, obtain a new one-use token. Redact bootstrap tokens, credentials and keys from support logs.

[Registration recovery](../configuration/state.md#encrypted-registration-recovery)

## Reinstall an enrolled agent

For a controlled reinstall of an enrolled agent, use `--prepare-only` from the [verified generic archive](verify-archive.md), in the folder that `verify-agent.ps1` created. This mode requires a verified state restore, matching API URL and workspace, and an empty application and service slot. It preserves the restored state and leaves the new LocalSystem service disabled for inspection. The prepared service uses the verified API origin at startup. After an interruption, preserve the staged files and inspect the disabled registration before recovery. Enable the service only after verifying the installed candidate and its state.

**From the published v0.20.0 Windows package.** Its application directory has no installation fingerprint. In-place upgrades of that layout stop before changing the service. Preserve a verified backup of enrolled state and use this controlled reinstall to move to protected application storage. Confirm the original fleet row reports a fresh heartbeat before resuming unattended upgrades. During rollback, preserve the current enrolled state. Restoring an older agent disk can leave its signed request sequence behind the controller.

## Repair a package with bundled Node.js

This package is not published yet. See [package availability](setup.md#package-availability).

For a damaged application, use the same [verified package](verify-archive.md#check-a-package-with-bundled-nodejs) that was installed. In an elevated PowerShell session, run these commands from its `package` folder. Use the original API URL and Workspace ID, saved as `serverUrl` and `workspaceId` in `C:\Program Files\TokenTimerAgent\state\config.json`. No token is needed:

```powershell
$workspaceId = Read-Host 'Workspace ID'
.\scripts\install-agent.ps1 --uninstall
.\scripts\install-agent.ps1 --api-url https://tokentimer.example.com --workspace-id $workspaceId
```

The uninstall removes the service and the app. It keeps `state` and `installed-package.json` in `C:\Program Files\TokenTimerAgent`. The last command restores the app and restarts the same enrolled agent. In **Agents**, check that this agent shows a new heartbeat.

Any administrator can run the repair. It refuses another version, another server or another workspace. Options added by hand to the Windows service are not kept. The agent reserves some files and folders for itself: repair keeps them and lists them as `Not checked`, which does not block it.

Repair requires a registered agent and the exact original package. Never uninstall to change versions. Check the URL and workspace before retrying. If a copy was interrupted (`app.staging.*` remains), or a refusal persists, preserve all files and contact [support@tokentimer.ch](mailto:support@tokentimer.ch).

For permanent removal, or to start over after a failed first enrollment, confirm that you no longer need the state or keys. After a successful `--uninstall`, remove the entire `C:\Program Files\TokenTimerAgent` folder. Removing only `state` prevents a fresh installation. Use a new token for a new enrollment.

## Retained staging or `recovery_required`

If the verified installer reports `recovery_required` or retained staging, stop retries and contact support. Preserve the staging directories, their `.intent` records and `state\upgrade-recovery.json`: they are needed to assess the operation. A launcher-backed upgrade retains its backup and journal even after a successful health check; a failed check requires review rather than automatic rollback. Do not manually remove or move these files to resume installation. Process checks alone cannot establish that services or other persistent Windows components will not act later. An administrator can run the authenticated launcher with `--inspect-upgrade-recovery` to collect a read-only local report for support; the report does not authorize recovery. If a different account installed the agent and its access is still present, inspection may refuse; contact support.

The authenticated launcher can inspect retained staging using `--inspect-quarantine`. Use `--inspect-scm-recovery` to show the service's current failure actions without exposing their command. Keep the staging directories, intent records and any upgrade recovery journal, and contact support before retrying. Releasing quarantine is currently unavailable: Windows may execute a previously queued service recovery command even after the service is disabled or its configuration changes, and an operator acknowledgement cannot establish that no action remains queued.

[Return to verification](../install-windows.md#verify)
