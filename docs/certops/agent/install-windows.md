# Install an agent on Windows

For your first host, verify the package, preview the installation, then register the Windows service. You can stop once **Agents** shows a recent heartbeat. Leave job execution off during registration.

For several hosts, [deploy and update agents in batches](operations.md#deploy-and-update-agents-at-scale).

## Before you start

Use a supported Windows Server host, machine-wide Node.js 22 or 24, and an elevated Windows PowerShell 5.1 session (`powershell.exe`) for installation. Install Node.js for all users in a folder that only administrators can change, such as `C:\Program Files\nodejs`, and keep it on the PATH. The installer refuses a per-user installation. The host needs outbound HTTPS to the TokenTimer API. For IIS work, create the site and listener first. The agent updates bindings; it does not create sites.

[Check Windows requirements and package availability](windows/setup.md#choose-a-host). For an existing installation, see [registration and recovery](windows/recovery.md) before proceeding.

## Prepare the control plane

Enable CertOps and provision the signing and registration encryption keys. Prepare [local policy](configuration.md) before enrolling the host for real work.

## Verify the archive

From the [Core release](https://github.com/tokentimerch/tokentimer-core/releases) that matches your deployment, download the generic archive `tokentimer-agent-<version>.tgz` and its verification files. Use it with machine-wide Node.js, protected from unprivileged changes. [Check the package with the signed `verify-agent.ps1` script](windows/verify-archive.md) before running the installer. The script extracts it into a protected directory.

## Install

[Prepare the configuration](windows/setup.md#prepare-configjson) and [private CA trust](windows/setup.md#private-api-ca) before installation. For a [controlled reinstall](windows/recovery.md#reinstall-an-enrolled-agent), follow the recovery procedure instead.

In the target workspace, open **Certificate Management → Agents → Deploy an agent** and select **Windows**. The generated install command already includes the Workspace ID. For the example below, copy only the value after `--workspace-id`, without quotes. Paste it at the **Workspace ID** prompt. Use the API URL from the same command.

Run installation and elevated dry runs from the protected extraction directory. Replace `https://tokentimer.example.com` with your API URL. Run one line at a time. Stop if the preview fails. After a successful preview, enter a unique **Name** in the dashboard and select **Create bootstrap token**. Keep the single-use token for the installer prompt. It appears once and expires after 24 hours by default (maximum 30 days).

```powershell
$workspaceId = Read-Host 'Workspace ID'
.\scripts\install-agent.ps1 --api-url https://tokentimer.example.com --workspace-id $workspaceId --dry-run
.\scripts\install-agent.ps1 --api-url https://tokentimer.example.com --workspace-id $workspaceId
Get-Service TokenTimerAgent
```

The installer prompts privately for the bootstrap token. The service runs as LocalSystem through the bundled native service host. The app lives at `C:\ProgramData\TokenTimerAgent\app`; configuration and custody state live at `C:\ProgramData\TokenTimerAgent\state`.

## Verify

Check that the service is `Running`. In **Certificate Management → Agents**, match the name and host to the target workspace. Look for **Active** and a recent **Last heartbeat**. This completes registration.

## Next steps for certificate automation

Keep execution disabled while configuring [local policy](configuration.md). Set `execution.enabled: true` with `execution.dryRun: true`, restart, and verify a signed job with `mode: "dry_run"`. Its signed payload must retain `dry_run` and its terminal status must be `dry_run_complete`, never `succeeded`. The local `dryRun` switch refuses real mutating jobs; it does not convert them into previews. A signed no-op checks dispatch/reporting, not later DNS, deployment or reload permissions. For AD CS, keep local dry-run enabled through the [read-only check, trusted pin and fresh post-pin check](adcs.md#operator-sequence); switch it off and restart before enrollment. For other mutating work, review the intended operation's local policy and destinations before switching it off. The [complete public Windows guide](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows) includes troubleshooting and the permission model.

The bundled ACME path uses DNS-01, including Windows/IIS targets. See [DNS and ACME](dns-and-acme.md) for providers and the external HTTP-01 alternative. A domain-joined member can enroll from an enterprise CA. See [Microsoft AD CS](adcs.md). The agent contacts a CA only when a local enrollment rule names it.

In **Jobs → Create manual job**, choose **No-op**, select **Simulation (dry run)** and the agent, then create the job. Confirm **Dry-run complete**. Alternatively, list `GET /api/v1/workspaces/{workspaceId}/certops/agents`, match `items[].agentId` to the local configuration's `agentId`, and use that row's `items[].id` as `assignedAgentId`. Send `POST /api/v1/workspaces/{workspaceId}/certops/jobs` with `{"operation":"noop","mode":"dry_run","assignedAgentId":"REPLACE_WITH_FLEET_AGENT_ROW_UUID"}`; approve it if required, then poll for `dry_run_complete`.

[Registration or heartbeat failures](windows/recovery.md#no-heartbeat) · [Retained staging or `recovery_required`](windows/recovery.md#retained-staging-or-recovery_required)

<a id="unattended-classic-installation"></a>
<a id="worked-rollout-for-500-windows-agents"></a>

## Continue

[Group Policy and RMM](windows/rollout.md#unattended-classic-installation) · [Worked rollout for 500 Windows agents](windows/rollout.md#worked-rollout-for-500-windows-agents)

[Windows runtime details](windows-runtime.md) · [Upgrades and retirement](operations.md) · [Agent overview](../agent.md)

Follow the [bundled runtime](https://github.com/tokentimerch/tokentimer-core/issues/542) and [release signatures and SBOM](https://github.com/tokentimerch/tokentimer-core/issues/537) issues for packaging updates.
