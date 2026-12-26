# Install Windows agents across a fleet

## Unattended classic installation

[Verify and extract the classic package](verify-archive.md#check-the-package) before deployment. From the extracted directory, run an elevated RMM job or a Group Policy startup script scoped to the target computers. Supply the API URL and workspace ID from the deployment job. Inject a distinct, unexpired, single-use token per host as `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN` and stop if the token is missing or expired. Restrict any local token file to SYSTEM and Administrators before writing it. Keep tokens out of SYSVOL, command arguments and logs.

```powershell
powershell.exe -NoProfile -NonInteractive -File .\scripts\install-agent.ps1 --api-url $ApiUrl --workspace-id $WorkspaceId
```

Clear the environment variable and remove any staged token file after the installer exits. Pause on any nonzero exit. Advance after exit `0`, a running service and a fresh, compatible heartbeat in the intended workspace.

## Worked rollout for 500 Windows agents

This example uses the classic installer, an RMM job or computer-scoped GPO, and existing IIS HTTPS bindings. Start with 5 hosts, then 25, then batches of up to 50. Keep rollout batches within the workspace and issuer limits.

1. Record the device ID, workspace and intended endpoint for each host. Before each wave, a workspace manager creates a short-lived, single-use bootstrap token for each new host in **Agent fleet** or via `POST /api/v1/workspaces/{workspaceId}/certops/agent-bootstrap-tokens` using an authorized user session. Keep the manager session at the rollout coordinator. Deliver only the host’s token through its protected secret channel.
2. Run the [unattended installer](#unattended-classic-installation). Record the exit code, then match the local `agentId` to its fleet row. Require exit `0`, the intended version, compatibility and a fresh heartbeat. If enrollment consumed the token without a heartbeat, inspect the original protected state and fleet record before issuing another token.
3. On the first pilot host, [verify signed dispatch](../install-windows.md#verify), review local DNS and IIS policy, then enable real execution. Create a manual **Issue** job with a `windows-iis` target for that binding and the configured [DNS-01 provider](../dns-and-acme.md). Select the intended host in the **Agent** picker. For API requests, use that host’s fleet row UUID as `assignedAgentId`. Obtain any required approval. From a separate client, [connect to that endpoint](../../verify-live-service.md#windows-and-iis) and match the served serial or fingerprint to the issued certificate.
4. Repeat the checks for each target and record its fleet row, job ID and verified fingerprint. Advance only after the wave passes. Pause on exceptions and [recover the original job](../operations.md#recover-a-failed-job). Resume only the affected hosts.

[First installation](../install-windows.md) · [Upgrade enrolled hosts](../operations.md#unattended-windows-upgrades)
