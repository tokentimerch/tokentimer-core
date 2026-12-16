# Install an agent on Windows

Use these steps on a new Windows Server. If the server already has an agent or a `TokenTimerAgent` folder, [check how to upgrade or recover it](windows/recovery.md) first. Keep the existing files.

For several hosts, [deploy and update agents in batches](operations.md#deploy-and-update-agents-at-scale).

<a id="prepare-the-control-plane"></a>

## Before you start

- On the server, install Node.js 22 or 24 for all users. Only administrators should be able to change it. Keep Windows PowerShell 5.1 (`powershell.exe`) installed. The server needs HTTPS access to the TokenTimer API.
- Ask your TokenTimer administrator to enable CertOps and check the [two encryption keys](../../CONFIGURATION.md#certops-certificate-operations). Choose the workspace where this server should appear.
- For IIS, create the site and HTTPS binding first. For Microsoft AD CS, use a server joined to the domain. [Check Windows requirements](windows/setup.md).

## Verify the archive

1. Open **Agents → Deploy an agent** in the dashboard and choose **Windows**. You need permission to manage the workspace.
2. Open PowerShell as Administrator in a new, empty folder under Program Files. Administrators must own the folder. Only Administrators and SYSTEM may change it. Avoid linked folders.
3. In the same window, run the download, archive and signature commands from the dashboard in order. Use the generic signed package with system Node.js. Stop if any check fails.

For a manual installation, [download and verify the package](windows/verify-archive.md). Packages with bundled Node.js are unavailable for deployment.

## Install

If the API uses a private certificate authority (CA), [set up trust](windows/setup.md#private-api-ca) first. For custom permissions, [prepare `config.json`](windows/setup.md#prepare-configjson) now. The installer keeps that file. Leave job execution off.

1. Run the **Dry-run command**. It previews the install without using a token. Check the API address and workspace.
2. If the preview passes, select **Create bootstrap token**. Copy the token now. It appears once and works once. The default expiry is 24 hours, with a maximum of 30 days.
3. Run the **Install command** in the same PowerShell window. Paste the token only at the hidden prompt.

## Verify

```powershell
Get-Service TokenTimerAgent
```

Look for `Running`. In **Agent fleet**, check that the server appears and its last heartbeat updates. A heartbeat is the agent's regular check-in. If it is missing, [check registration](windows/recovery.md). If you see `recovery_required`, stop and keep all files.

For discovery only, you can stop here. Before issuing certificates, [run a test job](../agent.md#test-a-signed-job) and follow [Microsoft AD CS](adcs.md) or [DNS and ACME](dns-and-acme.md).

<a id="unattended-classic-installation"></a>
<a id="worked-rollout-for-500-windows-agents"></a>

## Continue

[Manual PowerShell commands](windows/verify-archive.md#install-manually) · [Group Policy and RMM](windows/rollout.md) · [500-host rollout](windows/rollout.md#worked-rollout-for-500-windows-agents) · [Windows service details](windows-runtime.md) · [Upgrades](operations.md#upgrade-and-uninstall) · [Online guide](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows)
