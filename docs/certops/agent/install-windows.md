# Install an agent on Windows

Install a new Windows service and confirm that a certificate from the server appears in **Certificates**. If the server already has an agent or a `TokenTimerAgent` folder, [check how to upgrade or recover it](windows/recovery.md) first. Keep the existing files.

For several hosts, [deploy and update agents in batches](operations.md#deploy-and-update-agents-at-scale).

<a id="prepare-the-control-plane"></a>

## Before you start

- On the server, install Node.js 22 or 24 for all users. Only administrators should be able to change it. Keep Windows PowerShell 5.1 (`powershell.exe`) installed. The server needs HTTPS access to the TokenTimer API.
- Ask your TokenTimer administrator to enable CertOps and check the [two encryption keys](../../CONFIGURATION.md#certops-certificate-operations). Choose the workspace where this server should appear.
- For IIS, create the site and HTTPS binding first. For Microsoft AD CS, use a server joined to the domain. [Check Windows requirements](windows/setup.md).

## Verify the archive

1. Open **Agents → Deploy an agent** in the dashboard and choose **Windows**. You need permission to manage the workspace.
2. Create an empty folder under Program Files. Administrators must own the folder. Only Administrators and SYSTEM may change it. Avoid linked folders.
3. Download all three files shown in the dashboard into that folder: the generic archive, its `.sha256` file and `windows-authenticode.json`. Use the same release for all three.
4. Open Windows PowerShell as Administrator in that folder. Run the dashboard's archive check before extraction, then its signature check on the extracted files. Stop if any check or extraction fails. Keep the same window open in `package`.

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

1. Check that the service shows `Running`. If it stops, check the Windows Application log. For [`recovery_required`](windows/recovery.md#retained-staging-or-recovery_required), stop and preserve all files.
2. In **Agent fleet**, match the server to the intended workspace and check that its last heartbeat updates. If it does not, [check registration](windows/recovery.md#no-heartbeat). A heartbeat confirms connectivity only.
3. For discovery, leave `execution.enabled` off. After the next scan, find a known certificate from `LocalMachine\My` in **Certificates** and compare its SHA-256 fingerprint with the same hash of the local certificate. The default scan interval is 30 minutes.

If the certificate is missing, check `windowsDiscovery.enabled` and `windowsDiscovery.stores` in the [existing configuration](../windows-maintenance.md#edit-configuration-without-losing-identity). If you see an HTTP.sys binding without the IIS site, check [IIS discovery requirements](windows/setup.md#choose-a-host). After corrections, verify the original fleet row and repeat the inventory check.

For discovery only, stop here. Before issuing certificates, [run a signed no-op](../agent.md#test-a-signed-job) and expect `dry_run_complete`. Follow [Microsoft AD CS](adcs.md) or [DNS and ACME](dns-and-acme.md) to test issuance and the destination.

<a id="unattended-classic-installation"></a>
<a id="worked-rollout-for-500-windows-agents"></a>

## Continue

[Manual PowerShell commands](windows/verify-archive.md#install-manually) · [Group Policy and RMM](windows/rollout.md#unattended-classic-installation) · [500-host rollout](windows/rollout.md#worked-rollout-for-500-windows-agents) · [Windows service details](windows-runtime.md) · [Upgrades](operations.md#upgrade-and-uninstall) · [Online guide](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows)
