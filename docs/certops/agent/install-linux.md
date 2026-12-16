# Install an agent on Linux

Install a new agent on the server that holds your certificate keys. When it connects, **Agent fleet** shows a fresh heartbeat in your workspace. Leave job execution off for discovery.

Already enrolled? Follow [Upgrade and uninstall](operations.md#upgrade-and-uninstall). For several hosts, [deploy and update agents in batches](operations.md#deploy-and-update-agents-at-scale).

**Before you start**

- On the server, you need `sudo`, Bash, systemd, Node.js 22 or 24 and outbound HTTPS access to the TokenTimer API.
- Ask your administrator to enable CertOps and check the [two encryption keys](../../CONFIGURATION.md#certops-certificate-operations). You need permission to manage CertOps in the target workspace.
- In that workspace, open **Agents → Deploy an agent** and choose **Linux**. The generated command requires [OS trust store access](linux/installer.md#os-trust-store). The [SLES checks](../../PLATFORM_QUALIFICATION.md#agent-installation-and-enrollment) used `--no-trust-store`. With the published 0.21.1 installer on SLES, first create the `tokentimer-agent` system user with `tokentimer-agent` as its primary group.

<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>

## Install and run

Download `tokentimer-agent-<version>.tgz` and its `.sha256` file from the matching [release](https://github.com/tokentimerch/tokentimer-core/releases). In a new folder containing both files, run this in Bash. It checks the download before extracting it.

```bash
read -r -p 'Agent version without v: ' version
archive="tokentimer-agent-$version.tgz"
sha256sum -c "$archive.sha256" && tar -xzf "$archive" && cd package
```

Stop if a command fails. If the checksum fails, download both files again from the same release. Continue only after verification succeeds and you are in `package`.

- For custom permissions, [prepare `config.json`](configuration.md) first. The installer keeps an existing file. Leave job execution off. For a private API CA, [set up trust](linux/installer.md#private-api-ca).
- To write certificate files or reload a service, [check the required permissions](linux/services.md). If using Certbot, install it at `/usr/bin/certbot`.

Choose **Create bootstrap token**. Copy the token now. It appears once and works once. It expires after 24 hours by default (30 days maximum).

Run the dashboard's **Install command** from `package`. Paste the token only at the hidden prompt. For manual setup, see [Bash install command](linux/installer.md#manual-installation).

## Verify

```bash
systemctl status tokentimer-agent --no-pager
sudo journalctl -u tokentimer-agent -n 50 --no-pager
```

Look for `active (running)`. In **Agent fleet**, check that the server appears in the intended workspace and its last heartbeat updates.

- **Service stopped:** Check the journal above for the startup error. [Exit 86](operations/retirement.md#clean-exit-on-retirement-exit-code-86) means the agent retired.
- **Running but no heartbeat:** Check the API URL, workspace and private CA settings. If an unused token expired, create another. If registration may have succeeded, preserve the [registration state](configuration/state.md#encrypted-registration-recovery) and [troubleshoot the connection](operations.md#troubleshooting). Remove secrets before sharing logs.

For filesystem discovery, [configure `discovery.directories`](configuration.md#file-discovery). A heartbeat confirms connectivity, but the agent scans no directories by default. After the next scan (hourly by default), check the inventory for a known certificate from one of those directories.

Before issuing certificates, [run a signed no-op](../agent.md#test-a-signed-job) and look for `dry_run_complete`. This checks job delivery and reporting. It does not test DNS access, certificate writes or service reloads. [Set up DNS and ACME](dns-and-acme.md) separately.

<a id="installer-flags"></a>
<a id="nginx-reload"></a>
<a id="reload-apache-or-haproxy"></a>

## Related

- [Installer flags, paths and trust stores](linux/installer.md#installer-flags)
- [Reload nginx](linux/services.md#nginx-reload), [Apache or HAProxy](linux/services.md#reload-apache-or-haproxy)
- [Package and policy examples](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install)
