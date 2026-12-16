# Install an agent on Linux

Use the server that holds your certificate keys. It needs systemd, Node.js 22 or 24 and HTTPS access to the TokenTimer API. For an existing agent, follow [Upgrade and uninstall](operations.md#upgrade-and-uninstall).

For several hosts, [deploy and update agents in batches](operations.md#deploy-and-update-agents-at-scale).

Ask your administrator to enable CertOps and check the [two encryption keys](../../CONFIGURATION.md#certops-certificate-operations). Choose the workspace where this server should appear. Open **Agents → Deploy an agent** and choose **Linux**.

<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>

## Install and run

Download `tokentimer-agent-<version>.tgz` and its `.sha256` file from the matching [release](https://github.com/tokentimerch/tokentimer-core/releases). In a new folder containing both files, run this in Bash. It checks the download before extracting it.

```bash
read -r -p 'Agent version without v: ' version
archive="tokentimer-agent-$version.tgz"
sha256sum -c "$archive.sha256" && tar -xzf "$archive" && cd package
```

Stop if a command fails. Make sure you are in `package`.

- For custom permissions, [prepare `config.json`](configuration.md) first. The installer keeps an existing file. Leave job execution off. For a private API CA, [set up trust](linux/installer.md#private-api-ca).
- To write certificate files or reload a service, [check the required permissions](linux/services.md). If using Certbot, install it at `/usr/bin/certbot`. On SLES with agent 0.21.1, [prepare the system account](../../PLATFORM_QUALIFICATION.md#agent-installation-and-enrollment).

Choose **Create bootstrap token**. Copy the token now. It appears once and works once. It expires after 24 hours by default (30 days maximum).

Run the dashboard's **Install command** from `package`. Paste the token only at the hidden prompt. For manual setup, see [Bash install command](linux/installer.md#manual-installation).

## Verify

```bash
systemctl status tokentimer-agent --no-pager
sudo journalctl -u tokentimer-agent -n 50 --no-pager
```

Look for `active (running)`. In **Agent fleet**, check that the server appears and its last heartbeat updates. If either check fails, [check the service log](operations.md#troubleshooting). Remove secrets before sharing logs.

For discovery only, you can stop here. Before issuing certificates, [run a test job](../agent.md#test-a-signed-job) and [set up DNS and ACME](dns-and-acme.md).

<a id="installer-flags"></a>
<a id="nginx-reload"></a>
<a id="reload-apache-or-haproxy"></a>

## Related

- [Installer flags, paths and trust stores](linux/installer.md#installer-flags)
- [Reload nginx](linux/services.md#nginx-reload), [Apache or HAProxy](linux/services.md#reload-apache-or-haproxy)
- [Package and policy examples](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install)
