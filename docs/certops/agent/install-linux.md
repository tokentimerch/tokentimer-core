# Install an agent on Linux

Register one Linux server and check its first heartbeat in **Certificate Management → Agents**. You can stop there with job execution off. For an enrolled host, use [Upgrade and uninstall](operations.md#upgrade-and-uninstall).

## Requirements

- Use a systemd host with Node.js 22 or 24, root access and outbound HTTPS to your TokenTimer API. Enable CertOps on the control plane and configure its signing and registration encryption keys.
- **Before registration**, prepare your [local policy](configuration.md#local-policy), including any command profiles and target selectors. The installer keeps an existing `config.json`. Leave `execution.enabled` off. If the API uses a private CA, [configure trust first](linux/installer.md#private-api-ca).
- **Only for issuance or reload**, prepare the [ACME client](dns-and-acme.md) and [service permissions](linux/services.md) you plan to use. Reload needs polkit with JavaScript rules (0.106 or later). Ubuntu 22.04’s default 0.105 cannot grant scoped reloads. Discovery and file delivery alone need no reload grant.
- **SLES 15 SP7 with the published 0.21.1 installer** requires a `tokentimer-agent` system user with the matching primary group. The [platform checks](../../PLATFORM_QUALIFICATION.md#agent-installation-and-enrollment) used `--no-trust-store`.

## Download and verify the package

Start in an empty directory on the target host. Replace `<version>` with your deployment’s supported release number without `v`. Run the block in Bash. Stop if the checksum fails.

```bash
set -e
CORE_VERSION="<version>"   # match the release supported by your deployment
BASE_URL="https://github.com/tokentimerch/tokentimer-core/releases/download/v${CORE_VERSION}"
TARBALL="tokentimer-agent-${CORE_VERSION}.tgz"
# Keep release filenames: the checksum sidecar names this archive.
curl -fsSL -O "${BASE_URL}/${TARBALL}"
curl -fsSL -O "${BASE_URL}/${TARBALL}.sha256"
sha256sum -c "${TARBALL}.sha256"

test ! -e package || { echo "Use an empty staging directory" >&2; exit 1; }
tar -xzf "${TARBALL}"
cd package   # npm-packed tarballs extract into a "package/" directory
```

## Create a bootstrap token

In the target workspace, open **Certificate Management → Agents → Deploy an agent**. Select **Linux**, give the host a unique **Name** and select **Create bootstrap token**. Keep this screen open for the command and token. TokenTimer shows the single-use token once. It expires after 24 hours by default (maximum 30 days).

<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>

## Install and run

Before adding `--write-path`, check the [installer’s path and ownership rules](linux/installer.md#installer-flags). The installer changes ownership on ordinary write paths. Use dedicated directories. For OS CA updates, use `--trust-store` so the store stays root-owned. Use `--no-trust-store` when the agent should have no OS trust-store write access.

From the extracted `package/` directory, run the generated command as root. Check its API URL and workspace ID. Use `sudo bash ./scripts/install-agent.sh` with the generated options. Paste the token at the hidden prompt. Keep it out of the command line and shell history.

## Verify

```bash
systemctl status tokentimer-agent
journalctl -u tokentimer-agent -n 50 --no-pager
```

Look for `active (running)`. In **Agents**, match the name and host, then check for **Active** and a recent **Last heartbeat**. This confirms registration. The agent still needs permission to change certificates.

## What do you want to do next?

- [Discover certificates](configuration.md#file-discovery) in selected directories with job execution off.
- [Issue a certificate with ACME](dns-and-acme.md#request-your-first-certificate) and [set up automatic renewal](https://tokentimer.ch/docs/self-hosted/runbooks/certops-renewal).
- [Prepare deployment and service reload](linux/services.md) and [verify the certificate the service presents](../verify-live-service.md).

## Advanced configuration

Before requesting work, review the allowed commands, paths, CAs and DNS providers. Set `execution.enabled: true` and `execution.dryRun: true`, then restart the agent. In **Jobs → Create manual job**, choose **No-op**, **Simulation (dry run)** and the agent. Follow the workspace approval policy.

Expect `dry_run_complete` for the signed `mode: "dry_run"` job. This tests dispatch and reporting only. Local dry-run protection refuses real changes. Review the intended destinations before turning it off and restarting the agent.

<details>
<summary>Run the same check through the API</summary>

For an API-created no-op smoke test, list `GET /api/v1/workspaces/{workspaceId}/certops/agents`, match `items[].agentId` to the local configuration's `agentId`, and use that row's `items[].id` as `assignedAgentId`. Send `POST /api/v1/workspaces/{workspaceId}/certops/jobs` with `{"operation":"noop","mode":"dry_run","assignedAgentId":"REPLACE_WITH_FLEET_AGENT_ROW_UUID"}`; approve it if required by workspace policy, then poll its job endpoint for `dry_run_complete`.

</details>

For a loopback HTTP lab only, set `"allowInsecureLocalHttp": true` in a prewritten configuration. For private ACME and DNS services, [configure their CA trust separately](linux/installer.md#private-api-ca).

## Troubleshooting

If the host is missing or its heartbeat is stale, check the service logs, outbound HTTPS, API CA and workspace. Generate a new token only if initial registration failed and the old token expired or was consumed. For a registered host, [troubleshoot the existing agent](operations.md#troubleshooting).

<a id="installer-flags"></a>
<a id="nginx-reload"></a>
<a id="reload-apache-or-haproxy"></a>

## Related

- [Deploy and update agents across a fleet](operations.md#deploy-and-update-agents-at-scale)
- [Installer flags, paths and trust stores](linux/installer.md#installer-flags)
- [Reload nginx](linux/services.md#nginx-reload), [Apache or HAProxy](linux/services.md#reload-apache-or-haproxy)
- [Package and policy examples](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install)

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Operations](operations.md)
