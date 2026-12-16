# Install an agent on Linux

Install on the host that holds the certificate keys. Use Node.js 22 or 24 and a systemd Linux host with outbound HTTPS to the TokenTimer API. Enable CertOps and provide its signing/registration encryption keys on the control plane first.

For service reload, install polkit with JavaScript-rule support (0.106 or newer; Ubuntu 24.04 is a suitable example). Ubuntu 22.04's default polkit 0.105 cannot enforce the agent's scoped reload grant. The installer rejects that backend before changing the installation; it does not add a broad sudo or legacy `.pkla` permission. Discovery and file-only delivery do not need reload authorization.

Already enrolled? Follow [Upgrade and uninstall](operations.md#upgrade-and-uninstall). For several hosts, [see fleet deployment and upgrades](operations.md#deploy-and-update-agents-at-scale).

The [SLES checks](../../PLATFORM_QUALIFICATION.md#agent-installation-and-enrollment) used `--no-trust-store`. With the published 0.21.1 installer on SLES, first create the `tokentimer-agent` system user with `tokentimer-agent` as its primary group.

<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>

## Install and run

For a private API CA, set `caBundlePath` in any prewritten configuration. `--ca-bundle` copies the CA into the state directory but only adds that setting when creating a new config. This configures API trust only. For private ACME or DNS provider CAs, configure trust separately for the ACME client and DNS hook. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` from its service environment to these subprocesses. Do not disable TLS verification.

Write your policy first, then run the installer: it keeps an existing `config.json` and only creates one when absent. Command profile names and target selectors are read when the agent starts, so prepare them before the first registration. With a loopback `http` API address, also add `"allowInsecureLocalHttp": true` to a hand-written `config.json`. For ACME hosts install `certbot` (at `/usr/bin/certbot`) first.

On an upgrade the installer still asks for a token. A registered agent keeps its credential and does not use it, so paste any value that starts with `ttboot_` or set `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=ttboot_unused`.

[Installer script and flags](linux/installer.md#installer-flags) · [Certificate directories and reloads](linux/services.md)

1. In the target workspace, open **Certificate Management → Agents → Deploy an agent**. Select Linux, fill in the required **Name** (for example, `dc1-edge-agent`), and select **Create bootstrap token**. Copy the generated deployment command. Tokens are single-use and shown once. A token expires 24 hours after creation by default (maximum 30 days); create a new one if it expires.
2. Download the matching released agent package and verify its checksum against the release before extracting it. Use the package installer, not an unreviewed copy of a script.
3. Run the generated command as root. Prefer the hidden bootstrap-token prompt. Keep initial execution disabled while you configure [local policy](configuration.md).

## Verify

1. Check `systemctl status tokentimer-agent` and `journalctl -u tokentimer-agent -n 50 --no-pager`. Confirm registration and a fresh heartbeat in the fleet panel.
2. Prepare the command, path, CA, and DNS allowlists before requesting work. Set `execution.enabled: true` with `execution.dryRun: true`, restart, and verify a signed job with `mode: "dry_run"`. Its signed payload must retain `dry_run` and its terminal status must be `dry_run_complete`, never `succeeded`. The local `dryRun` switch refuses real mutating jobs; it does not convert them into previews. A signed no-op checks dispatch/reporting, not later DNS, deployment or reload permissions. For AD CS, keep local dry-run enabled through the [read-only check, trusted pin and fresh post-pin check](adcs.md#operator-sequence); switch it off and restart before enrollment. For other mutating work, review the intended operation's local policy and destinations before switching it off. The complete [public Linux walkthrough](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install) includes package and policy examples.

For an API-created no-op smoke test, list `GET /api/v1/workspaces/{workspaceId}/certops/agents`, match `items[].agentId` to the local configuration's `agentId`, and use that row's `items[].id` as `assignedAgentId`. Send `POST /api/v1/workspaces/{workspaceId}/certops/jobs` with `{"operation":"noop","mode":"dry_run","assignedAgentId":"REPLACE_WITH_FLEET_AGENT_ROW_UUID"}`; approve it if required by workspace policy, then poll its job endpoint for `dry_run_complete`.

<a id="installer-flags"></a>
<a id="nginx-reload"></a>
<a id="reload-apache-or-haproxy"></a>

## Related

- [Installer flags, paths and trust stores](linux/installer.md#installer-flags)
- [Reload nginx](linux/services.md#nginx-reload), [Apache or HAProxy](linux/services.md#reload-apache-or-haproxy)
- [Package and policy examples](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install)

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Operations](operations.md)
