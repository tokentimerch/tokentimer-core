# Linux installer options

Run `sudo bash ./scripts/install-agent.sh` from the verified package. The Bash form also works with releases through 0.17.3 that lack the executable bit. Add `--dry-run` to preview changes.

The installer checks the OS, architecture and Node.js version. It creates a system account, installs the app and enables the hardened systemd unit. Each installation restarts the service with the updated app. It creates `config.json` only if absent and stages the one-use token in `bootstrap.env` with mode `0600`.

## Manual installation

From the verified `package` directory, enter the API address and workspace ID. Paste your bootstrap token only at the hidden prompt. The dashboard command includes `--trust-store` to require access to the system trust store. The example below uses the [default behavior](#os-trust-store).

```bash
read -r -p 'HTTPS API URL: ' api_url
read -r -p 'Workspace ID: ' workspace_id
sudo bash ./scripts/install-agent.sh --api-url "$api_url" --workspace-id "$workspace_id"
```

[Check the service](../install-linux.md#verify).

## Private API CA

For a private API CA, set `caBundlePath` in any prewritten configuration. `--ca-bundle` copies the CA into the state directory but only adds that setting when creating a new config. The bundle replaces the default trust store for API requests. For private ACME or DNS provider CAs, configure trust separately for the ACME client and DNS hook. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` from its service environment to these subprocesses. Do not disable TLS verification.

For a hand-written development configuration using loopback HTTP, also set `"allowInsecureLocalHttp": true` and pass `--allow-insecure-local-http`.

## Installer flags

Run `bash ./scripts/install-agent.sh --help` for the full list. Review [write permissions and service reloads](services.md) before using `--write-path` or `--reload-service`.

| Flag | Required | Notes |
|------|----------|-------|
| `--api-url URL` | yes (install) | Control plane base URL, written to `config.json` `serverUrl`. Must be `https://` unless `--allow-insecure-local-http` is set **and** the host is loopback. |
| `--workspace-id ID` | yes (install) | Recorded in `config.json`. The bootstrap token is already workspace-scoped server-side. |
| bootstrap token | yes (install) | Preferably **not** a flag. With neither `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN` nor `--bootstrap-token` set, the installer reads it from a hidden prompt, so nothing lands in shell history or process listings. |
| `--bootstrap-token TOKEN` | no | Works, but discouraged: argv is visible in process listings while the installer runs. Prefer the prompt or the env var. |
| `--ca-bundle PATH` | no | PEM CA bundle for a private-CA control plane; copied into the state dir and referenced as `caBundlePath`. Note it *replaces* the default trust store for control-plane requests rather than extending it. |
| `--write-path PATH` | no | Absolute directory the agent may write certificates into. Repeatable. Installed into a systemd drop-in `ReadWritePaths` list. Never grants all of `/etc`. Do not use this for the OS trust store (the installer takes ownership of `--write-path` dirs). |
| `--write-paths-file F` | no | One absolute path per line (`#` comments and blank lines allowed), merged with `--write-path`. |
| `--trust-store` | no | Linux: require the OS trust-store grant (the default is to apply it automatically on Debian/Ubuntu and RHEL/AlmaLinux when `update-ca-certificates` or `update-ca-trust` is present). Windows: accepted for flag parity; LocalSystem already has `LocalMachine\Root` and `LocalMachine\CA`. |
| `--no-trust-store` | no | Linux: skip the OS trust-store sandbox/ACL grant. Windows: accepted, no effect (the service still runs as LocalSystem). |
| `--reload-service NAME` | no | Allows `systemctl reload NAME` through a generated polkit rule. Repeatable. Allowlist: `nginx`, `apache`/`apache2`, `httpd`, `haproxy`. Polkit rather than sudoers because the unit keeps `NoNewPrivileges=true`, under which sudo cannot escalate at all. On Windows this flag is accepted for parity and does not install a polkit rule. A re-run merges with the reload grants already on the host, so adding one service never drops another. |
| `--replace-reload-services` | no | Makes the `--reload-service` list authoritative: grants not listed are removed and the installer prints each dropped unit. With no `--reload-service` it removes the polkit rule. Linux only. |
| `--allow-insecure-local-http` | no | Development only. Permits plain `http://` for loopback hosts only, and writes `allowInsecureLocalHttp=true` into `config.json`. |
| `--dry-run` | no | Print every action, execute nothing. Also valid with `--uninstall`. |
| `--uninstall` | no | See [Operations](../operations.md#upgrade-and-uninstall). |

## OS trust store

`--trust-store` is applied automatically on every tested Linux family when
the OS trust-store tools are present: Ubuntu 22.04/24.04/26.04
(`update-ca-certificates`, `/usr/local/share/ca-certificates` and
`/etc/ssl/certs`) and AlmaLinux 9 (`update-ca-trust extract`, pki anchors,
extracted bundles, and `/etc/pki/tls/certs`). The hardened unit uses
`ProtectSystem=strict`, so those directories are read-only unless they are
listed in `ReadWritePaths`. Passing them as `--write-path` is wrong: the
installer `chown`s those directories, which would take the host CA bundle
away from every other process. The grant only opens the sandbox and applies
a write ACL (`setfacl`), or group-write with owner left `root` when the
`acl` package is missing. On an already-installed agent, re-run the
installer (trust-store paths are re-detected) or add the family paths to
the unit drop-in, grant write as above, then
`systemctl daemon-reload && systemctl restart tokentimer-agent`.

## Run from a source checkout

Requirements: Node.js 22 or 24 (`packages/agent/package.json` `engines`; the
protocol client uses the built-in global `fetch`). The package has zero
runtime dependencies.

Entry point: `packages/agent/bin/tokentimer-agent.js` (also exposed as the
`tokentimer-agent` bin). Start it with:

```
node packages/agent/bin/tokentimer-agent.js
```

or `pnpm start` from `packages/agent`. There are no CLI flags; configuration
is via `config.json` and `TOKENTIMER_AGENT_*` environment variables.

On a clean Linux checkout, maintainers can reproduce the CI install and uninstall previews with
`node --test packages/agent/scripts/install-agent-sh.test.js` as an unprivileged user.

[Return to Linux installation](../install-linux.md)
