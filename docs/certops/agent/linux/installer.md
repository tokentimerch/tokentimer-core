# Linux installer options

`packages/agent/scripts/install-agent.sh` automates the production install
that the dashboard's Deploy-an-agent panel generates a command for. It:

- verifies OS/arch and a Node.js 22 or 24 runtime;
- creates a dedicated system user and install directory;
- writes a `config.json` skeleton and stores the bootstrap token in a
  0600-mode file consumed once at first start;
- installs, enables, and (re)starts the hardened systemd unit
  (`packages/agent/scripts/tokentimer-agent.service`, `ProtectSystem=strict`
  among other directives). Re-running the installer to upgrade restarts the
  unit, so the atomically swapped app dir is what actually runs.

`--dry-run` prints every action without touching the system.
On a clean Linux checkout, maintainers can reproduce the CI install and uninstall previews with
`node --test packages/agent/scripts/install-agent-sh.test.js` as an unprivileged user.

Run the installer as `sudo bash ./scripts/install-agent.sh`. The `bash` form works whether or not the tarball kept the script's executable bit. The 0.17.3 and earlier release tarballs ship it without that bit, so `sudo ./scripts/install-agent.sh` fails with `Permission denied` there.

## Manual installation

[Run the generated deployment command](../install-linux.md#install-and-run) or follow the [package walkthrough](https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install).

## Private API CA

For a private API CA, set `caBundlePath` in any prewritten configuration. `--ca-bundle` copies the CA into the state directory but only adds that setting when creating a new config. This configures API trust only. For private ACME or DNS provider CAs, configure trust separately for the ACME client and DNS hook. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` from its service environment to these subprocesses. Do not disable TLS verification.

## Installer flags

Run `install-agent.sh --help` for the authoritative list; the table below is
the same surface with the operator-relevant caveats.

| Flag | Required | Notes |
|------|----------|-------|
| `--api-url URL` | yes (install) | Control plane base URL, written to `config.json` `serverUrl`. Must be `https://` unless `--allow-insecure-local-http` is set **and** the host is loopback. |
| `--workspace-id ID` | yes (install) | Recorded in `config.json`. The bootstrap token is already workspace-scoped server-side. |
| bootstrap token | yes (install) | Preferably **not** a flag. With neither `TOKENTIMER_AGENT_BOOTSTRAP_TOKEN` nor `--bootstrap-token` set, the installer reads it from a hidden prompt, so nothing lands in shell history or process listings. |
| `--bootstrap-token TOKEN` | no | Works, but discouraged: argv is visible in process listings while the installer runs. Prefer the prompt or the env var. |
| `--ca-bundle PATH` | no | PEM CA bundle for a private-CA control plane; copied into the state dir and referenced as `caBundlePath`. Note it *replaces* the default trust store for control-plane requests rather than extending it. |
| `--write-path PATH` | no | Absolute directory the agent may write certificates into. Repeatable. Installed into a systemd drop-in `ReadWritePaths` list. Never grants all of `/etc`. Do not use this for the OS trust store (the installer takes ownership of `--write-path` dirs). Pass every path again on each re-run: the installer lists the folders it removes, with the options that keep them. |
| `--write-paths-file F` | no | One absolute path per line (`#` comments and blank lines allowed), merged with `--write-path`. |
| `--acme-webroot PATH` | no | Existing web server directory for [HTTP-01](../dns-and-acme.md#use-http-01-through-a-webroot), without spaces. Repeatable. Lets the agent write to `PATH/.well-known/acme-challenge` only and keeps the owner. If `tokentimer-agent` cannot reach that folder, the installer stops before replacing the agent. Pass it again on every re-run. |
| `--trust-store` | no | Linux: require the OS trust-store grant (the default is to apply it automatically on Debian/Ubuntu and RHEL/AlmaLinux when `update-ca-certificates` or `update-ca-trust` is present). Windows: accepted for flag parity; LocalSystem already has `LocalMachine\Root` and `LocalMachine\CA`. |
| `--no-trust-store` | no | Linux: skip the OS trust-store sandbox/ACL grant. Windows: accepted, no effect (the service still runs as LocalSystem). |
| `--reload-service NAME` | no | Allows `systemctl reload NAME` through a generated polkit rule. Repeatable. Allowlist: `nginx`, `apache`/`apache2`, `httpd`, `haproxy`. Polkit rather than sudoers because the unit keeps `NoNewPrivileges=true`, under which sudo cannot escalate at all. On Windows this flag is accepted for parity and does not install a polkit rule. A re-run merges with the reload grants already on the host, so adding one service never drops another. |
| `--replace-reload-services` | no | Makes the `--reload-service` list authoritative: grants not listed are removed and the installer prints each dropped unit. With no `--reload-service` it removes the polkit rule. Linux only. |
| `--memory-max SIZE` | no | [Memory limit](#memory-limit) of the service, for example `768M` or `1G`, at least `128M`. Later runs keep it. `default` restores the packaged 512M and `infinity` removes the limit. |
| `--allow-insecure-local-http` | no | Development only. Permits plain `http://` for loopback hosts only, and writes `allowInsecureLocalHttp=true` into `config.json`. |
| `--dry-run` | no | Print every action, execute nothing. Also valid with `--uninstall`. |
| `--uninstall` | no | See [Operations](../operations.md#upgrade-and-uninstall). |

## Memory limit

From 0.24.0, the service may use at most 512 MiB and no swap, so it cannot starve other applications on the host. Expect about 50 MiB at rest, 100 MiB during a Certbot renewal and up to 200 MiB during a long TokenTimer outage.

- Programs the agent starts count too, such as the ACME client and reload commands. A daemon started directly by a hook also counts: let hooks use `systemctl` instead.
- To change the limit, [re-run the installer](../operations.md#upgrade-and-uninstall) with your original options and add `--memory-max 1G`, for example. The installer overwrites `systemctl edit` changes.
- Each run removes write access to omitted certificate directories. Check `systemctl cat tokentimer-agent | grep ReadWritePaths` first and repeat each original `--write-path`. Keep system trust stores out of that list.
- To check the limit in bytes, run `systemctl show tokentimer-agent -p MemoryMax`.
- On a host that still uses cgroup v1, as RHEL 8 does by default, the limit does not cover swap, which a leak could fill. Start the host with the kernel option `systemd.unified_cgroup_hierarchy=1` to cover swap too.
- At the limit, the kernel stops the agent, which systemd restarts, or a program it started, whose job then fails. Undelivered job results stay on disk.
- A job that was running when the agent stopped is not resumed. It shows **Needs reconciliation** once its lease and a grace period have expired, about 75 minutes by default. [Check its effects on the host](../operations.md#recover-a-failed-job) before you request new work for that certificate.
- Check `journalctl -u tokentimer-agent | grep -Ei "memory limit|OOM killer"` and confirm the affected process in `journalctl -k`. Service counters include earlier child processes.

The Windows service has no memory limit yet.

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

Windows Server 2019/2022/2025 (and 2016+) needs no extra grant:
`install-agent.ps1` runs the service as LocalSystem, which can already
write `LocalMachine\Root` and `LocalMachine\CA`. `--trust-store` is
accepted so a Linux install command pasted into PowerShell does not fail.

The installer is POSIX shell and needs root (or sudo) for a real install. Create a bootstrap token, run the generated command, then verify registration and a fresh heartbeat in the dashboard. For removal, see [Upgrade and uninstall](../operations.md#upgrade-and-uninstall).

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

[Return to Linux installation](../install-linux.md)
