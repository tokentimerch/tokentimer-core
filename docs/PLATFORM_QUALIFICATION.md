# Platform qualification

## Core with Docker Compose

The Core 0.21.1 smoke test used the published images, Docker Engine 29.1.5, and Compose 5.6.0. It started PostgreSQL, completed migrations, checked HTTP responses from the API and dashboard, and confirmed startup of the six workers.

Debian 12, Arch Linux, and SLES 15 SP7 ran under WSL2. RHEL 9.9 ran on an Azure VM. On SLES with mirrored WSL networking, the container health checks passed while host requests to `127.0.0.1` timed out. With the same published ports on `127.0.0.2`, host HTTP checks passed inside SLES with Docker firewall rules active. [SLES Compose setup](INSTALL_COMPOSE.md#local-http-on-sles-under-wsl2)

## Agent installation and enrollment

On Debian 12 and Arch Linux under WSL2 and RHEL 9.9 on an Azure VM, Agent 0.21.1 with Node.js 24 passed installation, enrollment, a heartbeat after systemd restart, and a signed no-op that completed as `dry_run_complete`.

On SLES 15 SP7 under WSL2, the same runtime passed those checks with the updated installer. The installer created the system user and its matching primary group on a fresh host. The SLES smoke test used `--no-trust-store`. With the published 0.21.1 installer, pre-create the `tokentimer-agent` system user and assign it the primary group `tokentimer-agent`. [Linux installer](certops/agent/install-linux.md#installer-script-linux-systemd)

## Other agent workflows

- **ACME** Ubuntu 22.04, 24.04, and 26.04 used Certbot under systemd. AlmaLinux 9 used acme.sh under systemd. Both paths exercised certificate discovery, issuance, and automatic renewal. Alpine 3.24 exercised enrollment, issuance, and automatic renewal with acme.sh in the foreground. The WSL2 lab used Cloudflare DNS-01 and Let's Encrypt staging and wrote certificates to disk.
- **nginx** Ubuntu 24.04 passed reload and live TLS verification. [Qualification run](https://github.com/tokentimerch/tokentimer-core/actions/runs/43422278700)
- **OS trust store** CA anchor installation and removal passed on Ubuntu 22.04 and 24.04, AlmaLinux 9 in a container, and Debian 12 in a container connected to TokenTimer Cloud.
- **Windows agent** The installation guide records the verified platform versions and installer conditions. [Windows agent installation](certops/agent/install-windows.md)
