# Platform qualification

## Core with Docker Compose

Core's Compose integration CI started the test stack and checked API readiness on Ubuntu 24.04 and 26.04. The same workflow validated the production Compose configuration. [Ubuntu 24.04 CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/39328118628/job/118319225957) · [Ubuntu 26.04 CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/49565976829/job/152618625716)

The Core 0.21.1 smoke test used the published images, Docker Engine 29.1.5, and Compose 5.6.0. It started PostgreSQL, completed migrations, checked HTTP responses from the API and dashboard, and confirmed startup of the six workers.

Debian 12 and Arch Linux ran under WSL2. RHEL 9.9 and SLES 15 SP7 ran on native Azure VMs.

Ubuntu 22.04.5 and AlmaLinux 9.8 passed the same startup checks under WSL2 using the released Core 0.21.1 Compose files and images, Compose 5.1.1, and the default ports on localhost. Ubuntu used Docker Engine 29.3.0. AlmaLinux used Docker Engine 29.10.2 with its nftables firewall backend active. The release images were preloaded for the AlmaLinux test, which ran in an isolated network.

The native SLES test used the published Compose files with their default ports, TCP 4000 for the API, 5173 for the dashboard, and 5432 for PostgreSQL. Docker's iptables rules were active for all three ports. The API and dashboard returned HTTP 200 on both loopback and the VM's private IP, and PostgreSQL accepted a connection on port 5432.

In the separate SLES test with mirrored WSL2 networking, the container health checks passed while host requests to `127.0.0.1` timed out. With the same published ports on `127.0.0.2`, host HTTP checks passed inside SLES with Docker firewall rules active. [SLES Compose setup](install/compose-options.md#local-http-on-sles-under-wsl2)

## Agent installation and enrollment

On Debian 12 and Arch Linux under WSL2 and RHEL 9.9 on an Azure VM, Agent 0.21.1 with Node.js 24 passed installation, enrollment, a heartbeat after systemd restart, and a signed no-op that completed as `dry_run_complete`.

On SLES 15 SP7, the Agent 0.21.1 runtime with the updated installer passed the same checks under WSL2 and on a native Azure VM. On the fresh VM, the installer created the system account and its matching primary group. The test confirmed the systemd service group and ownership of the state and certificate directories. The SLES smoke tests used `--no-trust-store`. With the published 0.21.1 installer, pre-create the `tokentimer-agent` system user and assign it the primary group `tokentimer-agent`. [Installer change](https://github.com/tokentimerch/tokentimer-core/pull/1068) · [Linux installer](certops/agent/install-linux.md#installer-script-linux-systemd)

## Other agent workflows

- **ACME** Ubuntu 22.04, 24.04, and 26.04 used Certbot under systemd. AlmaLinux 9 used acme.sh under systemd. Both paths exercised certificate discovery, issuance, and automatic renewal. Alpine 3.24 exercised enrollment, issuance, and automatic renewal with acme.sh in the foreground. The WSL2 lab used Cloudflare DNS-01 and Let's Encrypt staging and wrote certificates to disk.
- **nginx** Ubuntu 24.04 passed reload and live TLS verification. [Qualification run](https://github.com/tokentimerch/tokentimer-core/actions/runs/43422278700)
- **OS trust store** CA anchor installation and removal passed on Ubuntu 22.04 and 24.04, AlmaLinux 9 in a container, and Debian 12 in a container connected to TokenTimer Cloud.
- **Windows agent** The installation guide records the verified platform versions and installer conditions. [Windows agent installation](certops/agent/windows/setup.md)
