# Docker Compose deployment options

[Install on one server](../INSTALL_COMPOSE.md) with the released images. Docker publishes the dashboard on `5173`, the API on `4000` and PostgreSQL on `5432` by default. Use `DASHBOARD_PORT`, `API_PORT` and `DB_PORT` to change the host ports. Changing `DB_HOST` in `.env` does not switch this stack to an external database.

For a single HTTPS hostname, route API requests to the API port and dashboard traffic to the dashboard port. The dashboard container does not proxy API calls. See the [chart’s routing example](../INSTALL_HELM.md#install-the-chart) for the API paths. For separate origins, follow the [split-host settings](../CONFIGURATION.md#split-host-deployments-dashboard-and-api-on-different-origins). Keep `API_URL` and `APP_URL` set to the browser-facing addresses.

Set `TRUST_PROXY_HOPS` to the number of trusted proxies between the browser and API (`0` for direct access). Restrict direct API access and sanitize forwarding headers at the proxy. For an outbound corporate proxy, see [proxy settings](../CONFIGURATION.md#proxy).

## Matching release checkout

Use this alternative in place of step 1 to download the Compose files for a specific Git tag. The [0.21.1 startup checks](../PLATFORM_QUALIFICATION.md#core-with-docker-compose) cover released files and images, not this interactive checkout sequence. Live verification of this alternative is pending.

```bash
read -r -p 'Core version without v: ' TT_IMAGE_TAG
git clone --depth 1 --branch "v$TT_IMAGE_TAG" https://github.com/tokentimerch/tokentimer-core.git
cd tokentimer-core/deploy/compose
cp .env.example .env
```

Continue with [step 2](../INSTALL_COMPOSE.md#step-2---edit-env). Enter the same version without `v` at the step 3 prompt so Compose receives the exported image tag.

## Choose the VM topology

- **Your hypervisor can restart the VM after host failure.** Install on one VM, allow for downtime while it restarts, then [rehearse recovery](#recover-a-single-vm-after-host-failure).
- **You need to run on two application VMs.** Use the [Enterprise Compose guide](https://tokentimer.ch/docs/enterprise/install-compose) with a bundle containing the two-VM overlay. Your load balancer, HA PostgreSQL writer and cluster manager handle failover. Before relying on it, rehearse a takeover and verify that an existing session can save a record and exactly one worker set is active.
- **Some or all HA dependencies are missing.** Install on one VM and [test a backup restore](#test-recovery-from-backup). If the measured downtime or data loss exceeds your requirements, identify and test the missing infrastructure before relying on automatic failover.

## Local HTTP

Use HTTPS for production. Browsers may reject secure session cookies on plain HTTP. For local testing only, use `NODE_ENV=development`, `APP_URL=http://localhost:5173` and `API_URL=http://localhost:4000` with the default ports. Reserve `SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE=true` for last-resort localhost troubleshooting.

## Local HTTP on SLES under WSL2

If the API and dashboard are healthy and published HTTP requests to `127.0.0.1` time out in SLES under mirrored WSL2 networking, bind both ports to `127.0.0.2`. Keep Docker firewall management enabled and use a Compose version that supports [`!override`](https://docs.docker.com/reference/compose-file/merge/#replace-value).

Save this as `docker-compose.wsl-loopback.yml` and pass `-f docker-compose.wsl-loopback.yml` after the release image override in the start command. In `.env`, set `API_URL=http://127.0.0.2:4000` and `APP_URL=http://127.0.0.2:5173`, adjusting for any port remaps. Test the URLs from within the SLES guest.

```yaml
services:
  api:
    ports: !override
      - "127.0.0.2:${API_PORT:-4000}:4000"
  dashboard:
    ports: !override
      - "127.0.0.2:${DASHBOARD_PORT:-5173}:8080"
```

[Platform qualification](../PLATFORM_QUALIFICATION.md#core-with-docker-compose) records the tested Docker and Compose versions.

## Recover a single VM after host failure

Configure the hypervisor to restart the same VM on a surviving host with access to its disks, including the PostgreSQL volume. Preserve its network identity and public URL, and enable Docker at boot. During a host-loss rehearsal, time the interruption until you can sign in through that URL, open an existing asset and save a test change. If you use CertOps, check for a fresh agent heartbeat. If the VM or its disks cannot be recovered, use the backup procedure below.

## Test recovery from backup

During the rehearsal, save timestamped test records at regular intervals until the simulated failure. Follow the Compose restore procedure for your edition ([Core recovery steps](../BACKUP_RESTORE.md#restore)) on an isolated VM with an empty database, matching software versions, configuration and keys. Record the time from the simulated failure until you can sign in through the test URL, read a restored asset and save a test change. Compare the latest restored timestamped test record with the time of failure to measure the data gap. If you use CertOps, verify a lab agent can reach the restored instance.

## Private-CA Vault connections

The API forwards `NODE_EXTRA_CA_CERTS`, but the referenced PEM CA file must also
be mounted in its container. Use your own Compose override, for example:

```yaml
services:
  api:
    environment:
      NODE_EXTRA_CA_CERTS: /etc/tokentimer/ca/vault-ca.pem
    volumes:
      - ./vault-ca.pem:/etc/tokentimer/ca/vault-ca.pem:ro
```

For published images, keep the main file first, the image override second and
your CA override last. Use only the public CA
certificate, keep TLS verification enabled, and verify the mount exists before
starting the API. This is the server inventory scanner's trust configuration;
distribution agents configure Vault trust independently on their hosts.

[Return to installation](../INSTALL_COMPOSE.md)
