# Install Core with Docker Compose

For one server, use Git, Docker with Compose, Bash (Git Bash on Windows) and OpenSSL. Set up HTTPS for the dashboard and API before signing in. See [deployment options](install/compose-options.md) for local HTTP, SLES on WSL2, multiple VMs or a private Vault CA.

<a id="choose-the-vm-topology"></a>

## Step 1 - Clone and configure

Choose a [published release](https://github.com/tokentimerch/tokentimer-core/releases). Enter the version without the leading `v` so the Compose files and image tags match.

```bash
read -r -p 'Core version without v: ' TT_IMAGE_TAG
git clone --depth 1 --branch "v$TT_IMAGE_TAG" https://github.com/tokentimerch/tokentimer-core.git
cd tokentimer-core/deploy/compose
cp .env.example .env
```

## Step 2 - Edit `.env`

Keep the database defaults for the bundled PostgreSQL. Edit the existing entries and add any missing settings. Keep this file private.

- Set `TT_IMAGE_TAG` to the same version without `v`. Add `NODE_ENV=production`.
- Replace `ADMIN_EMAIL` and `ADMIN_PASSWORD` with your email and a unique [admin password](AUTHENTICATION.md#password-requirements). You can change `ADMIN_NAME`.
- Set `APP_URL` and `API_URL` to the public HTTPS addresses. If you use a proxy, set `TRUST_PROXY_HOPS` to the number of trusted proxies. Restrict direct access to the API and make sure the proxy removes untrusted forwarding headers. Use `0` for direct access.
- Run `openssl rand -hex 32` once for each setting below. Use a different value each time. [Back up these values](BACKUP_RESTORE.md).

| Setting | When to set it |
|---|---|
| `SESSION_SECRET` | Always |
| `DB_PASSWORD` | Always |
| `CERTOPS_SIGNING_ENCRYPTION_KEY` | When CertOps is on (default) |
| `CERTOPS_REGISTRATION_ENCRYPTION_KEY` | When CertOps is on (default) |

To skip certificate automation, set `CERTOPS_ENABLED=false` and omit the two CertOps keys.

<a id="compose-start"></a>

## Step 3 - Start all services

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

Use the same files and version for subsequent commands. For source builds, see [local development](../DEVELOPMENT.md).

## Step 4 - Verify

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml ps -a
curl http://localhost:4000/health
```

Expect `migrations` to exit with code `0`. PostgreSQL and six workers should be running, the API and dashboard healthy, and the local API response should include `"status": "healthy"`. Adjust port `4000` if you changed `API_PORT`.

If startup fails, check `docker compose -f docker-compose.yml -f docker-compose.images.yml logs --tail 100 migrations api`.

## First login

Open `APP_URL` and sign in with `ADMIN_EMAIL` and `ADMIN_PASSWORD`. Once you see the default workspace, remove `ADMIN_PASSWORD` from `.env` and [recreate the API container](CONFIGURATION_BASICS.md#restart). [Send your first reminder](FIRST_ASSET.md) to check email delivery.

<a id="local-http-on-sles-under-wsl2"></a>
<a id="recover-a-single-vm-after-host-failure"></a>
<a id="test-recovery-from-backup"></a>
<a id="private-ca-vault-connections"></a>

## Deployment options

[Local HTTP on SLES under WSL2](install/compose-options.md#local-http-on-sles-under-wsl2) · [VM recovery](install/compose-options.md#recover-a-single-vm-after-host-failure) · [Restore test](install/compose-options.md#test-recovery-from-backup) · [Private Vault CA](install/compose-options.md#private-ca-vault-connections)
