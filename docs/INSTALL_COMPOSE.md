# Install Core with Docker Compose

<a id="choose-the-vm-topology"></a>

Install Core on one server with bundled PostgreSQL. You’ll sign in to the default workspace and check that a sample reminder reaches your inbox. For multiple VMs, [choose a VM topology](install/compose-options.md#choose-the-vm-topology) first.

You need Git, Docker with Compose, Bash (Git Bash on Windows) and OpenSSL. Set up HTTPS for the dashboard and API before signing in. See [tested platforms](PLATFORM_QUALIFICATION.md#core-with-docker-compose) and [local HTTP options](install/compose-options.md#local-http).

## Step 1 - Clone and configure

**For production**, use Bash to check out a [published release](https://github.com/tokentimerch/tokentimer-core/releases) that matches your image tag. Keep the release number for steps 2 and 3.

```bash
read -r -p 'Core version without v: ' TT_IMAGE_TAG
git clone --depth 1 --branch "v$TT_IMAGE_TAG" https://github.com/tokentimerch/tokentimer-core.git
cd tokentimer-core/deploy/compose
cp .env.example .env
```

**For development**, this alternative clones the default branch, which can be newer than the published images.

```bash
git clone https://github.com/tokentimerch/tokentimer-core.git
cd tokentimer-core/deploy/compose
cp .env.example .env
```

## Step 2 - Edit `.env`

Edit the existing entries in `.env` and add any that are missing. Keep this file private. Replace the example credentials and URLs before starting Core.

- Set `TT_IMAGE_TAG` in `.env` to the release number without `v`. For release `v0.21.1`, replace the commented `# TT_IMAGE_TAG=latest` line with `TT_IMAGE_TAG=0.21.1`. Save a single active entry so later sessions use the same images.
- Keep the bundled PostgreSQL settings below. Restrict access to the published database port (default `5432`). [Check proxy routing and port assignments](install/compose-options.md) before starting.
- Replace `ADMIN_EMAIL` and `ADMIN_PASSWORD` with your email and a unique [admin password](AUTHENTICATION.md#password-requirements). You can change `ADMIN_NAME`.
- Set `APP_URL` and `API_URL` to the public HTTPS addresses. If you use a proxy, set `TRUST_PROXY_HOPS` to the number of trusted proxies. Restrict direct access to the API and make sure the proxy removes untrusted forwarding headers. Use `0` for direct access.
- Run `openssl rand -hex 32` separately for `SESSION_SECRET`, `DB_PASSWORD` and each CertOps key. [Back up these values](BACKUP_RESTORE.md).

```bash
# Core runtime
NODE_ENV=production
SESSION_SECRET=replace_with_a_long_random_value

# Database
DB_HOST=postgres
DB_PORT=5432
DB_NAME=tokentimer
DB_USER=tokentimer
DB_PASSWORD=replace_with_secure_password

# Initial admin bootstrap (first start only)
ADMIN_EMAIL=admin@your-company.com
ADMIN_PASSWORD=ChangeThisSecurePassword123!
ADMIN_NAME=Administrator

# Public URLs (what users/browsers should use)
APP_URL=https://tokentimer.example.com
API_URL=https://tokentimer.example.com

# Production API startup requires both keys when CertOps is enabled (the default).
# Generate each separately with openssl rand -hex 32 and keep them with your backups.
CERTOPS_SIGNING_ENCRYPTION_KEY=replace_with_first_generated_key
CERTOPS_REGISTRATION_ENCRYPTION_KEY=replace_with_second_generated_key
# To run without CertOps, set CERTOPS_ENABLED=false and omit both keys.
```

<a id="compose-start"></a>

## Step 3 - Start all services

From `deploy/compose`, enter the published image tag without the leading `v` (`0.21.1` for release `v0.21.1`). Use the same version as your release files. The exported value takes precedence over `.env`. `--no-build` prevents a local build.

```bash
read -r -p 'Core release tag: ' TT_IMAGE_TAG
export TT_IMAGE_TAG
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

**When you return**, run `unset TT_IMAGE_TAG` in Bash so the saved value takes effect. Check `docker compose -f docker-compose.yml -f docker-compose.images.yml config --images` before recreating services. Every TokenTimer image should show your release tag. PostgreSQL has its own version. Stop if you see `latest` or an unexpected tag. Keep the same files in the same order, including any [local overrides](install/compose-options.md). For source builds, see [local development](../DEVELOPMENT.md).

For an upgrade, update the release files and `TT_IMAGE_TAG` together. An old shell export overrides the version saved in `.env`.

PostgreSQL must be healthy before the one-shot `migrations` service starts. The API waits for migrations to finish successfully.

## Step 4 - Verify

The short `logs` and `ps` commands below inspect existing containers from the same Compose directory and project. They do not select images or recreate services. If you changed the project name or added overrides, repeat the same project and `-f` options for these checks too.

Run these checks one at a time. Press Ctrl+C to stop following logs before checking health. Adjust port `4000` if you changed `API_PORT`.

```bash
# View logs
docker compose logs -f

# Check health
curl http://localhost:4000/health

# View running services
docker compose ps
```

Expect `"status": "healthy"` from the local API. The API and dashboard should be healthy, with PostgreSQL and six workers running: `worker-discovery`, `worker-delivery`, `worker-weekly-digest`, `worker-auto-sync`, `worker-endpoint-check` and `worker-certops`.

The completed `migrations` container does not stay running. To see its exit code, use `docker compose -f docker-compose.yml -f docker-compose.images.yml ps -a`. Expect `0`.

If startup fails, check `docker compose -f docker-compose.yml -f docker-compose.images.yml logs --tail 100 migrations api`. If migrations failed, check the database connection first. Correct the reported error and repeat [startup](#compose-start) with the same version and overrides. Keep the PostgreSQL volume intact.

## First login

Open `APP_URL` and sign in with `ADMIN_EMAIL` and `ADMIN_PASSWORD`. Once you see the default workspace, remove `ADMIN_PASSWORD` from `.env` and [recreate the API container](CONFIGURATION_BASICS.md#restart).

Local API health does not test the proxy or email delivery. If login loops, check both HTTPS URLs and the proxy settings. Changing the bootstrap password does not reset an existing account. [Send your first reminder](FIRST_ASSET.md) and confirm delivery in both **Activity** and your inbox.

<a id="local-http-on-sles-under-wsl2"></a>
<a id="recover-a-single-vm-after-host-failure"></a>
<a id="test-recovery-from-backup"></a>
<a id="private-ca-vault-connections"></a>

## Deployment options

[Local HTTP on SLES under WSL2](install/compose-options.md#local-http-on-sles-under-wsl2) · [VM recovery](install/compose-options.md#recover-a-single-vm-after-host-failure) · [Restore test](install/compose-options.md#test-recovery-from-backup) · [Private Vault CA](install/compose-options.md#private-ca-vault-connections)
