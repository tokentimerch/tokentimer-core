# Core source upgrade qualification

The source rehearsal verifies a published Core upgrade and a pre-upgrade logical restore on PostgreSQL. The [qualification registry](../../tests/fixtures/release-upgrade-qualification.json) records the exact source, database image and identity provider image for the 0.x scenarios, plus historical package digests and separate overlay composition pins.

## Reproduce a source receipt

Use an isolated checkout with the matching qualification harness, Node 24, pnpm, Docker and tar. Keep the checkout free of a local `.env`. Choose a registered path and check out its candidate runtime tree with this harness applied. The rehearsal verifies the API, worker, packages and frozen lockfile against that candidate and runs the published source from the exact baseline tag. The v0.22.0 path below is an interim source probe against main. Add a separate path pinned to the final candidate for release qualification. On Linux, install the browser dependencies if needed. [Playwright browser dependencies](https://playwright.dev/docs/browsers#install-system-dependencies)

```bash
set -euo pipefail
git fetch origin main --tags
pnpm install --frozen-lockfile
pnpm exec playwright install chromium --only-shell
plan=./tests/fixtures/release-upgrade-qualification.json
export TT_RELEASE_UPGRADE_PATH_ID=core-0.22-to-next-main-source-probe
read_plan() { node -p "require('$plan').paths.find(path => path.id === process.env.TT_RELEASE_UPGRADE_PATH_ID).$1"; }
docker pull "$(read_plan samlIdpImage)"

export TT_RELEASE_UPGRADE_DISPOSABLE=1 DB_HOST=127.0.0.1
export DB_NAME=core_published_upgrade_rehearsal_test DB_USER=acceptance
export DB_PASSWORD="$(node -p 'require("node:crypto").randomBytes(24).toString("hex")')"
export TT_RELEASE_UPGRADE_BASE_TAG="$(read_plan baseline.tag)"
export TT_RELEASE_UPGRADE_BASE_SHA="$(read_plan baseline.commit)"
container="$(docker run --rm -d -p 127.0.0.1::5432 \
  -e POSTGRES_DB="$DB_NAME" -e POSTGRES_USER="$DB_USER" \
  -e POSTGRES_PASSWORD="$DB_PASSWORD" "postgres@$(read_plan postgresImage)")"
trap 'docker stop "$container" >/dev/null' EXIT
export TT_RELEASE_UPGRADE_PG_CONTAINER="$container"
export DB_PORT="$(docker port "$container" 5432/tcp | awk -F: '{print $NF}')"
export PGHOST="$DB_HOST" PGPORT="$DB_PORT" PGDATABASE="$DB_NAME" PGUSER="$DB_USER" PGPASSWORD="$DB_PASSWORD"
export TT_RELEASE_UPGRADE_REPORT="$(mktemp -d)/upgrade-receipt.json"

for attempt in {1..30}; do
  if docker exec "$container" pg_isready -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME"; then break; fi
  sleep 1
done
docker exec "$container" pg_isready -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME"
node --test --test-reporter=tap --test-concurrency=1 tests/postgres/release-published-upgrade.test.js tests/postgres/staged-agent-protocol.test.js
node scripts/verify-release-upgrade-evidence.cjs --require-final "$TT_RELEASE_UPGRADE_REPORT"
printf 'Upgrade receipt %s\n' "$TT_RELEASE_UPGRADE_REPORT"
```

The same pre-upgrade, candidate and restored-source checkpoints cover local and recovery login, TOTP, OIDC, SAML, group mapping, tenant isolation, deletion and audit references. SAML reuses the [browser fixture](../../tests/e2e/keycloak-sso.test.cjs) over loopback TLS. At backup, SAML is active and OIDC is disabled. The rehearsal compares both users' stored membership rows immediately after migration, replay and restore, before API startup or provider switching. It rejects an incorrect role and a deleted membership in the disposable restore, even though OIDC sign-in subsequently repairs each grant. The live assertions still check stable linkage, mapped viewer access, local recovery administration, signed-content tampering, uncorrelated replay and unauthorized workspace access.

Other scenarios reuse the historical agent, signing pin, executor token, MCP connection, OAuth tokens and stored integration credential. The MCP OAuth path checks correlated JSON-RPC initialization and calls the read-only `tt_whoami` tool on the bound workspace with each original and rotated access token. HTTP 200 JSON-RPC errors fail validation. The test also verifies PostgreSQL re-entry, ledger identity, replay and a pre-upgrade logical restore.

Receipt v5 requires all 21 scenarios for the selected path, exact source, PostgreSQL and IdP identities, and the SHA-256 fingerprint of the rehearsal, its fixtures, and its verifier. Retain only sanitized receipts. V1 and v2 describe candidate `3b498f3c` and omit SAML. V3 includes SAML and predates the reviewed SSO and MCP assertions. The accepted v4 historical receipt covers v0.21.1 to candidate `f8772901`. The verifier recognizes v1–v4 for their recorded historical scope. `--require-final` requires the current harness, and its output names the path and exact source revision verified.

## Qualification scope

Earlier source-only probes passed from Core v0.20.0 (`6ec5b11`, 114 → 132 ledger rows) and v0.21.0 (`3b3df8d`, 129 → 132) on PostgreSQL 16. Regular acceptance also runs on PostgreSQL 17.12, image `sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67`. To run regular acceptance, unset `TT_RELEASE_UPGRADE_REPORT`. Use a fresh database and replace the baseline tag and SHA for each earlier probe.

Packaged upgrades, hosted and licensed deployments, and V1 RBAC compatibility need separate runtime qualification. Packaged qualification requires verified release artifacts and their provenance. Follow V1 upgrade coverage in [Core #244](https://github.com/tokentimerch/tokentimer-core/issues/244) and the related RBAC work in [#239](https://github.com/tokentimerch/tokentimer-core/issues/239) through [#243](https://github.com/tokentimerch/tokentimer-core/issues/243). For operator recovery guidance, see [Upgrade](../../docs/UPGRADE.md) and [Backup and restore](../../docs/BACKUP_RESTORE.md).

For source composition only, run `node scripts/verify-release-upgrade-evidence.cjs --check-compositions "$CORE" "$CLOUD" "$ENTERPRISE"` with checkouts of the three repositories. The command verifies the eight recorded tags and manifests. Each runtime hop needs its own evidence.

## Composition performance

The unchanged MCP lifetime, inventory and retention test passed in Backend Quality Checks in **116 s at v0.21.1** and **151 s at the candidate**. On Windows the same case took **334 s** at the published source and **425 s** at the candidate, where the unfiltered composition suite passed **19/19** in **427 s**. [Published-source CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/48862428136/job/150256660681) · [Candidate CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/49515757657/job/152441856371)

Profiling isolated the cost to the preview order search. Each seed materializes order variants, repeats feature ordering, and rescans the applied ledger for each candidate. Treat changes to this search as a separate performance patch and preserve the full assertion matrix.

```bash
NODE_ENV=test node --test --test-isolation=none --test-reporter=spec tests/unit/core-migration-composition.test.js
# To time just the case on the published source, use a clean checkout at v0.21.1
# with its frozen dependencies and add --test-name-pattern '^MCP lifetime, inventory and retention'.
```
