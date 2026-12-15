# TOK-238 Phase A qualification

Phase A qualifies a Core source upgrade and logical restore. The [registry](../../tests/fixtures/release-upgrade-phase-a.json) records the release, candidate, database and IdP identities, historical package digests, and separate overlay composition pins. This evidence is scoped to 0.x behavior and the named source scenarios.

## Reproduce the final receipt

Use an isolated checkout of this PR with Node 24, pnpm, Docker and tar. The checkout must have no local `.env`. The test checks the Core API, worker, package and lockfile trees against candidate `f877290166f8a66798320f15cf84ce981c486fe2`. The published runtime comes from Core v0.21.1 at `d72d7b9c941c8b1ac040f4106bafb22fe502e813` and uses the identical frozen dependency lockfile. The final run uses PostgreSQL 16.16 and a digest-pinned Keycloak 26.8.1. On Linux, install [Playwright browser dependencies](https://playwright.dev/docs/browsers#install-system-dependencies) if the runner needs them.

```bash
set -euo pipefail
git fetch origin main --tags
pnpm install --frozen-lockfile
pnpm exec playwright install chromium --only-shell
plan=./tests/fixtures/release-upgrade-phase-a.json
read_plan() { node -p "require('$plan').paths[0].$1"; }
docker pull "$(read_plan samlIdpImage)"

export TT_RELEASE_UPGRADE_DISPOSABLE=1 DB_HOST=127.0.0.1
export DB_NAME=core_published_upgrade_phasea_test DB_USER=acceptance
export DB_PASSWORD=synthetic-tok238-only
export TT_RELEASE_UPGRADE_BASE_TAG="$(read_plan baseline.tag)"
export TT_RELEASE_UPGRADE_BASE_SHA="$(read_plan baseline.commit)"
container="$(docker run --rm -d -p 127.0.0.1::5432 \
  -e POSTGRES_DB="$DB_NAME" -e POSTGRES_USER="$DB_USER" \
  -e POSTGRES_PASSWORD="$DB_PASSWORD" "postgres@$(read_plan postgresImage)")"
trap 'docker stop "$container" >/dev/null' EXIT
export TT_RELEASE_UPGRADE_PG_CONTAINER="$container"
export DB_PORT="$(docker port "$container" 5432/tcp | awk -F: '{print $NF}')"
export PGHOST="$DB_HOST" PGPORT="$DB_PORT" PGDATABASE="$DB_NAME" PGUSER="$DB_USER" PGPASSWORD="$DB_PASSWORD"
export TT_RELEASE_UPGRADE_PHASE_A_REPORT="$(mktemp -d)/phase-a.json"

for attempt in {1..30}; do
  if docker exec "$container" pg_isready -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME"; then break; fi
  sleep 1
done
docker exec "$container" pg_isready -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME"
node --test --test-reporter=tap --test-concurrency=1 tests/postgres/release-published-upgrade.test.js tests/postgres/staged-agent-protocol.test.js
node scripts/verify-release-upgrade-phase-a.cjs --require-final "$TT_RELEASE_UPGRADE_PHASE_A_REPORT"
printf 'Phase A receipt %s\n' "$TT_RELEASE_UPGRADE_PHASE_A_REPORT"
```

The same pre-upgrade, candidate and restored-source checkpoints cover local and recovery login, TOTP, OIDC, SAML, group mapping, tenant isolation, deletion and audit references. SAML reuses the [browser fixture](../../tests/e2e/keycloak-sso.test.cjs) over loopback TLS. At backup, SAML is active and OIDC is disabled. The rehearsal compares both users' stored membership rows immediately after migration, replay and restore, before API startup or provider switching. It rejects an incorrect role and a deleted membership in the disposable restore, even though OIDC sign-in subsequently repairs each grant. The live assertions still check stable linkage, mapped viewer access, local recovery administration, signed-content tampering, uncorrelated replay and unauthorized workspace access.

Other scenarios reuse the historical agent, signing pin, executor token, MCP connection, OAuth tokens and stored integration credential. The MCP OAuth path checks correlated JSON-RPC initialization and calls the read-only `tt_whoami` tool on the bound workspace with each original and rotated access token. HTTP 200 JSON-RPC errors fail validation. The test also verifies PostgreSQL re-entry, ledger identity, replay and a pre-upgrade logical restore.

Receipt v4 requires all 21 scenarios, exact source, PostgreSQL and IdP identities, and the SHA-256 fingerprint of the rehearsal, its fixtures, and its verifier. Verify it from a checkout with the same harness. The verifier rejects missing or different fingerprints, extra payload fields, missing or duplicate rows, and nonpassing required scenarios. Retain only sanitized receipts. Earlier v1 and v2 receipts describe candidate `3b498f3c` and omit SAML. V3 includes SAML but predates the reviewed SSO and MCP assertions. The verifier labels v1–v3 as historical and `--require-final` rejects them.

The reviewed harness passed 21/21 scenarios on PostgreSQL 16.16, including rejection and subsequent repair of both injected OIDC membership faults, and live MCP reads with both token generations. The regular PostgreSQL 17.12 acceptance passed 2/2. The Keycloak browser suite, 32 focused verifier/SSO/MCP tests, and 36 PostgreSQL OAuth tests passed.

Earlier source-only probes passed from Core v0.20.0 (`6ec5b11`, 114 → 132 ledger rows) and v0.21.0 (`3b3df8d`, 129 → 132) on PostgreSQL 16. Both regular acceptance tests also passed on PostgreSQL 17.12, image `sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67`. Reproduce the regular tests by unsetting `TT_RELEASE_UPGRADE_PHASE_A_REPORT`. Use a fresh database and replace the baseline tag and SHA for each earlier probe.

## Composition performance

The unchanged MCP lifetime/inventory/retention test passed in Backend Quality Checks in **116 s at v0.21.1** and **151 s at the candidate**. That job invokes the full unit suite. On Windows, the isolated case passed at the published source in **334 s**. The unfiltered candidate suite passed **19/19** in **427 s**, including **425 s** for that case. An earlier local run exceeded its eight-minute diagnostic deadline. No test timeout changed. [Published-source CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/48862428136/job/150256660681) · [Candidate CI](https://github.com/tokentimerch/tokentimer-core/actions/runs/49515757657/job/152441856371)

The test enumerates partial ledgers across registries. Profiling isolated the cost to the preview order search. For each seed, it materializes order variants, repeats feature ordering, and rebuilds the applied-name set and rescans the same ledger for each candidate. A follow-up should hoist invariant lookups and lazily traverse candidates in the same precedence order. Preserve the full assertion matrix and compare both platform timings. Phase A leaves the composer intact.

```bash
NODE_ENV=test node --test --test-isolation=none --test-reporter=spec tests/unit/core-migration-composition.test.js
# To time just the case on the published source, use a clean checkout at v0.21.1
# with its frozen dependencies and add --test-name-pattern '^MCP lifetime, inventory and retention'.
```

## Proposed support and release blockers

| Owner to assign | Proposed source paths | Packaged coverage and blocker |
| --- | --- | --- |
| Core release maintainer | Evaluate v0.21.1 as direct floor plus the final stable 0.x. Evaluate v0.20.0 and v0.21.0 via v0.21.1 for customer need and confirm the 0.21.0 SSO keyring procedure. | Compose and Helm. Qualify PostgreSQL 17 default, 16 acceptance parity and the proposed external 15 boundary. Candidate image and chart digests are unavailable for the source-qualified hop. |
| Cloud deployment owner | Evaluate v0.21.1 and the final stable Cloud release directly. The existing 0.20.0 → 0.21.0 rehearsal is a possible first bridge hop. | Hosted staging on the deployed PostgreSQL major. The v0.21.1 release stopped because full Cloud CI was not accepted for the tag. Build and signing were skipped. [Cloud release](https://github.com/tokentimerch/tokentimer-cloud/actions/runs/49414755361) |
| Enterprise distribution owner | Evaluate v0.21.1 and the final stable Enterprise release directly. The exact v0.20.0 source rehearsal is an earlier-path input. | Licensed Compose and Helm on supported bundle PostgreSQL majors. The v0.21.1 workflow found no successful full CI run for the exact release tree. [Enterprise release](https://github.com/tokentimerch/tokentimer-enterprise/actions/runs/48972738352) |

Run `node scripts/verify-release-upgrade-phase-a.cjs --check-compositions "$CORE" "$CLOUD" "$ENTERPRISE"` with the three local repositories to check eight recorded source compositions. Both released v0.21.1 overlays pin `d72d7b9`, while the reviewed heads pin `7b5b3e3`. Cloud and public Core v0.20.0 use different Core revisions. A composition receipt verifies tags and manifests. Each runtime hop needs its own evidence.

Use Cloud's pinned [overlay workflow](https://github.com/tokentimerch/tokentimer-cloud/blob/main/.github/workflows/certops-overlay-qualification.yml) and `scripts/rehearse-cloud-upgrade.js` for reviewed packaged hops. For Enterprise, use the exact-pair staging commands in [Enterprise CI](https://github.com/tokentimerch/tokentimer-enterprise/blob/master/.github/workflows/ci.yml), including the published-release and SSO adoption suites. Verify the signed image, chart and bundle digests through authorized GHCR and Harbor access. Local registry lookups returned 401.

## Founder decisions and Phase B checklist

The founder approves the source floors, bridge hops, PostgreSQL and packaging combinations, and assigns the three edition owners. The Core #239 owner decides pending approval carry-over, #240–#242 owners specify the default-workspace, membership and attribution transformations, and TOK-110's owner resolves installation-admin bypass and session behavior. Cross-edition transitions and binary-only downgrades have no proposed support.

After [Core #239](https://github.com/tokentimerch/tokentimer-core/issues/239)–[#243](https://github.com/tokentimerch/tokentimer-core/issues/243) are implemented and Phase B is approved:

1. Pin the V1 build and exact overlay compositions. Freeze the approved path matrix and artifacts.
2. Add separate V1 expectations for default resolution, grantable and final admins, creator backfill and denial, attribution, and TOK-110's canonical permissions. Reuse the historical fixtures and explicitly approve each expected data delta.
3. Run fresh installs, direct and bridge upgrades, credential and denial checks, and recovery on every approved runtime. Verify tenant, entitlement, worker and provider behavior in the overlays.
4. Restore the pre-upgrade database with matching runtime, configuration, keyring, secrets and agent state. A logical restore discards later writes. Reconcile external effects separately. [Upgrade](../../docs/UPGRADE.md) · [Backup and restore](../../docs/BACKUP_RESTORE.md)
5. Collect signed artifact and sanitized test receipts. Review blockers with the founder before any release or issue closure.
