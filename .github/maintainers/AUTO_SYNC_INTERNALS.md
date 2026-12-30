# Auto-sync implementation and regression reference

## Configuration and inventory identity

Configuration IDs are durable. Public `name` maps to `connection_key`: whitespace is collapsed, names contain 1–255 characters, and PostgreSQL enforces case-insensitive uniqueness per workspace and provider. Name and schedule edits keep an active run valid. Credentials, scan parameters, cleanup policy, and enabled state advance `scan_version` and supersede the active run. All comparisons use the locked current configuration, including concurrent edits.

In Import tokens, Disable auto-sync deletes only the selected configuration. The modal returns to Scan & Import and selects another configuration for that provider when available, keeping Manage auto-sync accessible and restoring the remaining configuration's settings. After deleting the provider's last configuration, the ordinary scan form offers Enable auto-sync again.

Inventory identity is the existing `(workspace, provider, instance, owner key, source kind, source object ID)` tuple. Configurations finding that same identity share one token and have separate associations. This feature does not infer identity from secret values. GitHub/GitLab currently scope scan identity to the authenticated principal, so different principals' views of repository assets can have separate rows; changing that boundary requires provider-specific attribution and migration. Legacy rows are attached only through verified rediscovery, never guessed from provider alone. Migration cannot prove creation ownership from existing token data and leaves legacy inventory unmanaged and unassigned.

`auto_sync_managed` is false by default. Only creation inside a validated fenced import makes it true. Rediscovery of existing inventory never changes it to true. Manual integration import or confirmed CSV/JSON duplicate import makes it false. Deleting a configuration detaches its associations; otherwise orphaned inventory becomes unmanaged and remains present. Other configurations still protect their associations.

Alert groups: a configuration may carry `scan_params.contactGroupIds`. Assets a run creates get those groups; assets that already exist keep theirs, so a sync never overwrites a group an operator changed. Without it, new assets use the workspace default group. A group that was deleted since is ignored for that run instead of failing it. Groups chosen in the import dialog apply only to what was imported then.

## Run and transaction boundaries

Claiming a due configuration locks its row, increments its generation, assigns a random run ID and lease owner, and records an allowlisted non-secret settings snapshot. Scheduled batch claims use `FOR UPDATE SKIP LOCKED`. The lease lasts 300 seconds and is renewed every 60 seconds. An expired owner cannot renew or write. The next claim supersedes its run and advances generation. Import, scan persistence, association writes and completion lock and validate the current configuration/run/generation/scan-version/owner in PostgreSQL. Provider calls occur outside the claim transaction.

Run-now sets a durable boolean request. After the write commits, the API dispatches a claim for that workspace and configuration. Each API replica processes up to five requests at once. The dispatcher calls the shared executor using the API's own HTTP listener for authenticated scan and import calls. The scheduled claim can take any pending request after an API restart, a failed dispatch or a full local queue. A scheduled run also checks for one follow-up when it finishes.

The run endpoint reports `starting` or `queued` before a claim creates the run. It returns `run_generation`. Every claim adds exactly one to the generation and consumes the flag, so this value identifies the requested run before its run ID exists. Downstream editions that replace the executor must package it in the API image and expose `runRequestedAutoSync(target, { db, apiUrl, http })` for their provider set.

Repeated clicks during an active run coalesce into one subsequent manual run. Scan-affecting edits queue a replacement when the configuration is enabled. Manual and replacement requests coalesce into one next run, with manual taking precedence. Disabled configurations do not execute pending requests until enabled. Completion uses the current schedule, so schedule edits during a run are retained.

Workers send `auto_sync_run` on scan and import requests. Scan persistence atomically binds each scan to its run under the fence. The observation timestamp is captured when the HTTP scan request begins, before provider network calls; older results cannot masquerade as newer observations. Stale runs cannot persist scan observations. Imports can use only scans bound to their own current run.

Import looks up and updates/creates inventory in one transaction, taking deterministic advisory locks on source identity and legacy name/location, then a token row lock. This also serializes overlapping discoveries and manual adoption. `attached` and `detached` events preserve the configuration ID/name and token ID snapshot. PostgreSQL forbids changing their payload or deleting them while the workspace exists; token deletion may clear only the live token foreign key, and workspace deletion may cascade history.

## Destructive reconciliation

Negative reconciliation requires **all** scans registered to the run, every requested persisted scope positively complete, every observed item imported and associated in this generation, no durable import errors from any batch, and a current lease/version/owner fence. A verified complete zero-item scan is valid. Missing pagination, truncation, rate limits, inaccessible scopes, provider/item errors and partial scans retain associations. Partial status is reported even if cleanup is disabled.

Within the transaction, unseen associations are considered only for the exact provider/instance/owner/kind/dimensions that the complete scan covered. Vault path prefixes are literal prefixes, including `%`, `_`, and backslashes; SQL wildcard matching cannot broaden the scanned scope. Assets outside the newly requested universe are not confirmed absent: changing instance, principal, filters or mounts can retain old associations until verified scanning covers them or the configuration is deleted. There is no destructive inference from a changed filter alone.

Detach, event insertion, association recheck and conditional managed-token deletion commit together. Attach and detach share the token row lock; a fresh statement snapshot detects another configuration's committed attachment. The existing observation fence also retains inventory rediscovered by a newer scan before import. Manual scan cleanup rechecks associations after acquiring the token lock. Inventory is deleted automatically only if it remains managed and has zero active configuration associations.

## History and public errors

`GET /api/v1/workspaces/:id/auto-sync/:configId/runs` returns run ID, trigger, generation, scan version, timestamps, status, settings snapshot and separate discovered/created/updated/detached/deleted/error counts. Pages use an opaque cursor over the unique generation, avoiding timestamp precision loss. `limit` is an integer from 1 to 100. Import tokens offers **Earlier runs**; Control Center opens the selected configuration by ID.

Scan and credential-validation errors appear directly below each integration connection form, before scan filters and results. File import errors remain in the file import flow. GitLab must establish a valid user identity before scanning inventory; failed authentication, redirects, rate limits, server failures, and non-GitLab responses fail that connection check immediately. Redirect feedback asks for the canonical HTTPS instance URL; credentialed redirects remain disabled. Scope errors after successful authentication still follow the partial-scan rules.

Token and certificate details show the Auto-sync section only for managed inventory, active configuration associations, or recorded association history. Ordinary manual and legacy inventory without auto-sync provenance has no section. The section groups ownership and configuration names with their full internal configuration IDs. Show history expands the association events; Earlier history loads another page from `GET /api/tokens/:id/auto-sync-provenance`. `next_before` is the event ID cursor. Deleted configurations remain identifiable in events, and retained inventory keeps its deletion explanation visible while history is collapsed. Reads use the normal token membership authorization, including viewer access.

Provider error bodies, raw exception messages and import item names are not persisted as public auto-sync errors. Controlled categories retain HTTP status, timeouts or import/completeness outcomes; credential-like JSON, header values and multiline secrets cannot enter run history, audit or incident notifications through these messages. Credentials never enter settings snapshots; the allowlist contains scope/filter metadata and sanitized source instance/account identity.

## Activation and rollback

For a production Compose walkthrough, populate both CertOps encryption keys before starting the candidate API: Compose enables CertOps by default, and startup requires each key to contain 64 hex characters. Generate them independently with `openssl rand -hex 32` and retain them securely; see `deploy/compose/.env.example` and `docs/CONFIGURATION.md`. Inventory-only use does not bypass this startup requirement.

Migration leaves the persisted activation flag off. PostgreSQL also rejects a second configuration before activation, including inserts from an old API node after the first config was renamed. Deploy the new API fleet, drain every old worker, deploy and verify the fencing-aware worker image, then activate as a system administrator from **System settings** or with `POST /api/v1/admin/auto-sync/activation` and `{"workers_drained":true,"worker_image_verified":true}`. The System settings card is shown only until activation. These attestations are an operator requirement; the API cannot inspect an external worker fleet. GET reports persisted state.

Before activation, legacy worker imports can update inventory but the new API suppresses their unfenced destructive cleanup. From activation onward, legacy worker scans/imports lacking fenced run context fail closed on the new API. Older API or worker versions are unsupported after activation and must never rejoin a multi-configuration installation. Roll forward or restore a pre-activation backup; do not merely downgrade images. Cloud has no auto-sync worker or management UI .

## Verification

Unit tests cover fences, ownership, partial scans, settings normalization and controlled errors. The real PostgreSQL gate uses actual models/routes and concurrent connections for discovery, attach/detach, manual cleanup, expired leases, edit invalidation, coalescing, deletion, activation and microsecond history pagination.

Create two disposable PostgreSQL databases: `DB_NAME` ending in `_issue71_test` and `AUTO_SYNC_METRIC_LABELS_DB_NAME` ending in `_metric_labels_test`. Set `NODE_ENV=test` and connection variables, migrate `DB_NAME` with `node apps/api/migrations/migrate.js`, then run `pnpm test:auto-sync:postgres`. The runner tests fencing and run metrics, then applies current migrations to the separate metric-label database and runs persistence and HTTP scrape tests. CI requires Docker and `AUTO_SYNC_PROMTOOL_IMAGE=prom/prometheus:v3.12.0` for scrape parsing. No provider credentials are needed. Drop both disposable databases afterward; immutable audit fixtures remain until disposal.
