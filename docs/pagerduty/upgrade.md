# Upgrade a PagerDuty installation

Run the normal API migrations before starting upgraded workers. Migration 92 creates incident tracking, 93 records the resolution reason, 94 adds audited actions and 95 removes preview REST credential storage. Use the full migration set for your release.

## Older alerts

Resolve incidents that predate tracking in PagerDuty. TokenTimer cannot recover the original `dedup_key`. A log with only `metadata.urlHash` cannot identify the original routing key, even if only one integration exists today.

For `pagerduty_legacy_destination_ambiguous`, keep the original evidence. Check the old alert in PagerDuty before taking action. TokenTimer blocks ambiguous delivery to avoid sending a duplicate. Other destinations with exact delivery records can still proceed. Never assign a guessed key or destination to a historical alert.

## Preview databases only

Use this procedure only if your migration history records `pagerduty_incident_lifecycle` at version 79 or 81. Released versions of those slots belong to auto-sync. Check the database directly.

```sql
SELECT version, name, executed_at FROM migrations ORDER BY version;
```

The normal runner rejects both preview histories. It does
not treat PagerDuty as an alias of the released auto-sync migration, overwrite
the ledger, or replay PagerDuty SQL. Do not delete the preview row or manually mark
auto-sync SQL executed. Use this explicit procedure only for that exact preview:

1. Stop all API/worker nodes and migration runners. Take and verify a restorable
   database backup. Retain a copy of the original migration history, incident
   ledger, delivery logs and schema. Rehearse recovery on a restored copy first.
2. Use the Core checkout for your release and the same database/TLS environment as normal
   migrations. The tool requires the standard `public` Core schema and sufficient
   migration privileges. Run `node scripts/reconcile-pagerduty-v79.cjs --check`.
   It requires exactly a complete validated v1-v78 prefix plus PagerDuty v79,
   or v1-v80 plus PagerDuty v81, with no higher history and no unrecorded
   schema effects for the released telemetry migrations it would apply.
   It compares the full PagerDuty ledger columns, defaults, constraints and
   indexes, expiration snapshot column, function bodies/attributes and both
   enabled triggers with temporary reference DDL. Persistent state is unchanged.
3. After successful preflight, run
   `node scripts/reconcile-pagerduty-v79.cjs --apply`. This explicit maintenance
   operation locks migration history and repeats validation. In one transaction
   it relocates only the proven PagerDuty entry to v92, retaining its name and
   original execution timestamp, and executes/registers the released auto-sync
   migrations missing from its released v79-v82 prefix. Existing released
   counters/history remain unchanged. Strict history validation runs before commit.
   Database errors roll back both ledger edits and telemetry DDL. If the connection
   is lost during commit, inspect the final history before retrying; a completed
   recovery rejects repeat application. PagerDuty data,
   keys, claims, queue state, delivery history, functions and triggers are not
   rewritten. PagerDuty SQL is never rerun.
4. Run `node apps/api/migrations/migrate.js`, then verify the final slots below.
   Compare the preserved records and original PagerDuty execution timestamp with
   the backup. Restart matching components only after normal migrations succeed.

```sql
SELECT version, name, executed_at FROM migrations WHERE version >= 79 ORDER BY version;
-- 79 auto_sync_provider_stats
-- 80 auto_sync_run_metrics
-- 81 auto_sync_metric_labels
-- 82 auto_sync_system_metrics
-- 92 pagerduty_incident_lifecycle (original preview timestamp if reconciled)
SELECT id, destination_id, dedup_key, state, trigger_accepted_at,
       trigger_attempts, resolve_attempts, claim_id FROM pagerduty_incidents;
```

The tool stops on unexpected histories, partial/unrecorded telemetry,
schema drift, missing or disabled triggers, and repeat application after recovery.
It prints only a sanitized failure code; DB specialists can compare the saved
history/schema with the shipped SQL to investigate. Do not bypass these checks.
For customized schemas or other mixed histories, retain the backup and obtain an
installation-specific reviewed recovery procedure. Use this repair only for the two preview histories above.

[Back to PagerDuty](../PAGERDUTY.md)
