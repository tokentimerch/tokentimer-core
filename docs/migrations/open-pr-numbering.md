# Migration integration for PRs 406, 460, 461, 496 and 498

Main owns migrations 78–85, 92–95 and 98.
Do not rename, replace or reinterpret released rows. These canonical numbers
are enforced by `apps/api/migrations/migration-reservations.cjs`; missing PRs
are reservations, not no-op migrations. They do not install another feature.

| Version | Canonical name | Owner / integration action |
|---|---|---|
| 78 | certops_installed_file_distribution | Released main; unchanged |
| 79 | auto_sync_provider_stats | Released main; unchanged |
| 80 | auto_sync_run_metrics | Released main; unchanged |
| 81 | auto_sync_metric_labels | Released main (#513); unchanged |
| 82 | auto_sync_system_metrics | Released main (#516); unchanged |
| 83 | certops_material_providers | Main; unchanged |
| 84 | recipient_channel_verification | Main; unchanged |
| 85 | weekly_digest_recipient_claim_token | Main; unchanged |
| 86 | certops_distribution_lifecycle | Unapplied lifecycle schema |
| 87 | certops_distribution_incident_delivery | Unapplied incident delivery |
| 88 | certops_stable_consumer_discovery | Unapplied consumer discovery |
| 89 | certops_material_cleanup | Unapplied retention cleanup |
| 90 | certops_consumer_verification_failures | Unapplied verification outcomes |
| 91 | certops_distribution_resolution_delivery | Unapplied recovery delivery |
| 92 | pagerduty_incident_lifecycle | Independent PagerDuty tail |
| 93 | pagerduty_resolution_reason | PagerDuty resolution context |
| 94 | pagerduty_operator_actions | Main; unchanged |
| 95 | remove_pagerduty_rest_lookup | Main; unchanged |
| 96 | certops_consumer_staging | Reserved consumer staging |
| 97 | certops_review_authority_epochs | Reserved review authority |
| 98 | certops_manual_rollout_authority | Main; unchanged |
| 99 | operator_connections | MCP scoped connections (#406) |
| 100 | operator_enrollment_grants | Optional local adapter enrollment (#406) |
| 101 | operator_action_requests | MCP renewal requests (#406) |
| 102 | operator_oauth | Remote MCP sign-in (#406) |
| 103 | operator_connection_lifetimes | MCP access duration (#406) |
| 104 | operator_inventory | MCP inventory metadata import (#406) |
| 105 | operator_oauth_retention | MCP token retention (#406) |
| 106 | operator_issuance | MCP certificate issuance (#406) |
| 107 | certops_issuance_job_identity | Main; unchanged |
| 108 | certops_issuance_identity_transfer | Main; unchanged |
| 109 | certops_period_creator_delete | Main; unchanged |
| 110 | recipient_member_verification | Reuse exact verified workspace-member email proof |
| 111 | auto_sync_owner_username | Auto-sync owner username |
| 112 | certops_retirement_dossiers | Distribution lifecycle on main |
| 113 | certops_material_reconciliation | Distribution lifecycle on main |
| 114 | distribution_pagerduty_recovery | PagerDuty distribution recovery on main |
| 115 | store_issuance_explicit_renewal_consent | Windows Store issuance consent |
| 116 | certops_acme_store_enrollment_identity | Windows Store ACME enrollment identity |
| 117 | certops_adcs_expected_identity_receipts | Windows Store AD CS identity receipts |
| 118 | certops_windows_iis_consent | Windows IIS reassociation consent |
| 119 | certops_material_adcs_operation_union | Preserve material and AD CS job operations |
| 120 | certops_iis_absence_proofs | Reconcile proven IIS observations |
| 121 | certops_enrollment_jobs_index | Index enrollment jobs |
| 122 | certops_observed_revocation | Observed certificate revocation (#541) |
| 123 | agent_credential_rotations | Credential rotation preparation and receipt |
| 124 | agent_credential_rotation_ack | Credential rotation acknowledgement |
| 125 | certops_adcs_preflight_lookup_index | Index issuer and agent preflight history (#714) |
| 126 | certops_adcs_receipt_deadline | Immutable AD CS receipt admission deadline |
| 127 | auto_sync_creation_expiration | Auto-sync creation metric expiration (#780) |
| 128 | shared_sso_schema | Shared OIDC and SAML sign-in (#779) |
| 129 | certops_acme_store_cancelled | Release unused ACME Store enrollment reservations |
| 134 | certops_solo_approval_authority | Record self-hosted solo confirmation |
| 136 | workspace_weekly_digest_day | Store the configured weekly digest weekday |
| 137 | certops_agent_log_disabled_reason | Record why an attempt could not stream agent output |
| 138 | certops_store_only_connector | Pin the Windows Store connector to each distribution approval and snapshot |
| 139 | certops_identity_restore | Require an audited action to restore a decommissioned identity |
| 140 | certops_acme_file_issuance_receipts | Preserve claim-bound file issuance receipts, including upgrades from version 142 |
| 141 | workspace_automation_tokens | Store workspace automation tokens and link optional inventory records |
| 142 | automation_renewal_requests | Bind renewal plans and requests to workspace automation tokens |
| 143 | certops_deployment_destination_operations | Validate, execute and observe deployment destinations |
| 144 | certops_deployment_destination_ownership | Record which destination owns an appliance object |
| 145 | certops_deployment_destination_observation | Store destination observations |
| 146 | certops_controller_destination_domain_fence | Fence controller work by destination domain |
| 147 | certops_destination_ownership_transition | Record reviewed ownership transitions |
| 148 | system_admin_membership_origin | Record workspace access created by the system admin role |
| 149 | Reserved | |
| 150 | workspace_automatic_owner_contact | Record automatic contact provenance for account deletion |

Keep the solo confirmation migration at 134 and the weekly digest day at 136. The runner preserves both reviewed preview orders. Before integrating any later unpublished migration currently numbered 130–135, give it an unused reservation above 149. If a preview already applied that migration at a lower number, qualify that exact ledger and its schema dependencies before changing the canonical reservation.

A ledger based on the released numbering that records `agent_credential_rotations` or `agent_credential_rotation_ack` at version 109 or 110 is ambiguous and is rejected before migration SQL. Preserve the database and arrange a separately reviewed recovery; do not edit or relabel its ledger.

Use the normal runner with these canonical identities. Independent feature tails
may leave unapplied reservations absent; never install no-op SQL to fill them.
Recognized applied previews retain their names, numbers, SQL and timestamps.
For example, a retirement preview with revocation already applied at 115
keeps that row and appends missing rotation migrations after it.
Only missing definitions are assigned; duplicate feature definitions must be
removed when composing branches. Unknown, conflicting or unrecognized histories
fail before DDL and require reviewed recovery. Database compatibility does not
qualify the corresponding runtime feature or production artifact.

A recognized #780 preview keeps its previously applied expiration row, including
version 115 on a standard preview database. New installs use version 127.

Canonical installs use version 125 for the AD CS preflight index. A recognized retirement preview keeps its applied index at 122 and appends any missing recovery and credential migrations.

The integrated Windows Store and IIS preview previously used 115 for observed revocation and 116–122 for Store and IIS. The runner preserves those recorded pairs and appends only missing definitions.

For a recognized retirement preview with `certops_retirement_dossiers` at 109, the runner preserves supported orders of PagerDuty recovery, Windows Store and observed revocation and appends only missing definitions. The runner rejects Store migrations recorded at 109–111 before DDL. Preserve that ledger for reviewed recovery.

## Applied history and supported previews

The runner serializes concurrent migrations before reading history. Fresh
installs and released main through 78, 79, 80, 81 or 82 append provider schema at 83.
The same unmodified provider SQL is used for known #460 preview histories:

- Providers at 78, then installed assurance at 79: append stats at 80,
  run metrics at 81, metric labels at 82 and system metrics at 83.
- Installed assurance at 78, providers at 79: append stats at 80,
  run metrics at 81, metric labels at 82 and system metrics at 83.
- Installed assurance at 78, stats at 79, run metrics at 80, providers at 81
  (including #460 `66f94086`): append metric labels at 82 and system metrics at 83.
- Installed assurance at 78, stats at 79, run metrics at 80, metric labels at 81,
  providers at 82 (#460 `6d685f95`): append system metrics at 83.

Run the normal migration command. Fresh installs use 122 for observed revocation,
127 for expiration metrics and 128 for SSO. A recognized #779 preview keeps its
already-applied SSO row, including 115 on the first standard preview and 127 on the
later standard preview. The runner appends missing schemas; unrecognized histories
stop before migration SQL runs.

Partial recognized prefixes and the older distribution/enrollment preview
histories remain supported. Never update recorded names, execution timestamps,
SQL or customer records to make the ledger look canonical. The upgrade tests
run historical SQL through the executor, preserve retained material and counter
evidence, and replay concurrent/restarted runners.

The MCP preview with mainline schemas through 82 and operator schemas at
83–85 keeps those applied rows. The runner appends missing provider, recipient
and PagerDuty schemas without reapplying MCP SQL. The later preview with MCP at
94–96 also retains its applied identities; missing mainline PagerDuty definitions
are appended after that tail. The later draft with MCP at 96–103 also keeps its
applied identities and appends missing authority work. Fresh installs use MCP 99–106. Do not manually
renumber an existing preview database.

A ledger containing another PR's former 81 is not a provider alias. Unknown or conflicting histories fail before migration DDL. Do not manually edit them.
In particular #496's earlier PagerDuty-at-79 preview requires its explicit
backup/check/apply recovery procedure, using its independent reservation 92; this build
does not silently relabel it. Any deployed #461/#498 preview needs a separately
reviewed history-aware recovery before integrating the associated feature.

## Cleanup contract handoff to #498

Use separate `operation` and `provider` identities from the shared
`packages/contracts/certops/material-provider.cjs`. Legacy cleanup `type` is
accepted only for the exact Vault soft-delete operation and cannot override
provider identity. Canonical `operation: "soft-delete"` is supported alongside
the earlier explicit `operation: "vault-kv2-soft-delete"`; normalization never
rewrites a signed intent. A future Vault `deletion_time` is a readable scheduled
version, not completed deletion; retention and metadata readback still apply.
#498 must preserve its independent approval, exact-version
reference fence, local cleanup credential/retention checks and claim-bound
receipt admission when consuming the shared adapter. Its contract schemas and
intent producer must accept the explicit operation/provider shape together;
never alter already signed jobs to migrate the wire shape.

Database compatibility and local protocol tests cover the migration and wire
contract. See [distribution availability](../certops/distribution-extensions.md)
for the production capability requirements.
