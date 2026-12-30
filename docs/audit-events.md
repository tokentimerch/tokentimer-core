# Audit event catalog

Audit rows identify the action, timestamp, actor, subject, target, channel, workspace, and event details. A background process may have no user actor. For UUID-backed resources, look in `workspace_id` or metadata because `target_id` stores integers. Historical rows retain the metadata available when they were written. See [CertOps audit events](certops/audit-events.md) for certificate and agent activity.

Open **Audit** in the dashboard and select **This workspace** to include machine activity. Enter an action name in **Exact audit action** and press Enter, then search by an identifier such as the management period ID to narrow the results. For events authenticated with a workspace automation token, **User** shows the token name instead of a user account. CSV and JSON exports use the active filters. CSV includes separate actor and subject user ID columns so you can identify who made a change and whose account it affected.

## Authentication and account

- `REGISTRATION` records an account created through an invitation. Metadata includes `method` and `invited_role`.
- `LOGIN_SUCCESS` and `LOGIN_SUCCESS_2FA` show the sign-in method under **Action**. Password sign-ins record `auth_transport: http_api`, which identifies the endpoint, not whether the dashboard or a direct client called it. OIDC and SAML record `auth_transport: browser_sso` and `provider_slug`. Two-factor sign-ins also record `factor`. Older rows without a method show **Unknown**.
- `LOGIN_FAILED` records a `reason`. Password failures against a known account include `email`. For SSO, use `method` and `provider_slug` to investigate failures that occur before an account is identified.
- `LOGOUT` records a session sign-out with `via`.
- `TWO_FACTOR_ENABLED` and `TWO_FACTOR_DISABLED` record `factor` and `via`. Disabling can come from account settings or password reset.
- `EMAIL_VERIFIED` and `EMAIL_VERIFICATION_RESENT` record the email-link `method`.
- `PASSWORD_RESET_REQUESTED` follows email delivery and records `method`. `PASSWORD_RESET_COMPLETED` includes `method` and `two_factor_reset`.
- `PASSWORD_CHANGED` records an authenticated password change with `via`.
- `SYSTEM_ADMIN_CHANGED` records the subject user's resulting `is_admin` flag. A removal also counts `workspaces_removed`, `workspaces_lowered` and `workspaces_to_review`.
- `ONBOARDING_STARTED`, `ONBOARDING_COMPLETED`, and `ONBOARDING_RESET` record the onboarding `flow`.

## Workspaces and membership

- `WORKSPACE_CREATED` records `name` and, for a default workspace, `kind`.
- `WORKSPACE_RENAMED` records `before.name` and `after.name`. `WORKSPACE_DELETED` records `name` and `workspaceId`.
- `MEMBER_INVITED_OR_UPDATED` records `role`, `email`, `workspace_name`, and `recipient_type`. `INVITE_EMAIL_SENT` confirms delivery was handed to the mail provider and records `role`, `email`, and `workspace_name`.
- `INVITATION_CANCELLED` records `email`, `role`, `workspace_name`, and `invitation_id`.
- `WORKSPACE_MEMBERSHIP_ACCEPTED` records `role` and, for automatic setup, `kind`.
- `MEMBER_ROLE_CHANGED` records `role` and `previous_role`. `MEMBER_REMOVED` records `removed_role` when a membership was deleted. Both add `reason: system_admin_revoked` when the person's own access changed because they lost the system admin role. `MEMBER_ROLE_CHANGED` with `reason: system_admin_access_confirmed` and the same `previous_role` means that someone confirmed a system admin's automatic access, so it now stays.
- `WORKSPACE_ADMIN_RECOVERED` records an owner chosen with the [recovery command](authentication/administration.md#recover-a-workspace-without-an-owner). It has no actor. Metadata includes `role`, `previous_role`, `creator_changed`, `reason` and `via`.
- `WORKSPACE_ALERT_SETTINGS_UPDATED` records `changed` and optional `contact_groups_changes`. Operator connections use `changed_fields` and can include `contact_group_id`.
- `ALERT_PREFS_UPDATED` records which account preference keys `changed`.

## Tokens, integrations, and monitors

- `AUTOMATION_TOKEN_CREATED` and `AUTOMATION_TOKEN_REVOKED` record `automation_token_id`, `automation_token_prefix`, and `automation_token_name`. Creation also records `scopes`, `expires_at`, and `inventory_token_id` when tracking is enabled. Scans, imports, cleanup and renewal requests that use the token show **Workspace automation token (HTTP API)** on the activity, not a `LOGIN_SUCCESS`. Their details include the same token identifiers, never its secret. Integration activity using a signed-in session or the internal worker also identifies that authentication method.
- `TOKEN_CREATED` records `name`, `type`, and `category`. An operator inventory import records type and category with operator provenance.
- `TOKEN_UPDATED` records `fields` and optional `changes`, `name`, or `bulk`. Integration refreshes may include `reason`, `name`, `type`, `category`, `source`, `mount`, and `path`.
- `TOKEN_DELETED` records `name` and, when available, `reason`, `bulk`, `location`, or `provider`. Reasons include `import_cleanup` for obsolete tokens and `automation_token_revoked` for expiry records removed on revocation.
- `TOKEN_IMPORTED` records `source`, `name`, `type`, `category`, and optional Vault `mount` and `path`. `TOKENS_IMPORTED` records `source`, `created_count`, `updated_count`, `error_count`, `deleted_count`, `detached_count` and optional `filtered_out_count` or an `errors` summary.
- `TOKENS_TRANSFERRED_BETWEEN_WORKSPACES` records `from_workspace_id`, `to_workspace_id`, `moved`, `dropped_contact_groups`, `moved_monitors`, and `moved_certificates`.
- `TOKENS_REASSIGNED_CONTACT_GROUP` records `from_group_id`, `to_group_id`, and `updated`.
- `INTEGRATION_SCAN` records `provider`, `itemsFound`, and, where applicable, `region` or `projectId`. `INTEGRATION_DETECT_REGIONS` records `provider` and `regionsFound`.
- `AUTO_SYNC_CREATED`, `AUTO_SYNC_UPDATED`, `AUTO_SYNC_DELETED`, and `AUTO_SYNC_TRIGGERED` record `config_id` and `provider`. Creation and updates include `enabled` and `frequency`. Updates can include `scan_version`. `AUTO_SYNC_TRIGGERED` includes `run_generation`, the generation of the requested run.
- `AUTO_SYNC_COMPLETED` records `config_id`, `provider`, `status`, `items_scanned`, and `items_imported`. Optional fields include `created`, `updated`, `detached`, `deleted`, `errors`, `error`, and `import_errors`. `AUTO_SYNC_FAILED` records `config_id`, `provider`, `error`, `http_status`, and `consecutive_failures` when the configuration first enters the failed state.
- `DOMAIN_MONITOR_CREATED`, `DOMAIN_MONITOR_UPDATED`, `DOMAIN_MONITOR_DELETED`, and `DOMAIN_MONITOR_HEALTH_CHECK` record `monitor_id` and the HTTP(S) origin in `url`. Legacy malformed URLs can have a null origin. Create adds `ssl_detected`, update adds `fields_updated`, and a requested check adds `status`, `statusCode`, and `responseMs`.
- `DOMAIN_CHECKER_LOOKUP` records `domain`, `source`, `subfinder_all`, `results`, `partial`, `tools_succeeded`, `tools_failed`, and `truncated`.
- `DOMAIN_CHECKER_IMPORT` records `domain`, `source`, `submitted`, `imported`, `skipped`, `skipped_duplicate`, `skipped_invalid`, `skipped_unreachable`, `skipped_other_invalid`, `create_monitors`, `monitors_created`, and `monitors_existing`. When monitor creation is requested, it also records `monitor_check_interval`, `monitor_health_check_enabled`, `monitor_alert_after_failures`, and `monitor_contact_group_id`.

## Contacts and recipient verification

- `WORKSPACE_CONTACT_CREATED`, `WORKSPACE_CONTACT_UPDATED`, and `WORKSPACE_CONTACT_DELETED` record `contact_id`. Create and delete can include `phone_masked`. Updates record `fields_updated`.
- `RECIPIENT_VERIFICATION_INVITED`, `RECIPIENT_VERIFICATION_RESUBSCRIBE_REQUIRED`, `RECIPIENT_VERIFICATION_RATE_LIMITED`, and `RECIPIENT_VERIFICATION_REVOKED` record `contact_id` and `channel`. Invitation and resubscribe events include `destination_masked`. Rate-limit events include `code`.
- `RECIPIENT_WHATSAPP_CONFIRMED` records `channel` and `contact_id` for a verified inbound reply.
- `RECIPIENT_NOTIFICATION_TEST` records `contact_id` and the rate-limit `bucket` charged for a notification test. Look in the row's `channel` for the test channel.
- `WHATSAPP_TEST_SENT` and `WHATSAPP_TEST_SENT_TEMPLATE` record `phone_masked` and `message_sid`.
- `WHATSAPP_TEST_FAILED` and `WHATSAPP_TEST_FAILED_TEMPLATE` record `phone_masked`, `code`, and `error`. `WHATSAPP_TEST_RATE_LIMITED` records `phone_masked` and `retry_after_seconds`. `WHATSAPP_TEST_ERROR` records `error`.

## Alert delivery and incident actions

Delivery events include `alert_id` and `alert_key` when an alert exists. Workspace, token, and contact-group labels may also be available.

- `ALERT_QUEUED` records `daysUntil`, `threshold`, and `dueDate`. `ALERT_NOT_QUEUED_NO_CHANNEL` records `reason` and `threshold`.
- `ALERT_CHANNELS_UPDATED` records `from` and `to` channel sets.
- `ALERT_DELIVERY_DEFERRED` records `reason`, `threshold`, and `next_attempt_at`.
- `ALERT_SENT` records `days` and `channels`. `ALERT_SEND_FAILED` records `days`, `error`, and `attempts`. `ALERT_PARTIAL_SUCCESS` records `channel`, `failed_webhook_count`, and `queue_status` when some webhook endpoints succeed and others fail. It does not include webhook error text.
- `ALERT_RETRY_SCHEDULED` records `days`, `next_attempt_at`, and `channels_to_retry`. `ALERT_MANUAL_RETRY` records `reason`. `ALERTS_BULK_REQUEUED` records `updated` and `scope`.
- `ALERT_BLOCKED_MAX_ATTEMPTS` records `days` and the attempt count for each delivery channel. `ALERT_BLOCKED_WHATSAPP_ERROR` records `days` and has `whatsapp` in its `channel` column.
- `WEEKLY_DIGEST_SENT` records `contact_group_id`, `contact_group_name`, `tokens_count`, `channels`, and `week_start_date`.
- `WEBHOOK_RENAMED` records `previousName` and `name`.
- `PAGERDUTY_ACKNOWLEDGE_REQUESTED` and `PAGERDUTY_RESOLVE_REQUESTED` record `incident_id` when an operator queues the action. Resolution includes the operator's `reason`.

## Workspace automation renewals

- `AUTOMATION_RENEWAL_PREVIEWED` records the reviewed plan ID. `AUTOMATION_RENEWAL_REQUESTED` records the request record ID, caller request ID, state and job ID. Both identify the automation token by ID, name and prefix rather than a user. Replaying an accepted request does not write a second request event.
- When a person approves or rejects the associated job, the approval event identifies that person. See the [CI renewal workflow](../examples/ci/README.md).

## Operator interface

- `OPERATOR_CONNECTION_CREATED`, `OPERATOR_CONNECTION_REVOKED`, and `OPERATOR_CONNECTION_CREDENTIAL_ROTATED` record `connection_id`. Manual connection events include `name`, `scopes`, `role_ceiling`, `credential_prefix`, `status`, and `expires_at`. OAuth events use `transport`, with `scopes` and `client_id` at creation or `reason` at revocation.
- `OPERATOR_ENROLLMENT_CREATED`, `OPERATOR_ENROLLMENT_REVOKED`, and `OPERATOR_ENROLLMENT_REDEEMED` record `enrollment_id`, `name`, `scopes`, `role_ceiling`, `connection_lifetime_days`, `status`, `expires_at`, and `connection_id` once available.
- `OPERATOR_RENEW_REQUESTED` and `OPERATOR_REQUEST_WITHDRAWN` record `via`, `connection_id`, `request_record_id`, `request_id`, `state`, `job_id`, and `replayed`.
- `OPERATOR_WRITES_ENABLED` and `OPERATOR_WRITES_DISABLED` record `previous` and `writes_enabled`. `OPERATOR_ISSUANCE_ENABLED` and `OPERATOR_ISSUANCE_DISABLED` record `previous` and `issuance_enabled`.
- `OPERATOR_CONNECTION_INITIALIZED` records each successful connection handshake of a remote assistant, even seconds after the previous one. Metadata includes `via`, `connection_id`, `transport: oauth` and `handshake` (`initialize` or `server_discover`, depending on the client's protocol version). A token refresh, a refused sign-in or a rejected handshake records nothing.
- `OPERATOR_READ_ACTIVITY` records that an assistant connection successfully read data. Metadata includes `via`, `connection_id`, `tool` (such as `tt_list_tokens`) and `transport`: `oauth` for remote sign-in or `connection_credential` for the local adapter.

In **Audit**, select **This workspace** to follow a colleague’s assistant. Search for the `connection_id` from `OPERATOR_CONNECTION_CREATED` or, for a local setup code, `OPERATOR_ENROLLMENT_REDEEMED`. The redemption row has no actor. Use `subject_user_id` in the export to identify the represented user. For certificate issuance, `CERTOPS_JOB_CREATED_MANUAL` includes the connection and request IDs.

Connection and read events also name the represented user and never contain credentials, prompts, tool arguments, returned data or the client's name. When you read them:

- **A handshake is not always a new session.** Clients that use the 2026-07-28 protocol version can reconnect without a handshake, which records no connection, or repeat it during a session, which records another one. Their reads are recorded either way.
- **Repeated reads are grouped.** The first use of a tool is recorded, then the same tool on the same connection is not recorded again for one hour. A recorded handshake starts a new group. The event shows that the tool was used, not how many times. The limit is 24 events per tool and day for each connection, plus those that follow a recorded handshake.
- **A local adapter's start is not visible.** Its handshake stays on the user's computer. Its first recorded read shows activity, not the start of a session.
- **Disconnections are not recorded.** No event does not mean that an assistant is disconnected.
- **Only successful reads are recorded.** Previews, listing the available tools and refused requests are not. One tool can appear with another: `tt_get_certificate` with a fingerprint also records `tt_list_certificates`.
- **If recording fails**, the assistant still gets its answer. The API logs `Operator activity audit write failed` and skips the event without retrying. `AUDIT_POOL_TIMEOUT` means no database connection was available within 250 ms, even if the pool was still growing. The lock wait limit is 250 ms. Each statement has a one-second limit. Changes still require their own audit events.

Workspace viewers do not see these two events for the workspace. Someone who is a viewer in one workspace and manages another can still find their own assistant activity in their personal audit history.

Operator-initiated inventory, contact, webhook, and membership events can also include `via`, `connection_id`, or `request_id` on their respective actions above.

## Personal history

Open **Audit → My actions** if you manage at least one workspace or are a system administrator. CertOps events and their CSV and JSON exports follow your current access in each workspace. When you are a Viewer, or a CertOps event has lost its workspace reference, you can search by action and see only [public details](certops/audit-events.md). The `topologyRedacted` marker means location or machine-token details were removed. If you leave a workspace, its CertOps events are hidden while they still identify that workspace. System administrators retain full details.
