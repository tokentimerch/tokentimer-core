# Troubleshoot PagerDuty delivery

Start with the asset's **Alerting and alert history**. Check the service in PagerDuty before retrying an action with an uncertain result. TokenTimer records accepted Events API requests. It cannot read the current incident status.

## Check the last error

| Status or error | What to do |
|---|---|
| `pagerduty_out_of_window` | Check the workspace time zone and delivery window. Trigger retries wait for the window to reopen without using an attempt. Verified resolves can run during quiet hours. |
| `original_destination_unavailable` | [Check the original endpoint and routing key](recovery.md#destinations). Missing credentials do not use network attempts. |
| `trigger_pending` with `trigger_acceptance_unknown` | A timeout or crash left acceptance uncertain and the asset may now be safe. Check PagerDuty. TokenTimer will not send a late trigger or guess that a resolve is due. |
| `pagerduty_legacy_destination_ambiguous` | An older delivery log identifies only the URL. [Reconcile that alert in PagerDuty](#older-alerts). Requeuing cannot recover the key. |
| `retry_exhausted` | Fix the delivery error first. An authorized alert requeue gives exhausted actions in scope another retry budget. For a failed acknowledgment, choose **Acknowledge** again after correcting the cause. |

## Older alerts

Resolve incidents that predate TokenTimer’s incident tracking directly in PagerDuty. TokenTimer cannot recover the original `dedup_key`. A log with only `metadata.urlHash` cannot identify the original routing key, even if only one integration exists today.

For `pagerduty_legacy_destination_ambiguous`, keep the original evidence. Check the old alert in PagerDuty before taking action. TokenTimer blocks ambiguous delivery to avoid sending a duplicate. Other destinations with exact delivery records can still proceed. Never assign a guessed key or destination to a historical alert.

## When to expect a retry

The delivery worker normally checks up to 100 due records every five minutes, even if the ordinary alert queue is empty. Check the Compose delivery worker or Helm CronJob if nothing moves.

Transport failures and HTTP 408, 425, 429 or 5xx responses can retry up to eight total attempts per action. The delay starts at one minute and doubles up to one hour. Other rejected responses stop that action. Restoring the original destination can resume pending deliveries on a later check.

A crash after sending can lead to another attempt with the same key. A network error alone cannot mark an alert resolved. A definite rejection followed by recovery can cancel the pending trigger.

## Why a queue row is still pending

The queue tracks every required destination and eligible recipient. If PagerDuty accepted the event, check the other webhooks and channels. [Recipient verification](../recipient-verification.md) can withhold a channel with no eligible recipients. Old or unsupported delivery records may need review. Requeuing preserves the incident key, attempt history and delivery records. The requeue count covers ordinary queue rows.

## Inspect the delivery history

For database operators, replace the workspace UUID below. This query omits the routing key.

```sql
SELECT id, workspace_id, token_id_snapshot, destination_id, state,
       trigger_accepted_at, resolve_requested_at, resolved_at,
       trigger_attempts, resolve_attempts, retry_exhausted,
       last_attempt_at, next_attempt_at, last_error
FROM pagerduty_incidents
WHERE workspace_id = '<workspace UUID>'
ORDER BY created_at DESC;
```

[Check recovery](recovery.md) · [Back to setup](../PAGERDUTY.md)
