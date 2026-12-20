# Why a PagerDuty alert stays open

## Check the expiration

The new date must be later than the original expiration and outside the alert window. TokenTimer uses the wider of the original window and the current contact groups' thresholds. Reducing a threshold or removing a group cannot close an alert.

For a 30-day window, moving tomorrow's expiration to next week leaves the alert open. Moving it six months ahead can resolve it once TokenTimer verifies the date.

| Asset | What confirms recovery |
|---|---|
| Manually managed | An authorized change to the expiration date |
| Imported from a provider | A newer observation from the provider with a known expiration. The fallback `2099-12-31` does not count. |
| Managed certificate | The current inventory matches the new certificate facts. |
| Monitored TLS endpoint | The observed expiration and fingerprint match. |

If a manual edit returns `409 VERIFIED_CERTIFICATE_EXPIRY_REQUIRED`, refresh the source that owns the date. Removing a monitor, deleting an asset or turning off alerts does not prove renewal. A deleted asset can show `asset_unavailable`. Deleting the workspace removes its incident history.

A changed date starts a new notification cycle. TokenTimer revokes pending queue claims and archives previous threshold keys under `:previous_expiration:` without deleting delivery history. If the new date is still within the window, the existing PagerDuty alert stays open. An expired asset remains at risk even without negative thresholds. Once recovery starts, a later risk uses a new `dedup_key` so a late resolve cannot close the replacement. A temporary date change between checks can go unnoticed.

## Certificate retirement

Both the asset and the linked certificate inventory must confirm revocation or decommissioning. Look for `certificate_revoked` or `certificate_decommissioned` in delivery history. Pending or failed actions leave the alert open. Check the live service separately to see which certificate it still serves.

## Destinations

A destination is the combination of endpoint and routing key in a workspace. Multiple groups that select the same destination share an alert and use the widest applicable threshold. Different keys get separate alerts. TokenTimer retries failed destinations independently.

- Renaming a webhook updates group references. Remove unavailable selections from older groups.
- Removing a selection stops unattempted triggers. Recovery still uses the destination that accepted the original trigger, even if its group is gone.
- If the key or URL changes, look for `original_destination_unavailable`. Restore the original integration only if it is still valid and safe to use. Otherwise reconcile the alert in PagerDuty. A replacement key cannot close it.

For older assets without a workspace, the owner must own exactly one workspace or, if they own none, have exactly one administrator or manager membership. Delivery fails if the workspace is ambiguous or missing.

## Event Orchestration

Route `trigger`, `acknowledge` and `resolve` to the same service. Preserve `event_action` and `dedup_key`. Rules based on trigger details can miss a resolve, which explains the closure instead of repeating the trigger fields. Check for suppression and routing changes if PagerDuty accepted an event without updating the expected alert.

These fields identify the matching resolve event. Keep the routing key out of logs and support requests.

```json
{
  "routing_key": "<the original integration routing key>",
  "event_action": "resolve",
  "dedup_key": "<the original episode key>"
}
```

The resolve reason appears in the event and local history. TokenTimer does not post PagerDuty Notes or read the remote incident state.

[PagerDuty event format](https://docs.pagerduty.com/developer/send-alert-event) · [Routing and deduplication](https://docs.pagerduty.com/ai-automation/aiops/event-orchestration) · [Back to setup](../PAGERDUTY.md)
