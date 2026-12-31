# Send expiration alerts to PagerDuty

<a id="pagerduty-expiration-incidents"></a>

Use a PagerDuty Events API v2 integration for the service that should receive the alert. You need its routing key and [workspace owner or Manager access](authentication/roles.md) to edit alerts. You don't need a PagerDuty REST token or an extra worker.

Already configured? [Trace a missing event](pagerduty/delivery.md), [check why an alert stays open](pagerduty/recovery.md) or [check upgrade requirements](#migration-92-and-preview-version-compatibility).

## Set up and test delivery

**Test sends a real trigger.** Use a test service to avoid paging the on-call team.

1. In the intended workspace, open **Workspace preferences → Webhooks → Add webhook**. Give the webhook a name and select **PagerDuty**.
2. Enter `https://events.pagerduty.com/v2/enqueue` and the service's 32-character alphanumeric routing key. Keep the key private.
3. Select **Test**. Check that the event reached the intended service in PagerDuty. Close the test alert there.
4. Choose **Save webhook**. In the contact group for your asset, select the saved webhook. Check the group's thresholds and the workspace delivery window.
5. When an asset reaches a threshold, open **Alerting and alert history** on that asset. Check that PagerDuty accepted the trigger, then check the alert in PagerDuty.

A test checks the webhook only. To check group routing, use a [sample asset](FIRST_ASSET.md) with the test group assigned. Check the group's other recipients and webhooks first. If PagerDuty accepted the event but the expected service shows no alert, check [Event Orchestration](pagerduty/recovery.md#event-orchestration) before retrying.

## Trigger, acknowledge and recover

TokenTimer sends one trigger per destination while the asset remains at risk. Later thresholds reuse the same alert. A workspace manager or administrator can act from the asset's alert history.

- **Acknowledge** tells responders someone is handling the alert.
- **Resolve** requires a reason and confirmation. It stops reminders for that PagerDuty alert until the expiration changes. The asset's date stays the same.

![PagerDuty actions in asset alert history](assets/pagerduty-incident-actions.png)

TokenTimer audits and queues both actions. A pending or failed request does not confirm delivery. The local states `open` and `resolved` mean PagerDuty accepted the corresponding event. Check PagerDuty for the current incident status, especially if it groups several alerts together.

## What counts as recovery

TokenTimer can resolve the alert automatically after a verified renewal beyond the alert window or confirmed certificate retirement. [Check the recovery rules](pagerduty/recovery.md) if the alert stays open.

## Groups, destinations and configuration changes

Before changing a routing key or removing a webhook, [check which alerts still need the original destination](pagerduty/recovery.md#destinations).

## Retries and operations

[Check a missing trigger, failed action or uncertain delivery](pagerduty/delivery.md). Keep the original incident and delivery history until you know what PagerDuty received.

## PagerDuty Event Orchestration

If you use routing rules, [send all three actions to the same service](pagerduty/recovery.md#event-orchestration).

<a id="edition-compatibility"></a>

## Migration 92 and preview-version compatibility

Before upgrading, [check the migration history](pagerduty/recover-preview-migration-79-or-81.md#check-the-migration-history) in each database. The application version alone cannot identify a preview database. If `pagerduty_incident_lifecycle` occupies version `79` or `81`, [recover the PagerDuty preview database](pagerduty/recover-preview-migration-79-or-81.md) before running normal migrations.

For a standard update, follow [Upgrade Core](UPGRADE.md). Finish all API migrations before starting upgraded workers. Migrations 92 through 95 add incident tracking, resolution reasons and audited actions, then remove the preview REST lookup credential storage. Existing episodes retain their correlation keys.
