# First asset and alert check

Use a sample asset that expires tomorrow. You should receive an email and see the delivery in TokenTimer. For a guided setup, open **Preferences → Setup guide → Open setup guide**.

## Before you start

Sign in to your own dashboard and choose a workspace. Stay in that workspace for the whole test. Use an inbox you can check.

TokenTimer calls an asset a **token**. Use sample data. Keep passwords, API keys and certificate private keys out of the form.

## 1. Check email delivery

Ask a system administrator to [set up SMTP](CONFIGURATION_BASICS.md#smtp) and send a test email. If recipient confirmation is required, the test goes to the administrator shown on the form. Check that inbox before continuing.

## 2. Choose recipients

In the workspace alert settings, choose who should get the reminder.

1. Add your email address as a contact. If confirmation is required, accept the invitation and refresh the contact list.
2. Add the contact to a [contact group](https://tokentimer.ch/docs/self-hosted/alerts/contact-groups) with email enabled. Use the workspace default group or make this group the default.
3. Include `1` in the [alert thresholds](https://tokentimer.ch/docs/self-hosted/alerts). This means one day before expiry. Check for a group override and make sure the delivery window includes the time of your test. Save the settings.

## 3. Create a sample asset

1. Open **Asset Inventory → Create New Token**.
2. Name the asset `Documentation expiry check`. Choose `General` as the category and `Other` as the type.
3. Set the expiration date to tomorrow. Leave **Contact groups (alerts)** empty to use the workspace default.
4. Select **Create Token**. Find the asset in the inventory and check its date. Open **Details → Alerting and alert history** to see when the reminder is due.

## 4. Verify an alert

The workers normally check for due alerts and send queued messages about every five minutes. You may need to wait longer for the [delivery window](https://tokentimer.ch/docs/self-hosted/alerts/delivery#delivery-window) or a retry.

Open **Control Center → Workspace alerting**. Check **Activity** for a successful delivery and look for the message in your inbox. Once both checks pass, you can delete the sample.

If the message is missing, use the first matching row.

| What you see | What to check |
|---|---|
| No alert in **Eligibility** | Check the workspace, date and effective threshold. Use a new manual sample. Imports can skip past thresholds, and a delivered threshold does not send twice. |
| Waiting in **Queue** | Check the delivery window and time zone. Confirm that your group includes your address and has email enabled. |
| Failed delivery | Fix the error, then ask a manager or admin to choose **Queue → Requeue blocked/failed**. Keep the request reference for support. |
| Sent but missing | Check spam filters, the sender address and the SMTP test. |

If the queue stops moving, check the discovery and delivery workers. In Compose, run `docker compose logs --tail 100 worker-discovery worker-delivery` in the Compose directory. In Kubernetes, check the latest Jobs for both CronJobs. Remove sensitive data before sharing logs. [More delivery checks](https://tokentimer.ch/docs/self-hosted/alerts/delivery#control-center)

## Continue

[Import assets](https://tokentimer.ch/docs/self-hosted/tokens/import-file) · [Connect a provider](https://tokentimer.ch/docs/self-hosted/integrations) · [Monitor a website](https://tokentimer.ch/docs/self-hosted/monitoring/endpoint-monitoring)

Expiry reminders leave certificates unchanged. To renew them automatically, [set up certificate automation](certops/agent.md).
