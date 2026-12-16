# First asset and alert check

Create a sample asset that expires tomorrow. The check passes when TokenTimer records a successful delivery for that asset and the reminder reaches your inbox.

For [guided setup](certops/setup-guide.md#first-asset-and-alert-route), open **Preferences → Setup guide → Open setup guide**. Use the manual entry option for the sample below, then [verify delivery](#4-verify-an-alert).

## Before you start

Sign in to your own dashboard with the administrator account created at first startup, or use a workspace where you can create assets and manage alert settings. Stay in that workspace for the whole test. You need an inbox you can check and an SMTP service. TokenTimer does not provide a mail server.

TokenTimer calls an asset a **token**. Use sample data. Keep passwords, API keys and certificate private keys out of the form.

## 1. Check email delivery

Ask a system administrator to [set up SMTP](CONFIGURATION_BASICS.md#smtp) and send a test email from **System Settings**. If recipient confirmation is required, the test goes to the administrator shown on the form. Confirm it arrives before continuing. This tests SMTP only, not workspace routing or the alert workers.

## 2. Choose recipients

In the workspace alert settings, check who will receive the reminder. The sample uses the default group, so other members may receive it too.

1. Add your email address as a contact. If recipient confirmation is enforced and the address is not verified, open **Review confirmations**, choose your entry under **Contact**, and select **Send invitation**. Open the email and select **Yes, send me these notifications**. Back in the dashboard, select **Refresh confirmation status** and check for **Verified** before testing delivery.
2. Add the contact to a [contact group](https://tokentimer.ch/docs/self-hosted/alerts/contact-groups) with email enabled. Use the workspace default group or make this group the default.
3. Check the [alert thresholds](https://tokentimer.ch/docs/self-hosted/alerts). Include `1` (one day before expiry) in the workspace list or, if the default group overrides it, in the group's list. Check that the delivery window includes the time of your test. Save the settings.

## 3. Create a sample asset

1. Open **Asset Inventory → Create New Token**.
2. Name the asset `Documentation expiry check`. Choose `General` as the category and `Other` as the type.
3. Set the expiration date to tomorrow. Leave **Contact groups (alerts)** empty to use the workspace default.
4. Select **Create Token**. Find the asset in the inventory and check its date. Open **Details → Alerting and alert history** to see when the reminder is due.

## 4. Verify an alert

Saving the asset does not send an email immediately. The discovery worker queues due reminders and the delivery worker sends them. Each runs about every five minutes by default. You may need to wait longer for the [delivery window](https://tokentimer.ch/docs/self-hosted/alerts/delivery#delivery-window) or a retry.

Open **Control Center → Workspace alerting**. Check **Activity** for a successful email delivery for `Documentation expiry check` and look for that reminder in your inbox. Once both checks pass, you can delete the sample.

If the message is missing, use the first matching row.

| What you see | What to check |
|---|---|
| SMTP test missing | Ask the administrator to check the recipient and SMTP settings. Change locked values in the deployment configuration. |
| Sample missing or not due in **Eligibility** | Check the workspace, date and default group's thresholds. Use a new manual sample. Imports can skip past thresholds, and a delivered threshold does not send twice. |
| Waiting in **Queue** | Check the delivery window and time zone. Confirm that your group includes your address and has email enabled. |
| Blocked or failed delivery | Fix the error, then ask a manager or admin to review the workspace queue before choosing **Queue → Requeue blocked/failed**. This can retry other alerts too. Keep the request reference and check **Activity** again. |
| Sent but missing | Check spam filters, the sender address and the SMTP test. |

If the queue stops moving, check the discovery and delivery workers. In Compose, run `docker compose logs --tail 100 worker-discovery worker-delivery` in the Compose directory. In Kubernetes, check the latest Jobs for both CronJobs. Remove sensitive data before sharing logs. [More delivery checks](https://tokentimer.ch/docs/self-hosted/alerts/delivery#control-center)

## Continue

[Import assets](https://tokentimer.ch/docs/self-hosted/tokens/import-file) · [Connect a provider](https://tokentimer.ch/docs/self-hosted/integrations) · [Monitor a website](https://tokentimer.ch/docs/self-hosted/monitoring/endpoint-monitoring)

Expiry reminders leave certificates unchanged. To renew them automatically, [set up certificate automation](certops/agent.md).
