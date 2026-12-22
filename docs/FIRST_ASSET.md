# First asset and alert check

Create a sample asset that expires tomorrow. The check passes when TokenTimer records a successful delivery for that asset and the reminder reaches your inbox.

For [guided setup](certops/setup-guide.md#first-asset-and-alert-route), open **Preferences → Setup guide → Open setup guide**. Use the manual entry option for the sample below, then [verify delivery](#4-verify-an-alert).

## Before you start

Sign in to your own dashboard with the administrator account created at first startup, or use a workspace where you can create assets and manage alert settings. Stay in that workspace for the whole test. You need an inbox you can check and an SMTP service. TokenTimer does not provide a mail server.

TokenTimer calls an asset a **token**. Use sample data. Keep passwords, API keys and certificate private keys out of the form.

## 1. Check email delivery

Ask a system administrator to [set up SMTP](CONFIGURATION_BASICS.md#smtp) and send a test email from **System Settings**. If recipient confirmation is required, the test goes to the administrator shown on the form. Confirm it arrives before continuing. This tests SMTP only, not workspace routing or the alert workers.

## 2. Choose recipients

Open **Workspace preferences** in the target workspace. If needed, use **Contacts → Add contact** for your own address. Then open **Contact groups**.

- **Private workspace** — Check the default group. Use it only if it sends email to you alone and has no other channels. If this is an empty workspace with no groups, create the first group with just your email and check that it becomes the default. Otherwise, follow the shared workspace steps.
- **Shared workspace** — Check that a default group already exists and you have permission and room to create another group. If either check fails, ask a manager for an isolated test workspace. Leave the default group and workspace settings unchanged.

For a shared workspace, choose **+ Add New Group**. Name it `Only me` and select **Email** only for your own address. Leave webhooks and other channels off. Check that the group includes `1` (one day before expiry). If needed, set **Threshold override** on this new group only. Choose **Save group**.

For either path, check the selected group’s thresholds and the workspace delivery window. Wait for the window to open. If your private default group lacks `1`, use a dedicated group as described above.

If your address needs confirmation, open **Review confirmations**, choose your entry under **Contact**, and select **Send invitation**. In the email, choose **Yes, send me these notifications**. Select **Refresh confirmation status** and check for **Verified**.

See [Contact groups](https://tokentimer.ch/docs/self-hosted/alerts/contact-groups) and [alert thresholds](https://tokentimer.ch/docs/self-hosted/alerts).

## 3. Create a sample asset

1. Open **Asset Inventory → Create New Token**.
2. Name the asset `Documentation expiry check`. Choose `General` as the category and `Other` as the type.
3. Set the expiration date to tomorrow. In **Contact groups (alerts)**, select only your test group. An empty selection uses the default group. Leave it empty only for the private default you checked above.
4. Select **Create Token**. Find the asset in the inventory and check its date. Open **Details → Alerting and alert history** to see when the reminder is due.

## 4. Verify an alert

Saving the asset does not send an email immediately. The discovery worker queues due reminders and the delivery worker sends them. Each runs about every five minutes by default. You may need to wait longer for the [delivery window](https://tokentimer.ch/docs/self-hosted/alerts/delivery#delivery-window) or a retry.

Open **Control Center → Workspace alerting**. Check **Activity** for a successful email delivery for `Documentation expiry check` and look for that reminder in your inbox. Once both checks pass, you can delete the sample.

The **Readiness** panel on the same page shows whether imports, alert channels and certificate operations work, and what to fix next. See [Capability readiness](CAPABILITY_READINESS.md).

If the message is missing, use the first matching row.

| What you see | What to check |
|---|---|
| SMTP test missing | Ask the administrator to check the recipient and SMTP settings. Change locked values in the deployment configuration. |
| Sample missing or not due in **Eligibility** | Check the workspace, date and selected group's thresholds. Use a new manual sample. Imports can skip past thresholds, and a delivered threshold does not send twice. |
| Waiting in **Queue** | Check the delivery window and time zone. Confirm that your group includes your address and has email enabled. |
| Blocked or failed delivery | Ask a manager or admin to check the failed delivery. **Queue → Requeue blocked/failed** retries other alerts too. Avoid it for a shared workspace test. Keep the request reference and check **Activity** again. |
| Sent but missing | Check spam filters, the sender address and the SMTP test. |

If the queue stops moving, check the discovery and delivery workers. In Compose, run `docker compose logs --tail 100 worker-discovery worker-delivery` in the Compose directory. In Kubernetes, check the latest Jobs for both CronJobs. Remove sensitive data before sharing logs. [More delivery checks](https://tokentimer.ch/docs/self-hosted/alerts/delivery#control-center)

## Continue

Delete the sample first. Then remove only the temporary group and contact you created, if nothing else uses them. Keep the default group.

[Import assets](https://tokentimer.ch/docs/self-hosted/tokens/import-file) · [Connect a provider](https://tokentimer.ch/docs/self-hosted/integrations) · [Monitor a website](https://tokentimer.ch/docs/self-hosted/monitoring/endpoint-monitoring)

Expiry reminders leave certificates unchanged. To renew them automatically, [set up certificate automation](certops/agent.md).
