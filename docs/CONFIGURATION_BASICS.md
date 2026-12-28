# Configuration basics

Use **System Settings** to set up email after you install Core with [Compose](INSTALL_COMPOSE.md) or [Helm](INSTALL_HELM.md). You need a system administrator account. A workspace role alone does not give you access.

## Where to change a setting

- If an email or Twilio field is locked, edit your Compose `.env` or Helm settings. Values in the environment take priority over settings saved in the dashboard.
- Workspace delivery windows and thresholds override deployment defaults. A contact group can override the thresholds for its own recipients.
- For the first administrator account, use the installation settings. Removing the bootstrap password after sign-in keeps the account.

<a id="smtp"></a>

## Set up email first

1. Enter the mail server (`SMTP_HOST`), port (`SMTP_PORT`), sender address (`FROM_EMAIL`) and sender name (`FROM_EMAIL_NAME`). Add `SMTP_USER` and `SMTP_PASS` if your server requires authentication.
2. Match `SMTP_SECURE` and the TLS requirements to the server, not just the port. By default, `SMTP_REQUIRE_TLS=true` requires STARTTLS. A test server without TLS may return "Failed to send email".
3. If you edited the fields, select **Save SMTP**. Check **Test recipient**, select **Send test email** and confirm the message arrives in that inbox.
4. The test checks email delivery only. Check the contact group's recipients before you [send a reminder for a sample asset](FIRST_ASSET.md). Confirm the reminder in Activity and in the inbox.

For a test server without encryption on a trusted network only, turn off **Require STARTTLS upgrade** and **Force SSL/TLS (SMTPS)**. The equivalent settings are `SMTP_REQUIRE_TLS=false` and `SMTP_SECURE=false`.

[SMTP environment variables](CONFIGURATION.md#email-and-delivery) · [Invite a user](AUTHENTICATION.md#adding-users-invitation-flow) · [WhatsApp setup](configuration/whatsapp.md) · [PagerDuty setup](PAGERDUTY.md)

<a id="unreachable-group"></a>

## When a contact group cannot alert anybody

If none of an asset's contact groups can receive an alert, the workspace's default group receives it instead. This happens when these groups have:

- no contact or webhook that can receive alerts
- only WhatsApp contacts, and the sender or the [required template](configuration/whatsapp.md) is missing
- only contacts who have not confirmed or who declined alerts, with [recipient verification](recipient-verification.md) enforced
- only email contacts, and email alerts are off for the workspace

An alert goes to the default group once, at the default group's own thresholds. After you repair the group, it receives the next threshold. Except when you turned email alerts off, a notification names the group until you repair it. A mail server or webhook that fails for a while does not change the group: TokenTimer retries as usual. The weekly digest covers these assets if the default group receives it.

If the default group cannot help, **Control center → Eligibility** shows **Blocked** at the threshold. If email alerts being off is the only cause, it shows **Suppressed**. Add a usable recipient to an assigned group or the default. Agents require email or a webhook. An undelivered blocked expiry alert can move to the default automatically once. For other blocked alerts, use **Queue → Requeue blocked/failed**.

Before you remove a contact or webhook, the dashboard shows which groups would no longer reach anybody and how many assets, agents and certificate distributions depend on them.

An empty group keeps its assignments until you delete the group. To repair it, open **Workspace preferences → Contact groups**, select the group marked **no recipients**, and add a contact or webhook. If the empty group is the default, repair it or choose a working default.

<a id="restart"></a>

## Apply environment changes

After changing Compose `.env`, recreate the affected API and worker containers. `docker compose restart` keeps the old environment. Repeat the installation command with `up -d`, keeping the same files, override order and image selection. For released images, use `--no-build` from the same Compose directory with the same `TT_IMAGE_TAG`. For the standard two-file installation:

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

For Helm, update your values or Secret and run [`helm upgrade`](UPGRADE.md#kubernetes) with the same pinned chart version. Changing an external Secret or ConfigMap alone does not restart pods. [Restart the affected Deployments](../deploy/helm/README.md#rotate-an-existing-secret) and check that the next worker Jobs use the new values.

## Preserve recovery keys

Back up `SESSION_SECRET`, the SSO keyring and the CertOps signing and registration wrapping keys with the matching database and version. `SESSION_SECRET` protects sessions and derives the key that encrypts saved settings. Do not generate replacement keys during an ordinary upgrade or restore.

[Backup and restore](BACKUP_RESTORE.md) · [All settings](CONFIGURATION.md)
