# Configuration basics

Use **System Settings** to set up email after you install Core with [Compose](INSTALL_COMPOSE.md) or [Helm](INSTALL_HELM.md). You need a system administrator account. A workspace role alone does not give you access.

## Where to change a setting

- If an email or Twilio field is locked, edit your Compose `.env` or Helm settings. Values in the environment take priority over settings saved in the dashboard.
- For alert times and thresholds, check the workspace settings first. A contact group can override the thresholds for its own recipients.
- For the first administrator account, use the installation settings. Removing the bootstrap password after sign-in keeps the account.

<a id="smtp"></a>

## Set up email first

1. Enter the mail server, port, sender address and sender name. Add the username and password if your server requires them.
2. Match the server's TLS settings. By default, `SMTP_REQUIRE_TLS=true` requires STARTTLS. A test server without TLS may return "Failed to send email".
3. If you edited the fields, select **Save SMTP**. Check **Test recipient**, select **Send test email** and confirm the message arrives in that inbox.
4. The test checks email delivery only. Check the contact group's recipients before you [send a reminder for a sample asset](FIRST_ASSET.md). Confirm the reminder in Activity and in the inbox.

For a test server without encryption on a trusted network only, turn off **Require STARTTLS upgrade** and **Force SSL/TLS (SMTPS)**. The equivalent settings are `SMTP_REQUIRE_TLS=false` and `SMTP_SECURE=false`.

[SMTP environment variables](CONFIGURATION.md#email-and-delivery) · [Invite a user](AUTHENTICATION.md#adding-users-invitation-flow) · [WhatsApp setup](configuration/whatsapp.md) · [PagerDuty setup](PAGERDUTY.md)

<a id="restart"></a>

## Apply environment changes

For Compose, recreate the affected containers. A restart alone keeps the old environment. For released images, run this from the same Compose directory with the same `TT_IMAGE_TAG`. Include any extra override files you used at installation.

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
```

For Helm, update your values or Secret and [run the upgrade command](UPGRADE.md#kubernetes) with the installed chart version. If you changed an external Secret or ConfigMap, roll out the affected Deployments. Check that the next worker Jobs use the new values.

## Preserve recovery keys

Back up `SESSION_SECRET`, the SSO keyring and both CertOps keys with the matching database and version. `SESSION_SECRET` protects sessions and helps encrypt saved settings. Keep the same keys during upgrades and restores.

[Backup and restore](BACKUP_RESTORE.md) · [All settings](CONFIGURATION.md)
