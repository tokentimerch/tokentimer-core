# Configure Twilio WhatsApp alerts

In **System Settings → WhatsApp (Twilio)**, enter the Account SID, Auth Token and WhatsApp From Number. You can also set template SIDs for expiring and expired assets, test messages and weekly digests.

## Create the endpoint templates

Get both templates approved by Twilio. Keep the variable names exactly as shown.

### Endpoint down

```text
Hello {{recipient_name}},

TokenTimer detected that endpoint {{endpoint_name}} is DOWN.
URL: {{endpoint_url}}
Linked token: {{token_name}}
Detected at: {{detected_at}}
```

### Endpoint recovered

```text
Hello {{recipient_name}},

TokenTimer detected that endpoint {{endpoint_name}} has RECOVERED.
URL: {{endpoint_url}}
Linked token: {{token_name}}
Detected at: {{detected_at}}
```

## Set the endpoint template IDs

Set `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN` and `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED` in your Compose `.env`, Helm values or Kubernetes configuration. [Apply the changes](../CONFIGURATION_BASICS.md#restart) to the delivery worker.

## Verification checklist

- Use `Send test WhatsApp` in `System Settings` to verify base Twilio credentials and sender configuration.
- Simulate an outage on a test endpoint and confirm the delivery log shows channel `whatsapp`.
- Check both events in the delivery metadata.
  - `template_kind = endpoint_down` for outage alerts
  - `template_kind = endpoint_recovered` for recovery alerts

[WhatsApp settings](../CONFIGURATION.md#whatsapp-twilio)
