# Configure Twilio WhatsApp alerts

As a system administrator, open **System Settings → WhatsApp (Twilio)**. Enter the Account SID, Auth Token and WhatsApp From Number. For expiry alerts, set **Alert (Expires) Template SID** for dates before expiry and **Alert (Expired) Template SID** for the expiry day and later. Without the matching template, a WhatsApp-only group cannot receive that alert. Select **Save WhatsApp**. For locked fields, check the [deployment settings](../CONFIGURATION.md#whatsapp-twilio).

To check the sender alone, go to [verification](#verification-checklist). Endpoint outage and recovery messages need two additional templates.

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

For Compose, set `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN` and `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED` in `deploy/compose/.env`. For Helm, set `twilio.alertContentSidEndpointDown` and `twilio.alertContentSidEndpointRecovered` in your values file. For custom Kubernetes manifests, inject the two environment variables into the delivery worker. [Apply the changes](../CONFIGURATION_BASICS.md#restart) before testing.

## Verification checklist

- In **System Settings**, enter a phone number you control in **Test recipient**. Select **Test WhatsApp Message** and check the phone. This tests the sender, not the endpoint templates.
- Check the test endpoint's recipients before simulating an outage. Simulate an outage on that test endpoint, restore it and confirm the delivery log shows channel `whatsapp`.
- Check both events in the delivery metadata.
  - `template_kind = endpoint_down` for outage alerts
  - `template_kind = endpoint_recovered` for recovery alerts

[WhatsApp settings](../CONFIGURATION.md#whatsapp-twilio)
