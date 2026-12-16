# Configure the agent for DNS-01

## Protect the credentials file

Use a separate JSON file for each provider. Replace `<file>` below with the path of the empty credentials file, including quotes if needed. Verify permissions before adding the [provider fields](../dns-and-acme.md#dns-01-providers). Keep secrets out of `config.json`, job payloads and command arguments.

- **Linux:** After installation, create the directory with `sudo install -d -m 0755 /etc/tokentimer-agent` if needed. Create the empty file there. Run `sudo chown tokentimer-agent:tokentimer-agent <file>` and `sudo chmod 0600 <file>`. The agent rejects files that other users or groups can read.
- **Windows:** Use an authorized account to create the empty file in the protected state directory. In elevated PowerShell, run `icacls <file> /inheritance:r /grant:r 'SYSTEM:(F)' '*S-1-5-32-544:(F)'`. Verify that only SYSTEM and Administrators have access. Stop if other explicit grants remain. Save as [UTF-8 without a byte order mark](../windows/setup.md#prepare-configjson).

## Match a zone to a provider

Merge these entries into your [existing configuration](../configuration.md). Use absolute paths. For a single provider, keep only that entry. With multiple providers, map each zone to its provider.

```json
{
  "dnsProviders": {
    "cloudflare": { "credentialsFile": "/etc/tokentimer-agent/cloudflare.json" },
    "rfc2136": { "credentialsFile": "/etc/tokentimer-agent/rfc2136.json" },
    "zoneProviderMap": {
      "example.com": "cloudflare",
      "internal.example.net": "rfc2136"
    }
  }
}
```

The longest matching zone wins at a DNS label boundary. Without a map entry, a single provider can use DNS nameserver records and the provider's zone list to find the zone. A challenge hostname can belong to a larger zone.

Check these settings before restarting the agent.

- Set `policy.allowedDnsProviders`, `policy.allowedDnsZones` and `policy.allowedCaEndpoints` to the provider IDs, zones and directory URLs you use.
- Include the target in `declaredTargetSelectors`. The agent checks this list, not the separate `policy.allowedTargetSelectors` field that the setup guide may generate. Declare the ACME profile in `declaredCommandProfileNames` and allow it in `policy.allowedCommands`.
- On Linux the guide uses `/usr/bin/certbot`. For file delivery, allow both the certificate and key directories. Use a file path for `certPath`.
- For a private CA, [configure trust](../../windows-maintenance.md#keep-private-ca-trust-paths-separate) for the API, ACME client and DNS hook separately. The agent does not forward `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to the client or hook.

## Check the directory from the API

As a workspace manager or administrator with CertOps enabled, use an existing ACME issuer or create one with `POST /api/v1/workspaces/{id}/certops/issuers` and `{"kind":"acme","name":"Internal CA"}`. Copy `issuer.id`.

Replace `{id}` with the workspace ID and `{issuerId}` with `issuer.id`. Send `POST /api/v1/workspaces/{id}/certops/issuers/{issuerId}/validate` with the final HTTPS directory URL in the JSON string field `caEndpoint`. The API reports revocation support and external account binding requirements. It saves no URL or credentials. For a private CA, check [outbound access](../../../CONFIGURATION.md#integration-base-urls).

## Windows Certificate Store

Use Node.js 22 or 24 and agent 0.21.0 or later with `windows-store-only-acme-v1` and `evidence-claim-binding-v1`. Install the approved intermediate in `LocalMachine\CA` and root in `LocalMachine\Root`. An intermediate included only in the PEM can cause `CERT_E_CHAINING` (`0x800b010a`) during `certreq -accept`.

Install Git Bash and acme.sh separately and set both paths in the command profile. With acme.sh 3.1.2, avoid spaces in the state path. The generic agent uses `C:\ProgramData\TokenTimerAgent\state`. If you use a Windows build of Certbot, you maintain it yourself.

For a manual job, match `acmeKind` to `commandRef`. The default client is Certbot. Supply `sans`, `caEndpoint`, `dnsZone` and `dnsProvider`. The Store target is `{"type":"windows-cert-store","reference":"<dns name>","store":"My"}`. Updating IIS consumers also requires IIS capabilities and an HTTPS binding.

[Return to issuance](../dns-and-acme.md)
