# DNS provider settings

Start with the [required JSON fields](../dns-and-acme.md#dns-01-providers). For example files, see the [provider guides](https://tokentimer.ch/docs/self-hosted/certops/dns-providers#credentials).

## Zone access

- **Cloudflare** uses a scoped token. Set `zoneId` to skip lookup by name. **Hetzner** also accepts an optional `zoneId`. Use a Cloud project token from Hetzner Console. Legacy DNS Console tokens do not work.
- **Route 53** uses `ListHostedZonesByName` unless you set `hostedZoneId`. The default region is `us-east-1`. Include `sessionToken` for temporary credentials.
- **Azure DNS** uses a service principal. Assign DNS Zone Contributor on the zone. **Google Cloud DNS** uses the service account key locally. Set `managedZone` to skip lookup by `dnsName`.
- **Infomaniak** requires all three scopes in the table. The older `domain` scope alone is insufficient. Check the response's `result` even for HTTP 200.
- **RFC 2136** defaults to TCP port 53 and TSIG `hmac-sha256`. Match the key name and algorithm to your server.

## API endpoints and cleanup

- **OVHcloud** defaults to `https://eu.api.ovh.com/1.0`. For Canada or the US, use `https://ca.api.ovh.com/1.0` or `https://api.us.ovhcloud.com/1.0`. Keep the agent clock accurate. The agent signs with local time and refreshes the zone after changes.
- **Exoscale** defaults to `https://api-ch-gva-2.exoscale.com/v2`. DNS is global. An accepted operation can take time to appear in DNS.
- **PowerDNS** defaults to server `localhost`. The agent updates the TXT set and removes only the challenge value during cleanup. Use HTTPS. Loopback HTTP requires `allowInsecureLocalHttp: true`.
- **acme-dns** rotates two TXT slots. The hook reports `cleanup_not_applicable` and skips the check for a missing record.
- **Pebble** is for local tests only. The challenge server normally listens on port `8055`. Loopback HTTP requires `allowInsecureLocalHttp: true`. Restrict the policy to a test CA and keep this unauthenticated endpoint isolated.

[Configure a zone](configuration.md) · [Check propagation](troubleshooting.md)
