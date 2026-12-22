# DNS provider settings

[Protect the credentials file](configuration.md#protect-the-credentials-file) before adding provider secrets.

## Zone access

Supported provider ids (exact-match against `policy.allowedDnsProviders`):
`cloudflare`, `route53`, `azure-dns`, `google-cloud-dns`, `rfc2136`,
`acme-dns`. Additional provider ids: `ovhcloud`, `hetzner`, `infomaniak`,
`exoscale`, `powerdns`.

Test-only provider id: `pebble-challtestsrv`, Let's Encrypt's own
companion DNS mock for the Pebble ACME test server (no authentication;
never appropriate for a production `caEndpoint`). Use it only in a
workspace policy scoped to a test CA, to validate the DNS-01 path locally
without any real DNS zone.

## API endpoints and cleanup

| Provider | Credentials file fields |
|----------|-------------------------|
| `cloudflare` | `apiToken` (scoped token, Zone.DNS:Edit); optional `zoneId` (looked up by zone name when absent) |
| `route53` | `accessKeyId`, `secretAccessKey`; optional `sessionToken`, `hostedZoneId` (else `ListHostedZonesByName`), `region` (default `us-east-1`) |
| `azure-dns` | `tenantId`, `clientId`, `clientSecret`, `subscriptionId`, `resourceGroup` (client-credentials flow, DNS Zone Contributor role) |
| `google-cloud-dns` | `client_email`, `private_key`, `project_id` (standard SA JSON fields); optional `managedZone` (else looked up by `dnsName`). The SA key is a DNS credential: it signs the OAuth JWT locally and never leaves the host |
| `rfc2136` | `server`, `keyName`, `keySecretBase64`; optional `port` (default 53), `keyAlgorithm` (default `hmac-sha256`) |
| `acme-dns` | `baseUrl`, `username`, `password`, `subdomain` (from `/register`). Cleanup is a documented no-op: acme-dns rotates its two TXT slots automatically. The provider declares `capabilities.cleanupVerifiable: false`, so the hook skips the generic wait-for-TXT-absence poll after cleanup and reports evidence `status: "cleanup_not_applicable"` instead of failing/timing out |
| `ovhcloud` | `applicationKey`, `applicationSecret`, `consumerKey`; optional `endpoint` (default `https://eu.api.ovh.com/1.0`; other regions `https://ca.api.ovh.com/1.0`, `https://api.us.ovhcloud.com/1.0`). Requests are OVH-signed (`$1$` + SHA1) with the LOCAL unix time as `X-Ovh-Timestamp` (no `/auth/time` skew correction); a `POST /domain/zone/<zone>/refresh` follows every mutation so the change actually serves |
| `hetzner` | `apiToken`, **Hetzner Console / Cloud project API token** (`Authorization: Bearer`), not a legacy DNS Console token. Optional `zoneId` (looked up by zone name when absent). Uses `https://api.hetzner.cloud/v1` rrset `add_records` / `remove_records` actions (value-specific; concurrent challenges do not clobber each other). Legacy `dns.hetzner.com` Auth-API-Token credentials are not supported |
| `infomaniak` | `apiToken` (Bearer; v2 API requires `domain:read`, `dns:read`, and `dns:write` scopes together, not the older single `domain` scope). Every response is wrapped in a `{ result: "success"\|"error", data }` envelope; a non-`success` result is treated as failure even on HTTP 200 |
| `exoscale` | `apiKey`, `apiSecret`; optional `apiEndpoint` (default `https://api-ch-gva-2.exoscale.com/v2`; DNS is global, any zone endpoint works). Requests are EXO2-HMAC-SHA256 signed. Mutations are async on Exoscale's side: the accepted operation response is treated as success; the hook's propagation wait covers the apply window |
| `powerdns` | `apiUrl` (must be `https:`, e.g. `https://pdns.example:8081`; a loopback `http://127.0.0.1:8081` endpoint requires an explicit `allowInsecureLocalHttp: true`), `apiKey` (X-API-Key header); optional `serverId` (default `localhost`). Zone and record names carry a trailing dot and TXT content is double-quoted, per PowerDNS API rules. Present merges with existing TXT values at the name and `REPLACE`s the union (parallel challenges never clobber each other); cleanup `REPLACE`s the remainder or sends `changetype: DELETE` when none remain |
| `pebble-challtestsrv` | `baseUrl` (challtestsrv's management interface, default port `8055`; a loopback `http://127.0.0.1:8055` endpoint requires `allowInsecureLocalHttp: true`). No API key: challtestsrv has no authentication by design ("TEST USAGE ONLY"). `POST {baseUrl}/set-txt` / `POST {baseUrl}/clear-txt` with `{ host: "<name>.", value }`. Declares `capabilities.cleanupVerifiable: true` (unlike `acme-dns`, `/clear-txt` genuinely deletes the record) |

`src/dns` implements native TXT-record solvers so DNS-01 challenges no
longer require the ACME tool's own DNS plugins. certbot/acme.sh still drive
the ACME conversation; the ACME adapter always wires them to the
`certops-dns-hook` executable (`packages/agent/bin/certops-dns-hook.js`)
and, for acme.sh, the shipped `dns_certops.sh` dnsapi wrapper. The hook
resolves the managed zone (longest `zoneProviderMap` match, else DNS NS
walk refined by the provider zone list when available), presents/cleans
the TXT value under a cross-process file lock, then polls authoritative
nameservers (and optional configured recursive resolvers) until the value
is visible, or gone on cleanup, before returning success to the ACME
tool. Zero npm dependencies: HTTP providers use global `fetch`, Route 53
SigV4, the GCP JWT, the OVH request signature, and the Exoscale
EXO2-HMAC-SHA256 signature are computed with `node:crypto`, and RFC 2136
speaks the DNS wire format over `node:net` with a TSIG HMAC (RFC 8945,
`hmac-sha1/224/256/384/512`).

[Configure a zone](configuration.md) · [Check propagation](troubleshooting.md)
