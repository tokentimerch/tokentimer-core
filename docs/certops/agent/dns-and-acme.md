# Issue a certificate with DNS and ACME

<a id="dns-and-acme-configuration"></a>

The agent proves you control a domain by adding a temporary DNS TXT record. This method, DNS-01, works for wildcard certificates and hosts without a public web server.

## Request your first certificate

Use a test host and a zone you manage. Enable CertOps, then install the agent on [Linux](install-linux.md) or [Windows](install-windows.md). Check its heartbeat and [run a signed test](../agent.md#test-a-signed-job). Install a [supported ACME client](operations/compatibility.md#supported-platform--tool-version-matrix) on the host. For Windows Store issuance, [check the client and CA chain](dns/configuration.md#windows-certificate-store) before requesting a certificate.

1. Open **Preferences → Setup guide**. Choose your certificate task and select the registered agent. Start with the Let's Encrypt staging directory. Staging certificates are for testing only.
2. Choose a [DNS provider](#dns-01-providers) and enter the zone and certificate names. [Protect its credentials file](dns/configuration.md#protect-the-credentials-file) on the agent host before saving any secrets. For other providers, use an [external executor](https://tokentimer.ch/docs/self-hosted/certops/executor-api#typical-workflow).
3. Review or edit the [agent settings](dns/configuration.md). Keep the existing identity, keys and other settings. Check the ACME client path and destination. Restart the agent.
4. When ready for a real DNS change on the test host, set `execution.dryRun` to `false` with `execution.enabled` set to `true`. Restart the agent and request the certificate. Approve the job if required.
5. In **Jobs**, check the result. Verify the certificate names, issuer and expiration at the destination. If you updated a service, [check the certificate it serves](../verify-live-service.md). If validation failed, [check the DNS hook result](dns/troubleshooting.md#read-the-dns-hook-result) before retrying.

For production, change the directory in both the request and the local policy. Restart the agent after configuration changes and confirm a fresh heartbeat. Review the destination again before issuing. For HTTP-01, use an [external client or controller](https://tokentimer.ch/docs/self-hosted/certops/acme-challenges). Changing the command profile does not add an HTTP-01 or TLS-ALPN-01 solver to the agent.

## DNS-01 providers

Use the exact provider ID from this table in `policy.allowedDnsProviders` and `dnsProviders`. Store credentials in a separate [protected JSON file](dns/configuration.md#protect-the-credentials-file) on the host. Limit access to the required zones.

| Provider | Credentials file fields |
|----------|-------------------------|
| `cloudflare` | `apiToken` with Zone.DNS:Edit. Optional `zoneId`. |
| `route53` | `accessKeyId`, `secretAccessKey`. Optional `sessionToken`, `hostedZoneId` and `region`. |
| `azure-dns` | `tenantId`, `clientId`, `clientSecret`, `subscriptionId`, `resourceGroup`. |
| `google-cloud-dns` | `client_email`, `private_key`, `project_id`. Optional `managedZone`. |
| `rfc2136` | `server`, `keyName`, `keySecretBase64`. Optional `port` and `keyAlgorithm`. |
| `acme-dns` | `baseUrl`, `username`, `password`, `subdomain` from registration. |
| `ovhcloud` | `applicationKey`, `applicationSecret`, `consumerKey`. Optional `endpoint`. |
| `hetzner` | `apiToken` from a Hetzner Cloud project. Optional `zoneId`. |
| `infomaniak` | `apiToken` with `domain:read`, `dns:read` and `dns:write`. |
| `exoscale` | `apiKey`, `apiSecret`. Optional `apiEndpoint`. |
| `powerdns` | `apiUrl` (HTTPS), `apiKey`. Optional `serverId`. |
| `pebble-challtestsrv` | `baseUrl`. Local tests only. This server has no authentication. |

<a id="related"></a>

[Provider settings](dns/providers.md) · [DNS propagation and errors](dns/troubleshooting.md) · [Cloudflare walkthrough](https://tokentimer.ch/docs/self-hosted/runbooks/certops-cloudflare-worked-example)

## Check an ACME directory

[Check the directory from the API](dns/configuration.md#check-the-directory-from-the-api) to see whether the CA requires external account binding or advertises revocation. The agent still needs its own network access and trust settings.

## Windows ACME store-only issuance

Choose **Windows Certificate Store only** to issue without IIS. [Check the CA chain and client first](dns/configuration.md#windows-certificate-store). Compare the issued certificate's fingerprint with the one in `LocalMachine\My` and confirm it has a private key. This does not update a binding or reload a service. Enable automatic renewal separately.

## ACME gateway in front of AD CS

For [native Microsoft AD CS enrollment](adcs.md), use a Windows server joined to the domain. Other hosts can use an ACME gateway that your organization runs and trusts. Set its directory as the ACME endpoint. TokenTimer does not ship the gateway.
