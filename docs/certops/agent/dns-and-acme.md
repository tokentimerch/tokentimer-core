# Issue a certificate with DNS and ACME

<a id="dns-and-acme-configuration"></a>

The bundled agent uses **DNS-01**. It proves domain control by publishing a TXT record and supports wildcard certificates. Configure the provider, zone, CA endpoint, and local command profile before requesting issuance. The agent does not pass `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE` to the ACME client or DNS hook. Configure private CA trust for those programs separately.

For **HTTP-01**, use an external ACME client or cert-manager and connect its public certificate results through the executor/controller workflow. The native agent does not switch to HTTP-01 by changing its command profile. See [challenge selection and the HTTP-01 webroot example](https://tokentimer.ch/docs/self-hosted/certops/acme-challenges).

The bundled executor also has no native TLS-ALPN-01 solver. Native DNS-01,
external HTTP-01 and controller HTTP-01 qualification use separate execution
reports; success in one does not qualify another challenge method.

## Request your first certificate

Follow the [self-hosted Cloudflare walkthrough](https://tokentimer.ch/docs/self-hosted/runbooks/certops-cloudflare-worked-example) or the [Cloud walkthrough](https://tokentimer.ch/docs/cloud/runbooks/certops-cloudflare-worked-example) for installation, credentials, `config.json` and the job payload. See [ACME client troubleshooting](dns/troubleshooting.md#check-the-acme-client) for certbot registration and chain paths.

## DNS-01 providers

[Protect the credentials file](dns/configuration.md#protect-the-credentials-file) · [Match a zone to a provider](dns/configuration.md#match-a-zone-to-a-provider) · [Provider settings and required fields](dns/providers.md#zone-access) · [DNS propagation and errors](dns/troubleshooting.md)

## Check an ACME directory

[Check the directory from the API](dns/configuration.md#check-the-directory-from-the-api).

## Windows ACME store-only issuance

[Check Windows Store prerequisites and job fields](dns/configuration.md#windows-certificate-store).

## Transferable Windows keys

Store enrollment creates non-exportable keys. A certificate that must also be
deployed to a device outside Windows needs a key that can leave the store. This
option is off by default and applies to one agent and one exact DNS name at a time.

- On the API and `worker-certops`, add the workspace, agent and hostname to
  `CERTOPS_TRANSFERABLE_KEY_BINDINGS` (Helm: `config.certopsTransferableKeyBindings`).
- On the agent, list the name in `execution.transferableKeyHosts` and declare an
  acme.sh command profile named `acme-windows-transferable`. Restart the agent.
- Issue a new RSA certificate with that profile. An existing certificate cannot
  switch between protected and transferable keys at renewal.

**Caveat:** an administrator of this Windows host can export this key. Use it only
when the destination requires the key. TokenTimer never receives it.

## ACME gateway in front of AD CS

Linux hosts, and Windows hosts that are not domain-joined, do not enroll from AD CS over DCOM. The native path is a domain-joined Windows agent that can reach the CA. Put AD CS enrollment on that agent, or keep an ACME gateway in front of AD CS for the other hosts.

For the gateway path, use a gateway your CA already trusts and point the agent at it with the DNS-01 path above. TokenTimer still does not store CA credentials. The gateway is yours. This product does not ship one, and configuring the gateway does not enable AD CS enrollment.

See [Microsoft AD CS](adcs.md) for the native Windows path. The agent contacts a CA only when a local enrollment rule names that CA and template.

## Related

[Agent overview](../agent.md) · [Configuration](configuration.md) · [Microsoft AD CS](adcs.md) · [Operations](operations.md)
