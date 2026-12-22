# Agent trust and revocation settings

## Trust-store commands

Trust-anchor distribution (`trust-anchor-deploy-v1`) resolves its platform-native
update command through this same `allowedCommands` map, under dedicated
profile names that no other job family uses:

| Profile name | Platform | Typical `argv` |
|--------------|----------|----------------|
| `trust-store:update-ca-certificates` | Debian/Ubuntu | `["/usr/sbin/update-ca-certificates"]` |
| `trust-store:update-ca-trust` | RHEL/Fedora | `["/usr/bin/update-ca-trust", "extract"]` |
| `trust-store:certutil` | Windows | `["certutil.exe"]` |
| `trust-store:update-ca-certificates-fresh` | Debian/Ubuntu, `revoke-trust` only | `["/usr/sbin/update-ca-certificates", "--fresh"]` |

The `-fresh` profile is optional and only consulted on the Debian
`revoke-trust` path: `update-ca-certificates` without `--fresh` does not
prune a just-removed anchor's dangling `/etc/ssl/certs` symlink, so
configuring this profile lets revoke self-heal that symlink instead of only
warning about it (`debian_fresh_command_ref_missing` in the result's
`metadata`). It is never consulted for `distribute-trust`, and RHEL has no
equivalent flag.

Because these names are distinct from every ACME/reload profile, a renewal-only
agent grants no trust-store command execution, and a trust-only agent grants no
renewal command execution. An agent whose policy omits the profile for its own
platform rejects a trust job with `command_not_allowlisted` before attempting
any mutation, on every platform including Windows: a "renew-only" agent (no
`allowedCommands` profiles configured at all) refuses `distribute-trust`/
`revoke-trust` the same way regardless of which platform it runs on.

## Revoke at the issuing CA

**Do not configure this yet.** The packaged agent does not offer the capability
while its qualification is pending, so no request can be sent. The steps below
are for a later release. They cover file certificates issued by a Linux agent
with its own Certbot account, on self-hosted Core.

1. Map the account in the agent's `config.json`, as below. The file already holds
   the workspace and agent IDs; **Certificate details** shows the managed
   certificate ID.
2. Allow the directory in `policy.allowedCaEndpoints` and the CA's OCSP/CRL
   origins in [`observedRevocation`](#check-revocation).
3. Run `chmod -R go-w` on the `accounts` folder. The agent refuses account files
   that its group can change.
4. Restart the agent and renew the certificate. That renewal records the account.
   Once available, [request the revocation](../../certificate-details.md#request-revocation-at-the-ca).
   If **CA revocation** does not appear, look for `Certbot account` in the agent
   and API logs, correct the cause and renew again.

```json
"issuerRevocationMappings": [{
  "workspaceId": "<workspace ID>", "registrationId": "<managed certificate ID>", "agentId": "<agent ID>",
  "accountId": "<Certbot account directory name>", "accountUri": "<uri from its regr.json>",
  "directoryUrl": "https://acme.example.test/directory", "approvedOrigin": "https://acme.example.test",
  "accountDirectory": "/opt/tokentimer-agent/state/acme/certbot/config/accounts/acme.example.test/directory/<accountId>"
}]
```

Only the current certificate can be revoked: after a renewal, contact the CA to
revoke the previous one. The agent must reach the CA directly at a public
address, without a proxy.

Only fresh OCSP or CRL evidence confirms the revocation. Partitioned CRLs, used
by large public CAs, are not supported yet. Automatic checks stop after 7 days or
at certificate expiry. If you restore both the database and the agent state from
before a request, that request is sent again.

## Check revocation

For example, to permit checks against a local PKI responder, add this field to
the agent configuration and restart the agent:

```json
"observedRevocation": { "enabled": true, "allowedOrigins": ["http://pki.example.test"] }
```

Revocation checks connect directly to each responder; they do not use proxy environment variables or follow redirects. DNS answers containing loopback or link-local addresses are refused, as are responses larger than 8 MiB. Publish a directly reachable HTTP(S) endpoint and allow its origin.

HTTP(S) base and delta CRLs are supported. Allow both advertised origins.
LDAP-only locations and restricted CRL scopes are unsupported. The agent uses
Node’s system trust API when available. If system trust is unavailable, supply
PEM trust anchors. Root trust anchors themselves have no revocation check.
Upgrade the control plane and console before agents.

Each reported observation is retained as workspace evidence; the inventory shows
the latest result and, when a check fails, the last verified result. Evidence
has no separate revocation retention setting and is deleted with the workspace.

For unknown or stale results, check allowed responder origins, network reachability,
CA trust and published CRL/OCSP validity. Correct the cause and wait for the next
scan; restart after changing local configuration. A retained revoked finding
remains visible until a fresh verified result supersedes it.

If IIS returns HTTP 404.11 for an AD CS delta CRL URL containing `+`, allow
double escaping only on the dedicated CRL publication directory and verify the
URL from the agent. This relaxes request filtering for that directory.

[Agent configuration](../configuration.md) · [Trust distribution and signing-key rotation](../trust-and-key-rotation.md)
