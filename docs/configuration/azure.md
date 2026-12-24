# Azure inventory authentication

Use this guide for a manual import into Core. Match the permissions below to the inventory you want to scan. After the scan, compare a known item's name and expiration with the source before importing it. To call the scan and import API from a terminal or your own scheduler, [use a workspace automation token](../MANUAL_INTEGRATION_SCANS.md). Core does not offer built-in schedules for Azure.

Azure Key Vault and Microsoft Entra (Azure AD) inventory scans accept either
a pasted access token or an Entra app (`authMethod: client_credentials`,
with tenant ID, client ID, and client secret). TokenTimer mints a token from
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`.

Commercial Azure only (`login.microsoftonline.com`, `vault.azure.net`,
`graph.microsoft.com`). National clouds are not supported.
`AZURE_VAULT_ADDRESS_ALLOWLIST` cannot make China or US Government Azure
work, because token minting is hardcoded to those commercial endpoints.

| Surface | Audience / scope | Least privilege |
| ------- | ---------------- | --------------- |
| Azure Key Vault inventory | `https://vault.azure.net/.default` | Key Vault Reader on the vault. Inventory lists secret, certificate, and key metadata; it does not fetch secret **values**. Public certificate material (`cer`) may be read to enrich subject/issuer. |
| Entra (Azure AD) inventory | `https://graph.microsoft.com/.default` | Application.Read.All as an application permission (metadata only: names, `endDateTime`, key ids; no secret values). Directory.Read.All also works and is broader than this inventory needs. |

Granting Microsoft Graph **application** permissions requires admin consent
from a **Global Administrator** or **Privileged Role Administrator**
(Application Administrator / Cloud Application Administrator cannot consent
to Graph application permissions).

This is not CertOps Azure DNS. CertOps DNS-01 still uses its own Entra app
with DNS Zone Contributor on the DNS zone as documented in
[`docs/certops/agent.md`](../certops/agent.md). Do not reuse that app for
inventory unless you intentionally want both roles on one identity.
Client-credential Entra scans attribute results to the tenant GUID from
OpenID discovery (`/{tenant}/v2.0/.well-known/openid-configuration`); a
tenant domain is canonicalized to that GUID before minting. Key Vault
client-credential mint uses the tenant GUID or domain as supplied.

## Multiple auto-sync configurations

This section covers the installation-wide rollout for supported providers. It does not enable scheduled Azure scans in Core.

Configuration names are editable and unique without regard to case within a
workspace and provider. Each configuration has its own schedule, credentials,
scan settings, run history, and token associations. A token discovered by
several configurations with the same canonical source identity remains one inventory row. Only tokens originally
created by a fenced auto-sync run are eligible for automatic deletion after
all associations disappear; manual imports make an existing token unmanaged.
Deleting a configuration detaches its tokens and retains them in inventory.
Legacy tokens start unmanaged and are associated only when rediscovered.

The multi-configuration capability is off after migration. A system
administrator activates it from **System settings** (Auto-sync configurations)
after draining old auto-sync workers and verifying the fencing-aware worker
image, or with `POST /api/v1/admin/auto-sync/activation` and JSON
`{"workers_drained":true,"worker_image_verified":true}`.
That settings card is shown only until activation.
The corresponding GET route reports activation state. From activation onward,
worker imports without a current fenced run ID are rejected. Run-now clicks
during a run are persisted as one follow-up manual run. A scan setting or
enabled-state edit supersedes the current run and queues a replacement.
An incomplete scan never removes associations. See [Auto-sync lifecycle and rollout](../AUTO_SYNC.md) for the exact identity, fencing, cleanup, history, and verification contracts.

Once multiple configurations exist, older API and worker images cannot be
rolled back into that installation. Restore from a pre-activation backup or
roll forward to a fencing-aware image instead.

Pasted-token scans still work. Existing auto-sync configs keep their stored
token until you use **Replace credentials**. Core scheduled auto-sync stays
GitHub and GitLab; Azure Key Vault and Entra auto-sync remain an Enterprise
capability.

`AZURE_VAULT_ADDRESS_ALLOWLIST` still applies to Key Vault URLs for both
auth methods (`token` and `client_credentials`). It does not change the
commercial mint endpoints above.

[All settings](../CONFIGURATION.md)
