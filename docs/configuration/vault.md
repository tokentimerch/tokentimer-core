# Vault inventory authentication

Inventory import can authenticate to Vault with a static token **or**
AppRole (role ID and secret ID). The two modes are exclusive. A Vault
Enterprise namespace is optional and applies to both modes
(`X-Vault-Namespace` on every Vault HTTP call, including login). The
Vault address must use `http` or `https`. For a private Vault CA, set
`NODE_EXTRA_CA_CERTS` on the API at startup. See [proxy settings](../CONFIGURATION.md#proxy) and [mounting a private CA in Compose](../install/compose-options.md#private-ca-vault-connections). Core schedules only GitHub and GitLab scans. Other editions can use AppRole where they support scheduled Vault scans.

To run Vault discovery from a terminal or CI job, [use a workspace automation token](../MANUAL_INTEGRATION_SCANS.md) with a separate Vault credential from this guide.

## Minimum policy

Choose the KV v2 import mode and grant the corresponding permissions.

- **Read secret values** lists secret paths and reads their values to find expiration fields such as `expires_at` and TLS certificates stored in fields, including Base64-encoded certificates. Grant `list` on `secret/metadata/*` and `read` on `secret/data/*`.
- **Set dates manually** discovers secret paths using metadata. Grant `list` and `read` on `secret/metadata/*`. Set the expiration in TokenTimer for assets marked **Date needed**. Reimports preserve dates already set.
- **Apply rotation rules** uses the same metadata permissions. Set the duration and date source per path prefix. See [Rotation rules](#rotation-rules).

The following policy covers both metadata-only modes. Add the PKI rule if you enable **Scan PKI** with any mode.

```hcl
path "sys/mounts" {
  capabilities = ["read"]
}

path "secret/metadata/*" {
  capabilities = ["list", "read"]
}

path "pki/certs" {
  capabilities = ["list"]
}
```

Adjust the mount names to match your deployment. The scanner reads
`sys/mounts` to discover engines. The `secret/metadata/*` rule allows
listing the KV v2 mount root and its subfolders and reading metadata for each secret. For PKI, TokenTimer lists
stored serials on `pki/certs` and fetches public certificates by serial
from `pki/cert/:serial`, which Vault and OpenBao expose without authentication.

### Read secret values

Add this rule only when you select **Read secret values**. Keep `list` on the metadata paths so TokenTimer can discover the secrets.

```hcl
path "secret/data/*" {
  capabilities = ["read"]
}
```

TokenTimer processes KV v2 values and public certificates in memory and retains the inventory metadata it discovers.

Under **Advanced scan options**, use **Path filters** to add exact paths or prefixes. Exclusions take priority. Run a separate scan for each path scope if you need different modes.

A key named `app#edge` and the `edge` certificate field of `app` share a display location. Check **Path** and **Field** before importing. TokenTimer keeps matching manual records separate. API clients must send each item's original `sourceObjectId` and the matching `scan_id`. If an old preview returns HTTP 409, scan again.

## Rotation rules

In **Apply rotation rules**, choose a duration in months and a date source for each prefix. The first matching prefix wins. Add specific paths before broader ones.

- **Last recorded rotation** uses `custom_metadata.last_rotated_at`. Set it on rotation using `YYYY-MM-DD` or an ISO 8601 timestamp with seconds and a time zone. Future dates are invalid. TokenTimer uses the UTC date.
- **KV version created** uses the current version’s creation date. A new version can contain unchanged credentials. Metadata edits alone leave the date intact.

**No matching rotation rule**, **Not recorded** or **Invalid date** keeps a known deadline. Otherwise the preview shows **Date needed**. Dates set in TokenTimer after a Vault or OpenBao import take priority. Check duplicates before importing a manually created asset. Its date can change.

## Custom auth mount

If AppRole is enabled at a path other than `approle`, set `authMount` to
that path (no leading or trailing slashes). TokenTimer POSTs
`/v1/auth/<authMount>/login`. Dot segments (`.` / `..`) are rejected.

## Client-token TTL and re-authentication

TokenTimer reads TTL from `auth.lease_duration` on the login response
(not the top-level `lease_duration`, which is typically 0). When that
TTL is positive, it logs in again after 80% of the lease, measured from
when the login response is received. `auth.lease_duration` of exactly 0
keeps the client token for that scan only. A downstream Vault `403` is
not retried as expiry; it stays a permission or revocation failure. A
scan that cannot list mounts after a successful login is HTTP 403 with
`code: VAULT_PERMISSION_DENIED`, not 502. A scan that can list a mount but
cannot read some objects reports `hasErrors` / `permissionDenied` on that
mount. The import UI shows a warning, not a green success badge.

**Load engines** and **Scan** are separate API calls, so a manual import
performs two AppRole logins. If the engines load but the scan fails, check
the [Secret ID use limit](#secret-id-lifetime). If the scan returns a warning,
check which mounts were incomplete before relying on the inventory.

## Revocation

TokenTimer does not revoke Vault tokens or secret IDs. Revoking the
AppRole role or a secret ID stops future logins. An already-issued
client token remains valid until its own TTL ends or an operator
revokes it in Vault. Prefer short role and token TTLs.

## Secret ID lifetime

AppRole secret IDs can have a TTL and a finite `secret_id_num_uses`.
Each login consumes a use when that limit is set. TokenTimer does not
issue or rotate secret IDs. Recurring TokenTimer authentication
requires either a reusable SecretID (`secret_id_num_uses=0`) or an
external SecretID rotation mechanism; finite-use SecretIDs are
preferable when such rotation is available. `secret_id_num_uses=0` is
the practical configuration when TokenTimer stores a reusable SecretID
and no external rotation exists, not HashiCorp's recommended security
posture.

[All settings](../CONFIGURATION.md) · [OpenBao inventory](../OPENBAO.md)
