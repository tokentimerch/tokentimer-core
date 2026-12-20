# Vault inventory authentication

Inventory import can authenticate to Vault with a static token **or**
AppRole (role ID and secret ID). The two modes are exclusive. A Vault
Enterprise namespace is optional and applies to both modes
(`X-Vault-Namespace` on every Vault HTTP call, including login). The
Vault address must use `http` or `https`. For a private Vault CA, set
`NODE_EXTRA_CA_CERTS` on the API at startup. See [proxy settings](../CONFIGURATION.md#proxy) and [mounting a private CA in Compose](../install/compose-options.md#private-ca-vault-connections). Core schedules only GitHub and GitLab scans. Other editions can use AppRole where they support scheduled Vault scans.

## Minimum policy

Grant the scan token the permissions for the engines you scan. With **Set dates manually**, grant `list` and `read` on the KV v2 metadata paths. Import the secrets, then open each asset marked **Date needed** to set its expiration. Reimports preserve dates set in TokenTimer. Use **Read secret values** if you need expiration fields or certificates stored inside KV values. That mode requires `read` on `secret/data/*`. PKI discovery can run with all three KV modes. Under **Advanced scan options**, use **Path filters** to add exact paths or prefixes. Exclusions take priority.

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

TokenTimer processes KV v2 secret data and public certificates in memory
to discover expiry and type. It retains only the resulting metadata.

## Rotation rules

**Apply rotation rules** uses the same metadata permissions. Add ordered prefixes such as `secret/production` with a duration in months and a date source. The first matching prefix wins. Use `custom_metadata.last_rotated_at` to track a rotation recorded by your team. `updated_time` can move the deadline after other changes to the secret. The preview shows the matching prefix. If the rule cannot calculate a deadline, the preview shows the date TokenTimer will keep or **Date needed**. A date set in TokenTimer takes priority over a calculated deadline.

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
