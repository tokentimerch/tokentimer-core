# Import OpenBao inventory

In **Import tokens**, select **OpenBao**. Enter your OpenBao address and
authenticate with a read-only token or AppRole. Follow the
[Vault inventory policy](configuration/vault.md#minimum-policy) for the OpenBao
mounts you want to scan. Review the scan preview before importing. OpenBao
2.4.1 was verified for KV v2 and PKI inventory. For private addresses,
see [integration address settings](CONFIGURATION.md#integration-base-urls).
Use the [scan and import API](https://tokentimer.ch/docs/self-hosted/integrations/openbao#api-workflow)
for automated refreshes.

For a one-time scripted scan, [use a workspace automation token](MANUAL_INTEGRATION_SCANS.md) with the Vault scan and import routes and separate OpenBao credentials.

## KV v2 expiration

- **Read secret values** reads expiration fields and TLS certificates stored in KV v2 fields. Add [read access to the data paths](configuration/vault.md#read-secret-values) to the metadata listing policy. For an expiration field, use top-level `expires_at` in ISO 8601 UTC with a trailing `Z`.
- **Set dates manually** uses metadata to discover secret paths. Grant `list` and `read` on the metadata paths and assign dates in TokenTimer.
- **Apply rotation rules** uses the same metadata permissions. Set a duration and date source per prefix. See [Rotation rules](configuration/vault.md#rotation-rules).

You can scan PKI alongside any mode.

```json
{"expires_at": "2030-01-15T12:00:00Z"}
```

TokenTimer imports the UTC date (`2030-01-15`). TLS certificates stored in
KV v2 and certificates issued by PKI use their own `notAfter` date for expiry.
