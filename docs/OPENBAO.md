# Import OpenBao inventory

In **Import tokens**, select **OpenBao**. Enter your OpenBao address and
authenticate with a read-only token or AppRole. Follow the
[Vault inventory policy](configuration/vault.md#minimum-policy) for the OpenBao
mounts you want to scan. Review the scan preview before importing. OpenBao
2.4.1 was verified for KV v2 and PKI inventory. For private addresses,
see [integration address settings](CONFIGURATION.md#integration-base-urls).
Use the [scan and import API](https://tokentimer.ch/docs/self-hosted/integrations/openbao#api-workflow)
for automated refreshes.

## KV v2 expiration

Choose **Set dates manually** to import secret paths and set expiration dates in
TokenTimer. Choose [**Apply rotation rules**](configuration/vault.md#rotation-rules)
for a deadline based on metadata and a duration per path prefix. The preview
shows the matching prefix and any date that will be kept. PKI can run with
any mode. In **Read secret values** mode, set `expires_at` at the top level
of the KV v2 secret data as an ISO 8601 UTC timestamp with a trailing `Z`.

```json
{"expires_at": "2030-01-15T12:00:00Z"}
```

TokenTimer imports the UTC date (`2030-01-15`). TLS certificates stored in
KV v2 and certificates issued by PKI use their own `notAfter` date for expiry.
