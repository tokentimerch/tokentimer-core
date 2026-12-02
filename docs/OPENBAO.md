# Import OpenBao inventory

In **Import tokens**, select **OpenBao**. Enter your OpenBao address and
authenticate with a read-only token or AppRole. Follow the
[Vault inventory policy](CONFIGURATION.md#minimum-policy) for the OpenBao
mounts you want to scan. Review the scan preview before importing. OpenBao
2.4.1 was verified for one-time KV v2 and PKI imports. For private addresses,
see [integration address settings](CONFIGURATION.md#integration-base-urls).

## KV v2 expiration

Set `expires_at` at the top level of the KV v2 secret data. Use an ISO 8601
string in UTC with a trailing `Z`.

```json
{"expires_at": "2030-01-15T12:00:00Z"}
```

TokenTimer imports the UTC date (`2030-01-15`). PKI certificates use the
certificate's `notAfter` date.
