# Troubleshoot a DNS-01 challenge

Check the agent log and the failed job. The agent adds a TXT value under `_acme-challenge`, checks visibility, then asks the CA to validate it. It checks removal after cleanup unless the [provider](providers.md) cannot verify it.

## Read the DNS hook result

| Exit | Next check |
|---|---|
| `0` | The hook finished. Check the ACME client and certificate installation if the job failed later. |
| `1` | Read the policy verdict or error. Check the zone, provider ID, credential file access, API response and DNS visibility. |
| `2` | Check the hook mode (`present` or `cleanup`) and the client variables below. |

The hook reports `dns.propagation` on standard output with the provider, zone, record, attempts, elapsed time and resolvers. Standard error contains a JSON rejection or a usage message starting with `certops-dns-hook:`. Check `rejectionReason` and `detail`. Remove sensitive data before sharing logs.

The hook checks the provider and zone against local policy before reading credentials. It can query DNS to discover the zone first. A more specific zone found through the provider must also pass policy.

## Adjust propagation checks

Only change `dnsPropagation` in [config.json](../configuration.md) if the defaults do not suit the zone. This example adds two public resolvers for a public zone.

```json
{
  "dnsPropagation": {
    "timeoutMs": 120000,
    "intervalMs": 2000,
    "resolvers": ["1.1.1.1", "8.8.8.8"],
    "checkAuthoritative": true,
    "verificationMode": "all",
    "quorumCount": null
  }
}
```

By default `all` requires every configured check to confirm the value. For a slow provider, increase `timeoutMs` from 120000. With `quorum`, set `quorumCount` to a positive number of independent checks that must agree.

For private or split DNS, use resolvers that can see the zone. If public delegation does not apply, set `checkAuthoritative` to `false` and specify the appropriate resolvers. The CA must also see the record.

## Check the ACME client

Compare the job with these hook examples. They show the arguments the agent supplies, not standalone issuance commands. `<csr.pem>` represents the certificate signing request, `<stateDir>` the agent state directory and `/path/to/` the installed hook location. Do not add these arguments to the command profile.

Certbot passes `CERTBOT_DOMAIN` and `CERTBOT_VALIDATION` to the manual hooks. The hook builds the TXT name `_acme-challenge.$CERTBOT_DOMAIN`.

```
certbot certonly --csr <csr.pem> --preferred-challenges dns --manual \
  --manual-auth-hook    "/path/to/certops-dns-hook.js present" \
  --manual-cleanup-hook "/path/to/certops-dns-hook.js cleanup" \
  --config-dir <stateDir>/acme/certbot/config \
  --work-dir   <stateDir>/acme/certbot/work \
  --logs-dir   <stateDir>/acme/certbot/logs
```

The acme.sh wrapper strips one leading `_acme-challenge.` and passes `ACME_DOMAIN` and `ACME_TXT_VALUE`. The `--dns` argument is a hook name, not a path. The trailing `...` stands for the remaining client arguments.

```
CERTOPS_DNS_HOOK=/path/to/certops-dns-hook.js \
LE_CONFIG_HOME=<stateDir>/acme/acme.sh \
  acme.sh --signcsr --csr <csr.pem> --dns dns_certops \
  --home <stateDir>/acme/acme.sh --config-home <stateDir>/acme/acme.sh --force ...
```

With acme.sh, use the hook name `dns_certops`. Its script belongs in `<stateDir>/acme/acme.sh/dnsapi/dns_certops.sh`. The adapter uses `--signcsr` and `--force` so acme.sh's renewal schedule does not skip an approved job. For exit 2 from acme.sh itself, check `stdoutExcerpt` as well as `stderrExcerpt` in `validation.failed` for `RENEW_SKIP`.

Keep client files under the agent state directory so the systemd service can write them. Use the supported profile fields (`preferredChain`, `eabKid` and `eabHmacKey`) instead of `extraArgs`. On Windows both DNS hooks use the Node executable running the agent. Check the [client paths and CA chain](configuration.md#windows-certificate-store).

Before retrying, check the original CA order and the destination. If the CA already issued the certificate or the result is uncertain, [recover the original job](../operations.md#recover-a-failed-job). Repeated validation attempts can count against CA limits.

[Return to DNS setup](../dns-and-acme.md)
