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

The agent supplies the hook arguments. Certbot passes `CERTBOT_DOMAIN` and `CERTBOT_VALIDATION` to the manual hooks. The acme.sh wrapper strips one leading `_acme-challenge.` and passes `ACME_DOMAIN` and `ACME_TXT_VALUE`.

With acme.sh, use the hook name `dns_certops`. Its script belongs in `<stateDir>/acme/acme.sh/dnsapi/dns_certops.sh`. The adapter uses `--signcsr` and `--force` so acme.sh's renewal schedule does not skip an approved job. For exit 2 from acme.sh itself, check `stdoutExcerpt` as well as `stderrExcerpt` in `validation.failed` for `RENEW_SKIP`.

Keep client files under the agent state directory so the systemd service can write them. Use the supported profile fields (`preferredChain`, `eabKid` and `eabHmacKey`) instead of `extraArgs`.

[Return to DNS setup](../dns-and-acme.md)
