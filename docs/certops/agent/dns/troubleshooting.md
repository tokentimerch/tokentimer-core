# Troubleshoot a DNS-01 challenge

## Read the DNS hook result

Hook exit contract (`src/dns/hook.js`): the whole interface to certbot /
acme.sh is the exit code plus the two streams:

| Exit | Meaning |
|------|---------|
| `0` | TXT record published (or removed) **and** verified per `dnsPropagation` |
| `1` | Operational failure: policy rejection, missing/unreadable `dnsProviders` config or credentials file, provider API error, or propagation timeout |
| `2` | Usage error: unknown mode (not `present`/`cleanup`), or missing `CERTBOT_DOMAIN`/`CERTBOT_VALIDATION` (`ACME_DOMAIN`/`ACME_TXT_VALUE`) |

`2` means the hook was wired up wrong and never reached the provider; `1`
means it tried and something refused. **stdout** carries one JSON object per
line of structured progress, including a `dns.propagation` event (provider,
zone, record name, attempts, elapsed, resolvers consulted), the stream to
read when a challenge is slow rather than broken. **stderr** carries
failures: policy rejections and provider errors as machine-readable JSON
verdict objects, usage errors as plain text prefixed `certops-dns-hook:`.

The hook **fails loud and never fails open**: any unresolvable zone,
unreadable credential, policy refusal, or unconfirmed propagation exits
nonzero so the ACME client aborts *before* asking the CA to validate. A
silent "success" leaving no TXT record would burn a validation attempt and,
with some CAs, count against a rate limit. Because credentials are excluded
from every log line, evidence record, and error message (including the JSON
verdicts), an authentication failure shows *that* auth failed and never the
token that failed. Verify credentials against the provider directly.

## Adjust propagation checks

Optional top-level `dnsPropagation` controls the post-present / post-cleanup wait:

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

`verificationMode` defaults to `all`, requiring every configured resolver
(and the authoritative check, when enabled) to independently confirm the
TXT record before the hook proceeds. Set it to `quorum` with a
`quorumCount` (positive integer, required in quorum mode) to instead
proceed once that many independent server checks confirm, useful when one
of several public resolvers is flaky or slow to pick up the record.

Set `checkAuthoritative` to `false` and list `resolvers` when the zone is not
publicly delegated, uses split-horizon DNS, or the host's own resolver sees the
TXT record late. Raise `timeoutMs` (default 120000) for slow providers.

## Check the ACME client

Hook usage. The ACME adapter builds these flags automatically; operators
debugging by hand can use the same contract. certbot manual hooks (the hook
derives the TXT name `_acme-challenge.$CERTBOT_DOMAIN` and reads
`CERTBOT_DOMAIN` + `CERTBOT_VALIDATION` from the environment certbot sets):

```
certbot certonly --csr <csr.pem> --preferred-challenges dns --manual \
  --manual-auth-hook    "/path/to/certops-dns-hook.js present" \
  --manual-cleanup-hook "/path/to/certops-dns-hook.js cleanup" \
  --config-dir <stateDir>/acme/certbot/config \
  --work-dir   <stateDir>/acme/certbot/work \
  --logs-dir   <stateDir>/acme/certbot/logs
```

On Windows, both acme.sh and certbot DNS hooks use the Node executable
running the agent. Bundled installations do not need Node on `PATH`.
Install Git Bash and acme.sh separately, with explicit command-profile
paths. Certbot no longer officially supports Windows; self-built Windows
certbot installations remain operator-managed.

For acme.sh, `--dns` takes the shipped dnsapi hook **name** (`dns_certops`),
not an absolute path, acme.sh sources `dnsapi/dns_certops.sh` from its own
config home and calls the `dns_certops_add` / `dns_certops_rm` shell
functions it defines. The installer symlinks the shipped script into
`<stateDir>/acme/acme.sh/dnsapi/dns_certops.sh`:

```
CERTOPS_DNS_HOOK=/path/to/certops-dns-hook.js \
LE_CONFIG_HOME=<stateDir>/acme/acme.sh \
  acme.sh --signcsr --csr <csr.pem> --dns dns_certops \
  --home <stateDir>/acme/acme.sh --config-home <stateDir>/acme/acme.sh --force ...
```

`--force` is mandatory, not optional. `--signcsr` internally calls acme.sh's
own `issue()` routine, which persists a per-domain `Le_NextRenewTime` in its
own state and silently exits `2` (`RENEW_SKIP`) on any invocation before that
self-tracked time. TokenTimer's control plane, not acme.sh, is the sole
authority on when a renewal should run (per-CA cap, `renewBeforeDays`,
manual/forced requests), so a renew job the server has already validated and
signed must never be second-guessed by acme.sh's own clock. Without `--force`,
any renew dispatched ahead of acme.sh's internally-computed schedule fails
instead of running. certbot's `--csr` mode has no equivalent stateful skip,
so this is acme.sh-specific (discovered during full end-to-end testing of the
acme.sh adapter against a live Cloudflare zone; see `src/acme/index.js`'s
`buildAdapterArgs`).

Relatedly: acme.sh routes most of its own diagnostics, including the
`RENEW_SKIP` message above, through its `_info` logger to **stdout**, not
stderr (only `_err` output lands on stderr). `index.js`'s failure path
(`acmeFailureDetail`) therefore falls back to `stdoutExcerpt` whenever
`stderrExcerpt` is empty, and both excerpts are attached to the
`validation.failed` evidence item's metadata (`stderrExcerpt`/
`stdoutExcerpt`), so an acme.sh failure is never reported as the previous,
undiagnosable "exit code 2, no stderr" with no way to tell why from the
control plane alone.

`dns_certops.sh` strips one leading `_acme-challenge.` from the complete TXT
name acme.sh calls it with and exports `ACME_DOMAIN` (base domain) /
`ACME_TXT_VALUE` into `certops-dns-hook present|cleanup`, which prepends
`_acme-challenge.` itself (same convention as certbot's `CERTBOT_DOMAIN`).
Credentials never appear on argv or in the ACME tool environment. Both
tools' working state (config/work/log dirs, or acme.sh's home) lives under
the agent's own state directory so they stay writable under the hardened
systemd unit's `ProtectSystem=strict`. See `COORDINATION-ACME-ADAPTER.md` at
the repo root for the full typed adapter-options contract (`preferredChain`,
`eabKid`/`eabHmacKey`); the adapter no longer accepts a generic `extraArgs`
passthrough.

[Return to DNS setup](../dns-and-acme.md)
