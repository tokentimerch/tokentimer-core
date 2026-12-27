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

Automatic retries stop if a Linux client fails to start without an exit code.
Correct the executable path or permissions, then
[retry manually](../operations.md#recover-a-failed-job).

These examples can issue a certificate. Use a test CA and run as the agent
service account so the agent can still write its files. Set `caEndpoint` to
the test ACME directory URL. Use absolute paths for the agent state directory
(`stateDir`), CSR (`csr`) and DNS hook (`hook`).

```sh
TOKENTIMER_AGENT_CONFIG_DIR="${stateDir:?}" \
  certbot certonly --non-interactive --csr "${csr:?}" --server "${caEndpoint:?}" \
    --preferred-challenges dns --manual \
    --manual-auth-hook "'${hook:?}' present" --manual-cleanup-hook "'${hook:?}' cleanup" \
    --config-dir "$stateDir/acme/certbot/config" \
    --work-dir "$stateDir/acme/certbot/work" \
    --logs-dir "$stateDir/acme/certbot/logs"
```

On Windows, both acme.sh and certbot DNS hooks use the Node executable
running the agent. Bundled installations do not need Node on `PATH`.
Install Git Bash and acme.sh separately, with explicit command-profile
paths. Certbot no longer officially supports Windows; self-built Windows
certbot installations remain operator-managed.

For acme.sh, check the [state path requirements](configuration.md#state-paths-for-acmesh)
and verify that `dnsapi/dns_certops.sh` exists in the working directory below.
Use the agent's Node executable (`nodePath`) and the same ACME client (`client`),
both with absolute paths. The hook checks propagation, so `--dnssleep 0`
avoids a second public DNS check that can fail for private zones.

```sh
(
  cd "${stateDir:?}/acme/acme.sh" || exit 1
  TOKENTIMER_AGENT_CONFIG_DIR="$stateDir" CERTOPS_DNS_HOOK="${hook:?}" \
  CERTOPS_NODE_EXEC_PATH="${nodePath:?}" LE_CONFIG_HOME=. \
    "${client:?}" --signcsr --csr "${csr:?}" --server "${caEndpoint:?}" \
      --dns dns_certops --dnssleep 0 --home . --config-home . --force
)
```

Keep `--force`. Without it, acme.sh can skip an early renewal and exit with
code 2 (`RENEW_SKIP`). Check standard output if standard error is empty.
Keep credentials in the agent's configured files. Both clients use the agent
state directory for files that the service account needs to write.

[Return to DNS setup](../dns-and-acme.md)
