# ADR-0020: ACME HTTP-01 through a local webroot

## Status

Proposed (2026-12-22). Covers
[agent-managed HTTP-01 issuance and renewal](https://github.com/tokentimerch/tokentimer-core/issues/396).

## Context

The agent proves domain control with DNS-01 only. Operators who run a public web
server but cannot change DNS have no way to let TokenTimer renew their
certificates.

With HTTP-01, the certificate authority (CA) fetches a short file from
`http://<name>/.well-known/acme-challenge/<token>`. Certbot can write that file
into a directory an existing web server already publishes, called the webroot.

Two properties must survive. A remote job never chooses where the agent writes,
and the private key never leaves the host.

## Decision

### Scope

Linux, Certbot and an existing web server. The API and the agent both refuse
other combinations with a clear error: acme.sh, Windows targets and wildcard
names. The agent never falls back to DNS-01 on its own.

### Choosing the challenge

A renewal profile gains an optional `challenge`:

```json
{ "challenge": { "type": "http-01", "webrootRef": "public-site" } }
```

- No `challenge` means DNS-01. `dns.provider` and `dns.zone` stay required there.
- An HTTP-01 profile requires `webrootRef` and refuses a `dns` block.
- A job carries `challengeType` and `webrootRef` only for HTTP-01. DNS-01 jobs
  keep the same bytes, so signatures, approval hashes and older agents see no
  change.
- The choice is made when a certificate is issued or when renewal is set up. The
  profile derived from that successful run keeps it. Like `dns`, `challenge`
  cannot be edited afterwards
  ([ADR-0010](0010-certops-derived-renewal-profiles.md)).

### The webroot stays a local decision

`webrootRef` is a name, not a path. The agent resolves it in its own
`config.json` and refuses it unless local policy also lists it:

```json
{
  "acmeWebroots": {
    "public-site": { "path": "/var/www/html", "domains": ["example.com"] }
  },
  "policy": { "allowedWebroots": ["public-site"] }
}
```

`domains` replaces the DNS zone check that HTTP-01 jobs no longer carry. Each
requested name must equal an entry or be a subdomain of one.

The webroot does not belong in `allowedPaths`. That list authorizes certificate
and key destinations, so adding a public directory would let a deploy job publish
a private key. The agent refuses a webroot that overlaps `allowedPaths`, its
state directory or its key directory.

### Checks before contacting the CA

The installer option `--acme-webroot` creates
`<webroot>/.well-known/acme-challenge` and gives the agent write access to that
directory only, in the file system and in the service sandbox. The webroot keeps
its owner. Before each order the agent checks that:

- the path contains no symbolic link, so the configured path is the real one;
- the webroot, `.well-known` and `acme-challenge` are directories and are not
  world-writable;
- the agent can write to the challenge directory.

A failed check costs no CA request. The error separates a missing directory, a
read-only service sandbox and wrong ownership, because each has a different fix.

### Running Certbot

The agent replaces the DNS hook arguments with
`--preferred-challenges http --webroot --webroot-path <path>`. The CSR, output
paths, account state, deployment and served-certificate verification are
unchanged.

Certbot writes the challenge file and removes it, including after a cancelled
lease. If it is killed first, the file stays. The agent therefore cleans up after
each run and before the next one. It deletes a file only when the content is
bound to the agent's own ACME account (`<token>.<account key thumbprint>`), so
files from another ACME client are never touched.

One HTTP-01 run at a time uses a given agent state directory. A second process
waits, then fails without contacting the CA. A lock left by a dead process is
recovered without a delay.

### Older agents

An older agent would ignore the new fields and attempt DNS-01. The control plane
therefore offers an HTTP-01 job only to an agent that recently declared
`acme-http01-webroot-v1`. The agent declares it on Linux when execution is
enabled and at least one webroot is configured and allowed. The job is also
pinned to one agent, because a webroot exists on one host. With no eligible
agent, the job stays pending and shows the reason.

### Errors and recovery

Certbot prints the CA's reason on standard output, while the agent reports
standard error first. HTTP-01 failures are therefore classified from both:

| Code | Meaning | What to do |
|------|---------|------------|
| `HTTP01_PORT80_UNREACHABLE` | The CA could not connect | Open inbound TCP 80 to the server the name points to: this host, or the reverse proxy in front of it |
| `HTTP01_CHALLENGE_NOT_SERVED` | Another response was served | Check the webroot, rewrites, login pages and other backends |
| `HTTP01_DNS_LOOKUP_FAILED` | The name does not resolve publicly | Fix the A or AAAA record |
| `HTTP01_CAA_DENIED` | A CAA record forbids this CA | Allow the CA in the CAA record |
| `HTTP01_CLIENT_BUSY` | Another run is active | Wait for it to finish |
| `HTTP01_STATE_LOCK_FAILED` | The agent could not lock Certbot's state directory | Check write access and free space there |

Local refusals use `HTTP01_WEBROOT_*`, `HTTP01_DOMAIN_NOT_ALLOWED` and
`HTTP01_WILDCARD_UNSUPPORTED`. Policy refusals reuse the existing
`path_not_allowlisted` and `target_out_of_scope` reasons. A failed order leaves
the deployed certificate and key in place.

A failed job is final. The scheduler can create up to seven new attempts for
[eligible automatic renewals](../certops/agent/operations.md#recover-a-failed-job)
with either challenge. First issuance and rejected jobs need manual action.
Before starting another order, confirm that the CA did not issue a certificate.

### Changing the challenge later

To return to DNS-01, or to move an existing certificate to HTTP-01, the operator
detaches the renewal profile and sets renewal up again with the other challenge.
Setup runs one real renewal, and the new profile comes from that success. The
current certificate stays deployed until then, but automatic renewal is off from
the detachment until setup succeeds.

Two cases must be checked before detaching, because setup cannot finish for them:

- The certificate is deployed to several locations. Setup supports one.
- The profile was edited in the dashboard. An edited profile is protected from
  replacement. The operator keeps it, or issues a new certificate to another path
  and moves the service to it. A new issuance to the same path on the same agent
  is refused while the inventory records that path for another certificate.

## Alternatives considered

- **Accept a path in the job.** Rejected: the control plane would choose where
  the agent writes.
- **Write the file from an agent hook.** Rejected: it duplicates Certbot's own
  webroot support and its cleanup.
- **Listen on port 80 from the agent.** Out of scope. It conflicts with the
  running web server and with the outbound-only agent model.
- **Reuse `--write-path` for the webroot.** Rejected: the installer changes that
  directory's owner and sets mode `0750`, which makes the web server return 403.
  `--acme-webroot` is a separate option for that reason.
- **Follow symbolic links.** Rejected: whoever controls the link would choose
  where the agent writes. The error reports the real path to configure.

## Consequences

- Port 80 must be reachable from the CA for every requested name. Behind several
  backends, the request must reach the host that runs the agent.
- Releases deployed through a `current` symbolic link need a stable challenge
  directory, for example with a web server alias.
- The checks run just before Certbot. A user who can already rename directories
  inside the webroot could still change them in between. The service sandbox
  limits what the agent can write in that case.
- Issuance requests from assistants stay DNS-01 only. They select a DNS provider
  and an eligible agent, while HTTP-01 needs a webroot that exists on one host.
  Assistants can renew a certificate whose profile uses HTTP-01.
