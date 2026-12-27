# Configure the agent for DNS-01

## Protect the credentials file

Credentials files are JSON objects, must be `0600` (the agent refuses
group/other-readable files on POSIX), and never leave the host. The Linux
installer does not create `/etc/tokentimer-agent`: create it first with
`sudo install -d -m 0755 /etc/tokentimer-agent`, then give the credentials file
to the agent user (`sudo chown tokentimer-agent:tokentimer-agent <file>` and
`sudo chmod 0600 <file>`). On Windows the agent refuses a file whose access
list is wider than SYSTEM and Administrators; restrict it with
`icacls <file> /inheritance:r /grant:r 'SYSTEM:(F)' '*S-1-5-32-544:(F)'` and save
it as UTF-8 without a byte order mark (see [Windows installation](../install-windows.md)).

[Provider credentials](providers.md#zone-access)

## Match a zone to a provider

Config (`config.json`): each configured provider maps to an object holding
the absolute path of its agent-local credentials file plus optional
non-secret options; the reserved `zoneProviderMap` key routes zones to
providers on multi-provider hosts (longest matching zone wins, dot-boundary
rule; with a single provider and no map entry, that provider is selected
and the zone is discovered via DNS NS / provider zone list; the challenge
hostname is never assumed to be the zone). Optional top-level `dnsPropagation` controls the [post-present and post-cleanup wait](troubleshooting.md#adjust-propagation-checks).

```json
{
  "dnsProviders": {
    "cloudflare": { "credentialsFile": "/etc/tokentimer-agent/cloudflare.json" },
    "rfc2136": { "credentialsFile": "/etc/tokentimer-agent/rfc2136.json" },
    "zoneProviderMap": {
      "example.com": "cloudflare",
      "internal.example.net": "rfc2136"
    }
  }
}
```

Policy gate: the hook resolves the provider and zone for the domain, then
requires BOTH `checkDnsProvider` and `checkDnsZone` to pass against the
agent-local policy engine before reading any credentials file or making any
network call. A rejection prints the `{ allowed: false, rejectionReason,
detail }` JSON to stderr and exits nonzero, so the provider id must be in
`policy.allowedDnsProviders` and the zone covered by
`policy.allowedDnsZones` (suffix match with dot boundary). Solver failures
never carry secrets: every provider response excerpt is bounded to 1024
chars and replaced wholesale with `[redacted]` if it contains a
`PRIVATE KEY` marker or any of the credential strings themselves.

## Check the directory from the API

1. With CertOps enabled, sign in as a workspace manager or administrator. If you need an issuer,
   POST `{"kind":"acme","name":"Internal CA"}` to
   `/api/v1/workspaces/{id}/certops/issuers` and copy `issuer.id`.
2. POST `caEndpoint` as a JSON string field to
   `/api/v1/workspaces/{id}/certops/issuers/{issuerId}/validate`. Use the final
   HTTPS directory URL. The API connects directly and reports revocation
   support and external account binding requirements. For a private CA, see
   [outbound and private-address settings](../../../CONFIGURATION.md#integration-base-urls).

The check stores no URL or credentials. Issuance uses the agent's own network,
CA trust, and DNS or account setup. The directory check does not install
Windows trust. Before ACME Store installation, put the issuing intermediate
in `LocalMachine\CA` and the root in `LocalMachine\Root`. `certreq -accept`
accepts a leaf-plus-intermediate PEM only when that intermediate is already
in `LocalMachine\CA`. The same PEM fails with `CERT_E_CHAINING`
(`0x800b010a`) when the intermediate is present only in the PEM.

## State paths for acme.sh

Keep the agent state path free of spaces. The generic Windows archive uses
`C:\ProgramData\TokenTimerAgent\state`. The test package with bundled Node.js fixes
the state path at `C:\Program Files\TokenTimerAgent\state`. Starting with agent 0.24.0,
use acme.sh 3.1.2 (pinned in Windows CI) or 3.1.3 for paths with spaces.
Versions 3.1.4 through 3.1.8 report “The --home or --config-home path can not
contain spaces” even if you move the client. Check the
[version matrix](../operations/compatibility.md#supported-platform--tool-version-matrix).

## Windows Certificate Store

On a Windows agent that declares `windows-store-only-acme-v1` and
`evidence-claim-binding-v1` (Node.js 22 or 24, agent package 0.21.0 or later),
choose **Windows Certificate Store only** in the guided setup, or send an issue
job whose target is `{"type":"windows-cert-store","reference":"<dns name>","store":"My"}`.
For a manual Windows Store issue job, select the ACME client that matches the
configured command profile. The default is certbot.
The certificate and its protected key are installed in `LocalMachine\My`. No
IIS site, HTTPS binding or web server reload is needed, and automatic renewal
stays off until you enable it explicitly. The payload carries `target`, `sans`,
`caEndpoint`, `commandRef` (the ACME client profile the agent declares),
`acmeKind`, `dnsZone` and `dnsProvider`. The **Windows Store with explicitly
consented IIS consumers** choice keeps the IIS HTTPS binding path and needs the
IIS capabilities as well.

[Return to issuance](../dns-and-acme.md)
