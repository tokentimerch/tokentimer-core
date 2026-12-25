# Agent configuration reference

Prepare the local allowlists before enrolling an agent for certificate work. These settings control the host; control-plane requests cannot broaden them. Start with `execution.enabled: false` while preparing policy. For a signed dry-run, set `execution.enabled: true` and keep `execution.dryRun: true`, restart, and request a job with `mode: "dry_run"`. A signed no-op checks dispatch/reporting only. Set `execution.dryRun: false` only after reviewing the selected operation's policy and destinations; real mutating jobs are refused while it is true. [AD CS preflight](adcs.md#operator-sequence) is a separate real read-only check that can run with local dry-run enabled; it does not accept signed `mode: "dry_run"`.

## Config directory

Edit `config.json` in the installed service's state directory.

- Windows uses `C:\ProgramData\TokenTimerAgent\state`. Use an [elevated editor that saves in place](../windows-maintenance.md#edit-configuration-without-losing-identity).
- Linux uses `/opt/tokentimer-agent/state`. Keep the directory at `0700` and the file at `0600`, owned by `tokentimer-agent`.

Keep `agentId`, credentials, trusted signing keys and job records. Restart the agent after edits and wait for the original fleet row to show a fresh heartbeat. If startup fails, check the service log for the rejected field.

<a id="first-run-registration"></a>
<a id="encrypted-registration-recovery"></a>

See [state files and custom directories](configuration/state.md), [first registration](configuration/state.md#first-run-registration) or [recover a lost response](configuration/state.md#encrypted-registration-recovery).

<a id="config-reference-configjson"></a>

## Config reference (`config.json`)

Jump to [job settings](#execution), [allowed commands and paths](#local-policy) or [certificate folders](#file-discovery).

Validation is fail-loud: a malformed value aborts startup with a descriptive
error instead of being silently normalized. Field names and defaults below
come from `packages/agent/src/config/index.js`.

Top level:

| Field | Type | Default | Notes |
|-------|------|---------|-------|
| `serverUrl` | string | required | Control plane base URL. Env override: `TOKENTIMER_AGENT_SERVER_URL`. |
| `agentId` | string or null | null | Assigned at registration; matches `^[A-Za-z0-9_.:-]{1,128}$`. When you replace or regenerate `config.json`, keep the `agentId` line: a stored credential without it stops the service at start. |
| `protocolVersion` | string | `"1.0.0"` | Semver `x.y.z`. |
| `heartbeatIntervalMs` | positive int | 30000 | Env override: `TOKENTIMER_AGENT_HEARTBEAT_MS`. |
| `pollIntervalMs` | positive int | 15000 | Claim loop interval. Env override: `TOKENTIMER_AGENT_POLL_MS`. |
| `declaredTargetSelectors` | string[] | `[]` | Target names this agent accepts. A non-empty list is sent again on every heartbeat, so adding a DNS name and restarting the agent publishes it. An empty list does not clear the stored names. |
| `declaredCommandProfileNames` | string[] | `[]` | Sent at registration and on every heartbeat (a list, even an empty one), so adding or removing a profile and restarting the agent updates the control plane. An agent older than 0.18.0 sends it only at registration. |
| `policy` | object or null | null | Agent-local allowlists (below). Null means every allowlist is empty: default deny. |
| `discovery` | object or null | null | Filesystem discovery is off until `discovery.directories` is configured. The default interval is 60 minutes. |
| `windowsDiscovery` | object or null | enabled | Windows scans `LocalMachine\\My` every 30 minutes and also observes stores referenced by IIS or HTTP.sys bindings. For GPO-distributed CA certificates, use `stores: ["My", "Root", "CA"]`. |
| `observedRevocation` | object or null | disabled for existing configurations without the block | New installers enable monitoring with an empty allowlist. Add approved HTTP(S) responder origins to `allowedOrigins` and restart the agent. Checks follow the discovery cadence and reuse results within each scan. Optional PEM files provide `trustAnchorFiles` and `intermediateFiles`. |
| `execution` | object or null | null | Null is treated as `{ enabled: false }` (observe-only mode). |
| `caBundlePath` | string or null | null | Path to a PEM CA bundle trusted for the agent-to-control-plane HTTPS channel (private-CA control planes). Env override: `TOKENTIMER_AGENT_CA_BUNDLE`. Fail-loud at startup: a missing/unreadable file, a file without a `BEGIN CERTIFICATE` block, or a file containing private key material aborts before any network call. When set, the bundle replaces the default trust store for control-plane requests (it does not extend it); plain `http` URLs are unaffected. When unset, Node's default CA trust applies. The [Windows installer](install-windows.md) keeps an explicit per-service trust policy and stops when machine `NODE_OPTIONS` contains CA settings. It does not turn on system CA trust by itself. `caBundlePath` configures API trust only. Configure private CA trust separately for the ACME client and DNS hook. |
| `dnsProviders` | object or null | null | Native DNS-01 solver configuration (see "DNS-01 providers" in [DNS and ACME](dns-and-acme.md)). Maps provider id to `{ credentialsFile: <absolute path>, ...non-secret options }`, plus a reserved `zoneProviderMap` key (zone to provider id). Credentials never live in `config.json`, only the path to a 0600 credentials file does. Fail-loud validation: unknown provider ids, relative paths, and `zoneProviderMap` entries naming unconfigured providers abort startup. |
| `dnsPropagation` | object or null | defaults | Post-mutation DNS wait: `{ timeoutMs` (default 120000), `intervalMs` (default 2000), `resolvers` (optional recursive resolver IPs), `checkAuthoritative` (default true), `verificationMode` (`all` default, or `quorum`), `quorumCount` (required positive integer in quorum mode, else null) `}`. Used by `certops-dns-hook` after present/cleanup. See "DNS-01 providers" in [DNS and ACME](dns-and-acme.md) for the verification-mode semantics. |
| `allowInsecureLocalHttp` | boolean | false | Permits a plain `http://` `serverUrl`, and only for loopback hosts (`localhost` / `127/8` / `::1` / `*.localhost`). Development only; the installer's `--allow-insecure-local-http` writes it. |
| `acmeAccounts` | object or null | null | Maps an opaque account/EAB reference to `{ credentialsFile: <absolute path> }` for ACME External Account Binding. Like `dnsProviders`, only the path lives in config; the credentials stay in an agent-local 0600 file and are never transmitted by the control plane. |
| `pinnedSigningKey` | object or null | null | **Derived, not hand-written.** Read back from `signing-key-pin.json` (`{ signingKeyId, publicKeyPem }`) and surfaced on the loaded config. Set by trust-on-first-use at registration and by rotation adoption; editing it by hand is not a supported way to change the trusted key. |

## Execution

[Test a signed job](../agent.md#test-a-signed-job).

`execution` block (signed-job execution):

| Field | Type | Default | Notes |
|-------|------|---------|-------|
| `enabled` | boolean | false | Opt-in; an upgraded agent never starts executing without it. |
| `dryRun` | boolean | true | Refuses real mutating jobs. Action planning requires a signed job with `mode: "dry_run"` and `enabled: true` (see [Execution](execution.md)). Real read-only AD CS preflight can still run. Windows cleanup of pending requests, orphan keys and superseded certificates requires `enabled: true` and `dryRun: false`. |
| `keysDir` | string | `<configDir>/keys` | Private keys, 0600 in 0700 dir. |
| `replayStorePath` | string | `<configDir>/replay-store.json` | Persisted replay cache. |
| `outboxDir` | string | `<configDir>/outbox` | Durable queue for terminal results/evidence that could not be delivered yet, so an outage does not lose a completed job's outcome. Retention-capped (5000 entries / 7 days); see the [state-directory table](configuration/state.md#state-files) for the `dead-letter/` quarantine subdirectory and its own retention. |
| `clockDriftToleranceMs` | positive int | 30000 | Slack applied to the signed-job validity window. |

## Local policy

`policy` block (deep validation in `src/policy/loadPolicyConfig`, fail-loud):

| Field | Type | Notes |
|-------|------|-------|

| `allowedCommands` | object | Maps profile name to `{ argv: string[] }`. `argv` is the allowlisted **executable plus any fixed leading flags you want to require**, not the whole command line: for the built-in certbot/acme.sh CSR flows the adapter appends the subcommand and its own flags (`certonly`/`--signcsr`, `--csr <path>`, the DNS hook flags, `--server <caEndpoint>`, output paths) itself, so repeating them in `argv` duplicates them and the tool fails to parse. See the argv table in `src/acme/index.js`. Every argv element is rejected at load time if it contains a shell metacharacter (``; \| & $ ` > <`` or CR/LF). |
| `allowedPaths` | string[] | Normalized to absolute paths; containment is segment-aware (no sibling-prefix collisions). Deploys also read the private key from `execution.keysDir`, so list that directory next to every certificate destination (on the Linux installer layout: `/opt/tokentimer-agent/state/keys`). With only the certificate folder allowed, the deploy was rejected. |
| `allowedCaEndpoints` | string[] | Full-URL exact match after trailing-slash normalization. |
| `allowedDnsZones` | string[] | Suffix match with dot boundary (`sub.example.com` covered by `example.com`, `evilexample.com` is not). |
| `allowedDnsProviders` | string[] | Exact match. |

For [trust-store commands](configuration/trust.md), grant each named profile separately. [AD CS enrollment rules](adcs/prerequisites.md#enrollment-rules) restrict the CA, template, DNS scope and key algorithm together.

## File discovery

`discovery` block:

| Field | Type | Default | Notes |
|-------|------|---------|-------|
| `directories` | string[] | required | Directories to scan for certificates. |
| `intervalMs` | positive int | 3600000 | Hourly by default. |

See [revocation checks](configuration/trust.md#check-revocation) for responder URLs, trust files and troubleshooting.

## Contact groups for discovered certificates

A certificate that an agent adds to the inventory starts with the contact groups of that agent. This applies to certificate files and Windows discovery. The groups are set in TokenTimer, not in `config.json`.

A workspace manager or admin chooses them:

- For a new agent, under **Contact groups** in **Certificate Management → Agents → Deploy an agent**.
- For a registered agent, in **Certificate Management → Agents → Edit alerting**. This works with downtime alerts on or off.

The agent's downtime alerts use the same groups. Without a group, or when none of its groups has a contact or webhook left, new certificates use the workspace default. In all other cases, the default group no longer gets alerts for the certificates this agent adds. If its contacts still need them, add these contacts to the agent's groups.

The settings of these groups then apply to the certificate:

- **Thresholds:** a group's own thresholds replace those of the workspace. For example, a group with only a 3-day threshold gets no alert at 7 days, even when the workspace alerts at 7 days.
- **Weekly digest:** the certificate appears only in the digest of these groups. If none of them receives a digest, it appears in none.
- **Blocked alerts:** a group is used even when its alerts cannot be sent, for example when WhatsApp is not configured, or when [recipient verification](../../recipient-verification.md) is enforced and no contact has confirmed. The alert is then blocked with a warning, and the workspace default does not take over. Once the group can receive alerts again, use **Requeue blocked/failed** in **Control center**. This can also retry other alerts of the workspace. When email alerts are off for the workspace, a group with only email contacts gets no alert and no warning.

The groups are copied once, when the certificate is added:

- Changing the groups of an agent affects only certificates it adds later.
- Certificates already in the inventory keep their groups when an agent finds them again, renews them or replaces the file.
- When several agents find the same certificate, the groups of the first one stay.
- If these groups later lose their last contact and webhook, the certificate alerts nobody. The workspace default does not take over. Before you remove the last contact of a group, add another one or give its certificates another group.

To change a certificate already in the inventory, open it and edit its **Contact groups**.

The agent's groups do not apply to manual imports, provider sync, endpoint monitors, cert-manager or certificates that TokenTimer issues through an agent. These use the groups chosen there, or the workspace default.

## Related

`materialStores` and `materialBindings` are protected host-local execution
configuration. See [distribution provider and Windows examples](../distribution-extensions.md)
for provider selection, Azure identities, exact IIS selectors and key permissions.

[Agent overview](../agent.md) · [Setup guide](../setup-guide.md#certificate-setup) · [Operations](operations.md)
