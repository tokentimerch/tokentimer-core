# Check agent compatibility

## Fleet compatibility, clock drift, and liveness (control plane)

The control plane computes per-agent compatibility on register/heartbeat and
surfaces it on fleet status APIs (`compatibilityState`, `clockDriftState`,
`clockDriftMs`, `livenessState`):

| Field | Values | Meaning |
| --- | --- | --- |
| `compatibilityState` | `compatible` / `outdated` / `blocked` | Protocol and agent version vs env-configured min/max |
| `clockDriftState` | `ok` / `warn` / `alert` / `null` | Absolute drift vs warn/alert thresholds |
| `clockDriftMs` | number or `null` | Absolute clock offset in milliseconds |
| `livenessState` | `live` / `stale` / `retired` / `null` | Computed in real time from `lastSeenAt` (or `createdAt` if never heartbeated) vs `CERTOPS_AGENT_OFFLINE_AFTER_MS` |

The API reads these environment variables.

- `CERTOPS_AGENT_MIN_PROTOCOL_VERSION` / `CERTOPS_AGENT_MAX_PROTOCOL_VERSION`
- `CERTOPS_AGENT_MIN_AGENT_VERSION` / `CERTOPS_AGENT_MAX_AGENT_VERSION` (the
  `MAX` is an unbounded reject-ceiling, not the "outdated" reference; see
  `CERTOPS_AGENT_LATEST_KNOWN_VERSION` below)
- `CERTOPS_AGENT_LATEST_KNOWN_VERSION` (defaults to the shipped agent
  package's own version; only this drives the `outdated` label)
- `CERTOPS_AGENT_CLOCK_DRIFT_WARN_MS` / `CERTOPS_AGENT_CLOCK_DRIFT_ALERT_MS`
- `CERTOPS_AGENT_OFFLINE_AFTER_MS` (default `600000`, 10 minutes; also read by
  the worker sweep below, so keep both in sync if overridden)

`blocked` agents are outside the supported protocol/agent version window.
`outdated` means more than one minor behind `CERTOPS_AGENT_LATEST_KNOWN_VERSION`
but still accepted. Full alert delivery wiring for `clockDriftState: alert` is
a follow-up; the fleet API flag is the operator-visible signal today.

The persisted `certops_agents.status` column (`active` / `offline` /
`retired`) only ever moves *toward* `active` on the agent's own
register/heartbeat/claim calls; it is demoted to `offline` exclusively by the
periodic stale-agent sweep (`sweepStaleAgents` in
`apps/worker/src/certops-worker.js`, the `certops` worker/CronJob target;
Compose schedules it with `WORKER_CERTOPS_CRON`, Kubernetes with
`worker.cronjobs.certops.schedule`, both defaulting to `*/1 * * * *`).
`livenessState` is derived from
the same `CERTOPS_AGENT_OFFLINE_AFTER_MS` threshold on every list/read call,
so the fleet panel shows `stale` immediately even in the window between
sweeps, or if the `certops` worker/CronJob is not deployed at all. The
`certops` worker target must be running (Compose: `worker-certops` service;
Kubernetes: `cronjob-certops`, `worker.cronjobs.certops.enabled`) for
`status` itself to ever converge to `offline`; without it, `status` stays
`active` forever regardless of `livenessState`.

## Supported platform / tool version matrix

This is the tested support matrix for this release. Versions outside this
matrix may work but are not covered by CI or release sign-off.

| Component | Supported range | Notes |
|---|---|---|
| Node.js | `>= 22.0.0, < 25.0.0` | Even-numbered Active LTS lines only (22, 24); odd/Current releases are not release-tested. |
| Certbot | `2.x` (tested against the latest `2.x` release at release time) | `--manual` + `--csr` mode only; snap and pip installs both exercised in CI. |
| acme.sh | Latest tagged release at release time (pinned commit recorded in CI config) | Uses the shipped `dns_certops` dnsapi hook; requires acme.sh's own `dnsapi` loading support (stable across acme.sh releases). |
| Operating system | Linux with systemd | `install-agent.sh` requires systemd. For other init systems, use the documented self-supervised process. Use `install-agent.sh --dry-run` to preview changes. See [platform qualification](../../../PLATFORM_QUALIFICATION.md#agent-installation-and-enrollment) for verified environments and workflows. |
| Operating system (Windows) | Windows Server, build >= 14393 (2016) or later | `install-agent.ps1` refuses older builds; see the [Windows build-number floor](../windows-runtime.md). The [verification script](../windows/verify-archive.md#check-the-package) requires 64-bit PowerShell and the system `tar.exe` on Server 2019 or later. Server 2019, 2022 and 2025 are verified. Other eligible builds and Windows desktop editions require independent verification. |
| DNS provider APIs | See `src/dns/providers/*.js`; each provider module documents the API version/date it was implemented against | Re-verified when a provider's upstream API has a breaking change. |
| PostgreSQL (control plane) | `15+` | Several CertOps migrations use `ON DELETE SET NULL (column_list)` on composite foreign keys, native since PostgreSQL 15; `gen_random_uuid()` alone would only require 13+. The bundled local-dev compose (`deploy/compose/docker-compose.postgres.yml`) runs `postgres:17-alpine`. |

## Wire-contract compatibility (upgrade ordering)

Use matching supported control-plane and agent packages. Upgrade the control
plane first, confirm agent registration and fresh heartbeats, then upgrade
agents and verify a signed dry run. Check the deployment compatibility manifest
and fleet compatibility result before dispatching real work.

Agents require a matching signed agent ID by default. They reject jobs if the
control plane does not send it; if rollback is necessary,
CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID=false is a temporary agent-side override.
Capability-gated dispatch requires a fresh declaration according to
CERTOPS_CAPABILITY_FRESHNESS_MS.

[Return to upgrades](../operations.md#upgrade-and-uninstall)
