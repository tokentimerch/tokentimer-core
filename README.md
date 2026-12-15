<p align="center">
  <a href="https://tokentimer.ch"><img src="docs/assets/readme/logo.svg" alt="TokenTimer" width="120" /></a>
</p>

<h3 align="center">Know what expires. Control what happens next.</h3>

<p align="center">Open-source visibility and expiration monitoring for machine credentials, certificates, secrets, tokens, licenses, and other expiring assets, with supported certificate lifecycle automation.</p>

<p align="center">
  <a href="https://github.com/tokentimerch?tab=packages&repo_name=tokentimer-core"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Ftokentimerch%2Ftokentimer-core%2Fbadges%2Fdownloads.json&style=for-the-badge" alt="Package downloads (GHCR images and Helm chart)" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Open%20Source-AGPL--3.0-16A34A?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="Open Source, AGPL-3.0" /></a>
  <a href="https://demo.tokentimer.ch"><img src="https://img.shields.io/badge/Demo-Explore%20live-3B82F6?style=for-the-badge" alt="Explore the interactive demo" /></a>
</p>

<p align="center">
  <a href="https://tokentimer.ch"><img src="https://img.shields.io/badge/Website-tokentimer.ch-0F766E?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Website" /></a>
  <a href="https://discord.gg/7AUSMNWHC5"><img src="https://img.shields.io/badge/Discord-Join%20the%20community-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join the Discord community" /></a>
  <a href="https://tokentimer.ch/docs"><img src="https://img.shields.io/badge/Docs-Documentation-2563EB?style=for-the-badge&logo=gitbook&logoColor=white" alt="Documentation" /></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Node.js-5FA04E?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js" />
  <img src="https://img.shields.io/badge/React-20232A?style=flat-square&logo=react&logoColor=61DAFB" alt="React" />
  <img src="https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Kubernetes-326CE5?style=flat-square&logo=kubernetes&logoColor=white" alt="Kubernetes" />
  <img src="https://img.shields.io/badge/Helm-0F1689?style=flat-square&logo=helm&logoColor=white" alt="Helm" />
  <a href="https://cloudnative-pg.io/"><img src="https://img.shields.io/badge/CloudNativePG-121646?style=flat-square&logo=postgresql&logoColor=white" alt="CloudNativePG" /></a>
  <img src="https://img.shields.io/badge/pnpm-F69220?style=flat-square&logo=pnpm&logoColor=white" alt="pnpm" />
</p>

<p align="center">
  <b>
  <a href="#introducing-tokentimer">Introducing</a> &bull;
  <a href="#get-started">Get Started</a> &bull;
  <a href="#documentation">Docs</a> &bull;
  <a href="#contributing">Contributing</a> &bull;
  <a href="#reporting-a-security-issue">Security</a> &bull;
  <a href="#license">License</a>
  </b>
</p>

<br>

---

<br>

# Introducing TokenTimer

Operational incidents caused by expired assets are still a recurring problem. Certificates expire, API keys get rotated, secrets are forgotten, and renewal ownership is often unclear. Most systems expose expiration data inconsistently, offer limited notification support, lack a centralized cross-provider view, and leave renewal as manual, error-prone work.

TokenTimer is an open-source platform providing unified visibility, expiration monitoring, and lifecycle automation for machine credentials, certificates, secrets, tokens, and other expiring assets. Discover and monitor assets across your infrastructure, track ownership, and receive actionable alerts. Certificate Lifecycle Management (CLM) automates supported certificate renewals, deployment, and verification while certificate private keys stay outside the TokenTimer control plane.

Three complementary pillars organize the platform:

- **NHI Credential Visibility & Ownership:** inventory machine credentials and service accounts, track expiration and review dates, assign owners, and alert responsible teams. Credential rotation remains with your providers and tooling.
- **Certificate Lifecycle Management:** discover certificates, automate supported ACME workflows, deploy and verify through outbound-only agents, enroll from Microsoft AD CS, share certificates through your own material store, and coordinate cert-manager or external executors with approvals and audit evidence.
- **Integrations & Centralized Operations:** aggregate relevant metadata from Vault, AWS, Azure, GCP, GitHub, and GitLab. TokenTimer complements your existing systems; it does not replace their secret-storage responsibilities.

<p align="center">
  <img src="docs/assets/control-center.png" alt="TokenTimer control center: what needs attention, inventory snapshot, scoped credentials, auto-sync health, and managed certificates in one view" width="888" />
</p>

## What makes TokenTimer different?

### Certificate Lifecycle Management (CLM)

TokenTimer’s outbound-only agent runs certificate operations on your infrastructure.
Use `cert-manager` or connect an external executor with a machine token for supported workflows.

- **ACME issuance and renewal** use `certbot` or `acme.sh` with DNS-01 across major
  providers. Renewal profiles schedule runs with renewal windows that adapt to
  short-lived certificates. The agent deploys the certificate, reloads the service,
  and verifies the result. Deployment supports atomic rollback.
- **Windows IIS and Microsoft AD CS** let the Windows agent enroll and renew IIS
  certificates from an enterprise CA on domain-joined Windows Server hosts.
  See [verified agent platforms](#verified-agent-platforms).
- **Certificate distribution** publishes one ordinary, SAN, or wildcard certificate
  version to your Vault or OpenBao KV v2, or Azure Key Vault Secrets. Assigned Linux
  consumers can install the files or deploy them with service reload and live TLS
  verification for NGINX, Apache,
  or HAProxy. Reviewed rollouts support canary waves, maintenance calendars, recurring
  verification, and recovery after partial deployment. Shared Windows/IIS distribution
  awaits separate qualification and enablement.
- **CA trust** distribution and revocation update machine trust stores on Windows,
  Debian/Ubuntu, and RHEL/Fedora.
- **Job timelines and audit evidence** capture timestamped results for renewal,
  deployment, reload, and verification, with agent shell output where available.
  The audit log records who requested or approved a job. Approval hashes bind the
  decision to the exact job. For supported deployments, installation and live TLS
  checks record separate results.
- **Approval gates, a kill switch, and renewal-failure alerts** give operators control.
  Private keys and Vault or DNS credentials stay in your infrastructure. The TokenTimer
  control plane never receives or stores certificate private keys.

[watch the certificate operations demo](https://www.youtube.com/watch?v=9dlDbMt8Ino&t=420s).

<p align="center">
  <img src="docs/assets/certops-certificates.png" alt="Managed certificate inventory with status, days left, renewal policy, key locality, and source for every certificate" width="888" />
</p>

<table align="center">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/certops-renewals.png" alt="Renewal profiles and AD CS issuer setup" width="888" />
      <br /><sub>Renewal profiles and issuer setup</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/certops-jobs-timeline-evidence.png" alt="Expanded renewal timeline with execution evidence and agent shell output" width="888" />
      <br /><sub>Renewal timeline and agent shell output</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/assets/certops-agents.png" alt="Agent fleet health and signing keys" width="888" />
      <br /><sub>Agent fleet health</sub>
    </td>
  </tr>
</table>

### Unified expiration visibility

- **One inventory** tracks certificates, tokens, secrets, licenses, subscriptions,
  and other expiring assets across providers and environments.
- **Filters by category, section, owner, and urgency** help you see what expires next.

<p align="center">
  <img src="docs/assets/asset-inventory.png" alt="Asset inventory listing certificates, keys, licenses, and general assets with owners, contact groups, expiration dates, and status" width="888" />
</p>

### Native integrations, auto-sync, and automated discovery

- **Provider imports** collect expiration metadata from HashiCorp Vault, OpenBao,
  AWS Secrets Manager, Azure Key Vault, Microsoft Entra ID, GCP Secret Manager,
  GitHub, and GitLab.
  Core schedules GitHub and GitLab sync; Enterprise adds schedules for other entitled
  providers.
- **Import filters** include or exclude assets by name, description, or location using
  exact or regex matching. Entra scans can include, exclude, or isolate managed
  identities. Configure notifications separately from import filters.
- **Subdomain discovery** finds public certificates you can import into inventory.
- **HTTPS endpoint monitors** track SSL certificate expiry and endpoint health.

<p align="center">
  <img src="docs/assets/dashboard-workflow.gif" alt="Subdomain discovery and monitored certificate import, Vault scanning and import, and filtering the resulting inventory" width="888" />
</p>

### Flexible multi-channel alerting

- **Delivery and escalation** can use email, Slack, Microsoft Teams, Discord, PagerDuty,
  WhatsApp, and webhooks.
- **PagerDuty incidents** correlate the expiration trigger with automatic recovery.
  Acknowledge incidents in PagerDuty. [PagerDuty expiration incidents](docs/PAGERDUTY.md)

<p align="center">
  <img src="docs/assets/workspace-alerting.png" alt="Workspace alerting preferences: expiry thresholds, delivery window, contacts, and webhook setup guides for Slack, Discord, Teams, and PagerDuty" width="888" />
</p>

### MCP assistant access

- **Connect over HTTPS** with browser sign-in on Core 0.19 and later. Self-hosted
  deployments must enable MCP before connecting a Model Context Protocol (MCP) assistant.
- **Read access** is the default. Search inventory and inspect certificates and jobs
  within one workspace.
- **Optional write grants** allow reviewed inventory changes and ACME issuance or
  renewal requests. Certificate requests follow the workspace’s Job approval setting.

[Setup guide](https://tokentimer.ch/docs/api/mcp-setup) · [Video walkthrough](https://www.youtube.com/watch?v=UM4vT69EC4E)

### Built for teams and audits

- **Workspaces and role-based access** let you organize assets and control who
  can view or manage them.
- **Single sign-on (SSO)** in self-hosted Core supports one active OIDC or SAML
  identity provider per installation. Keycloak is the reference integration.
  [Set up single sign-on](docs/AUTHENTICATION.md#single-sign-on).
- **The [audit log](docs/audit-events.md)** records sign-ins, alert deliveries,
  integration scans, auto-sync failures, and workspace membership changes.
  Filter events and export them as JSON or CSV.

[Watch the dashboard walkthrough](docs/assets/dashboard-overview.gif).

<p align="center">
  <img src="docs/assets/audit-log.png" alt="Audit log with filterable events for logins, alert deliveries, integration scans, auto-sync failures, and SSO membership changes, exportable as JSON or CSV" width="888" />
</p>

### Security-first by design

- **Asset inventory** stores expiration metadata, ownership, and status.
  Secret values and certificate private keys stay in your infrastructure.
- **Integration credentials** are discarded after one-off imports. When you enable
  auto-sync, TokenTimer encrypts them at rest in the database for scheduled re-scans.

<br>

---

<br>

# Get Started

| [![TokenTimer Cloud](docs/assets/readme/tokentimer-cloud-cta.svg)](https://tokentimer.ch) | [![TokenTimer Enterprise](docs/assets/readme/tokentimer-enterprise-cta.svg)](https://tokentimer.ch/pricing) | [![TokenTimer Core](docs/assets/readme/tokentimer-core-cta.svg)](QUICKSTART.md) |
|:---:|:---:|:---:|

### Run it on your own server

| [![Docker Compose](docs/assets/readme/docker-icon.svg)](QUICKSTART.md#option-1-docker-compose-fastest) | [![Kubernetes / Helm](docs/assets/readme/kubernetes-icon.svg)](QUICKSTART.md#option-3-kubernetes-helm) | [![Local Development](docs/assets/readme/local-dev-icon.svg)](QUICKSTART.md#option-2-local-development) |
|:--:|:--:|:--:|

Core 0.21.1 was deployed from published images with Docker Engine 29.1.5 and Compose 5.6.0 on Debian 12 and Arch Linux (WSL2) and Red Hat Enterprise Linux 9.9 (Azure VM). The smoke test checked PostgreSQL migrations, HTTP access to the API and dashboard, and startup of all six workers. SUSE Linux Enterprise Server 15 SP7 (WSL2) passed the same checks in an isolated lab with loopback-only ports and Docker firewall rule management disabled.

### Verified agent platforms

- **Windows Server** 2019, 2022, and 2025.
- **Linux systemd installer** Agent 0.21.1 with Node.js 24 passed installation, enrollment, heartbeat after restart, and a signed dry-run no-op on Debian 12, Arch Linux, and SUSE Linux Enterprise Server 15 SP7 (WSL2) and Red Hat Enterprise Linux 9.9 (Azure VM). On SLES 15 SP7, pre-create the `tokentimer-agent` system account and set its primary group to `tokentimer-agent` before running the installer.
- **Linux ACME with systemd** Ubuntu LTS 22.04, 24.04, and 26.04 passed certificate discovery, issuance, and automatic renewal with Certbot. AlmaLinux 9 passed those checks with acme.sh. Ubuntu 24.04 also passed nginx reload and live TLS verification.
- **Alpine Linux 3.24 (foreground)** Enrollment, ACME issuance, and automatic renewal with acme.sh. Provide your own process supervisor when [running the agent directly](docs/certops/agent/install-linux.md#2-install-and-run).
- **Linux OS trust store** Trust anchor installation and removal on Ubuntu 22.04 and 24.04, AlmaLinux 9 (container), and Debian 12 (container with TokenTimer Cloud).

The Linux ACME tests used Cloudflare DNS-01 and Let's Encrypt staging on WSL2, with certificates written to disk.

See the [agent platform matrix](docs/certops/agent/operations.md#supported-platform--tool-version-matrix) for installer and workflow requirements.

<br>

# Documentation

New to TokenTimer? [Watch the guided product tour](https://www.youtube.com/watch?v=9dlDbMt8Ino), or browse the [full tutorial playlist](https://www.youtube.com/playlist?list=PLLNNSQoxXXug). Topic videos are linked beside the written guides below.

| | |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | Step-by-step setup guide |
| [First asset and alert check](https://tokentimer.ch/docs/self-hosted/quickstart) | Verify the installation with a tracked asset and an alert · [Video](https://www.youtube.com/watch?v=g_EUVyACZnY) |
| [Import assets and keep them current](docs/AUTO_SYNC.md) | Provider imports and self-hosted auto-sync · [Video](https://www.youtube.com/watch?v=RHF2afKACcE) |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Local development, worker runner, and cron scheduling |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Environment variables and Vault AppRole inventory authentication |
| [OpenBao inventory](docs/OPENBAO.md) | Import KV v2 secrets and PKI certificates |
| [.github/maintainers/certops/CONTEXT.md](.github/maintainers/certops/CONTEXT.md) | Certificate Lifecycle Management domain model and behavior (`certops` technical namespace) |
| [Agent overview](docs/certops/agent.md) | Installation, policy, and focused operator references |
| [Install an agent on Linux](docs/certops/agent/install-linux.md) | systemd installation and registration · [Linux renewal video](https://www.youtube.com/watch?v=mPhUbYYnfgo) |
| [Install an agent on Windows](docs/certops/agent/install-windows.md) | Native service installation and registration · [IIS renewal video](https://www.youtube.com/watch?v=WPqcaMPul4I) |
| [Microsoft AD CS enrollment](docs/certops/agent/adcs.md) | Domain-joined Windows enrollment from an enterprise CA, allowlists, and qualification scope · [Video](https://www.youtube.com/watch?v=_f4amEJGjFA) |
| [Certificate distribution](docs/certops/distribution-lifecycle.md) | Vault/OpenBao KV v2 and Azure Key Vault Secrets, Linux consumers, reviewed rollouts, verification, and recovery · [Vault video](https://www.youtube.com/watch?v=BYe8S1Ux9PI) |
| [Distribution providers and availability](docs/certops/distribution-extensions.md) | Provider configuration and availability, including shared Windows/IIS deployment |
| [Trust anchors and OS trust stores](docs/certops/agent/trust-and-key-rotation.md#establish-ca-trust-on-a-host) | Distribute and remove CA trust anchors on Linux and Windows · [Video](https://www.youtube.com/watch?v=nAY7Yx9Pd8Q) |
| [docs/certops/executor-api.md](docs/certops/executor-api.md) | Machine API tokens and executor job API for external renewal tooling |
| [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) | Auth model, admin bootstrap, invitations, RBAC |
| [Single sign-on setup](docs/AUTHENTICATION.md#single-sign-on) | OIDC and SAML providers, Keycloak, and group mappings |
| [Single sign-on deployment](docs/CONFIGURATION.md#single-sign-on) | Docker Compose and Helm settings, key rotation, and rollback |
| [deploy/helm/README.md](deploy/helm/README.md) | Helm chart installation and configuration |
| [apps/worker/queue-architecture.md](apps/worker/queue-architecture.md) | Alert queue and worker design |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [ROADMAP.md](ROADMAP.md) | Engineering roadmap |
| [https://tokentimer.ch/docs](https://tokentimer.ch/docs) | Online user docs (self-hosted and cloud; Certificates at [/docs/certificates](https://tokentimer.ch/docs/certificates)) |

**Worker deployment:** Docker Compose runs one worker type per container. The
worker image default command runs all workers in one process (`runner.js all`).
See [DEVELOPMENT.md](DEVELOPMENT.md) for scheduling, timezones, and observability.

<br>

# Contributing

We welcome contributions. Start by reading the documentation above and exploring the codebase. Join the discussions on [GitHub Issues](https://github.com/tokentimerch/tokentimer-core/issues) for feature requests, bug reports, and questions.

<br>

# Reporting a security issue

If you've found a security-related issue with TokenTimer, please email [security@tokentimer.ch](mailto:security@tokentimer.ch). Submitting to GitHub makes the vulnerability public, making it easy to exploit. We'll do a public disclosure of the security issue once it's been fixed.

After receiving a report, TokenTimer will take the following steps:

- Confirmation that the issue has been received and that it's in the process of being addressed.
- Attempt to reproduce the problem and confirm the vulnerability.
- Prepare a patch/fix and associated automated tests.
- Release a new version of all affected versions.
- Prominently announce the problem in the release notes.
- If requested, give credit to the reporter.

<br>

# Integration API monitoring

The [integration watch manifest](integrations.watch.yaml) lists Core integration source paths, API versions, package pins, and official change feeds. After editing it, run `node scripts/check-integrations-manifest.js` from the repository root with the development dependencies installed.

# License

This project is licensed under the [GNU Affero General Public License v3.0 (AGPLv3)](LICENSE). TokenTimer Core is open source: you may self-host, modify, and integrate it freely. If you run a modified version as a network service, you must make the corresponding source available to its users under the same license.

A commercial license without AGPL's source-disclosure obligations is available for organizations that want to embed or redistribute TokenTimer Core without those terms. Contact [support@tokentimer.ch](mailto:support@tokentimer.ch).

"TokenTimer" is a trademark of Tokentimer Sàrl, Switzerland.
