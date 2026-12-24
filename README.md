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
  <a href="#introducing-tokentimer">Introducing TokenTimer</a> &bull;
  <a href="#get-started">Get started</a> &bull;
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

The platform brings together three complementary pillars.

- **NHI credential visibility and ownership** help teams track non-human identities (NHIs), such as service accounts, and the credentials they use. Assign owners, track expiry and review dates, and notify the right team before a credential expires. Your providers and tools handle credential rotation.
- **Certificate Lifecycle Management (CLM)** lets you discover certificates, automate ACME renewals, and enroll IIS certificates through Microsoft AD CS. For example, you can renew a wildcard certificate once, distribute it to several Linux servers through your own secret store, and verify what each server presents.
- **Integrations and centralized operations** bring expiration metadata from Vault, AWS, Azure, Google Cloud, GitHub, and GitLab into one inventory. Use the same contact groups and alert rules across providers while secret values stay in your existing stores.

<p align="center">
  <img src="docs/assets/control-center.png" alt="TokenTimer control center: what needs attention, inventory snapshot, scoped credentials, auto-sync health, and managed certificates in one view" width="888" />
</p>

## What makes TokenTimer different?

<a id="inventory"></a>

### Unified expiration visibility

- **One inventory** tracks certificates, tokens, secrets, licenses, and subscriptions across providers and environments. See the expiry date, owner, and status of each asset.
- **Filters by owner, category, section, and urgency** help you find what expires next and who needs to act.

<p align="center">
  <img src="docs/assets/asset-inventory.png" alt="Asset inventory listing certificates, keys, licenses, and general assets with owners, contact groups, expiration dates, and status" width="888" />
</p>

<a id="imports-and-discovery"></a>

### Native integrations, auto-sync, and automated discovery

- **Provider imports** collect expiration metadata from HashiCorp Vault, OpenBao, AWS Secrets Manager, Azure Key Vault, Microsoft Entra ID, GCP Secret Manager, GitHub, and GitLab.
- **Auto-sync** keeps GitHub and GitLab records up to date in Core. Enterprise adds native scheduled scans for other providers covered by your license. In either edition, you can use your own scheduler to trigger scans through the API.
- **Import filters** include or exclude assets by name, description, or location using exact matches or regular expressions. In Microsoft Entra ID, you can also include, exclude, or isolate managed identities. Choose notification recipients separately from import filters.
- **Subdomain discovery** finds public certificates you can add to the inventory.
- **HTTPS endpoint monitoring** tracks certificate expiry and service availability.

<p align="center">
  <img src="docs/assets/dashboard-workflow.gif" alt="Subdomain discovery and monitored certificate import, Vault scanning and import, and filtering the resulting inventory" width="888" />
</p>

### Certificate Lifecycle Management (CLM)

- **Outbound-only agents** run certificate operations on your infrastructure and connect to the control plane over HTTPS. For supported workflows, you can also use `cert-manager` or connect an external executor with a machine API token.
- **ACME issuance and renewal** use `certbot` or `acme.sh` with DNS-01, or `certbot` with [HTTP-01 through a webroot](docs/certops/agent/dns-and-acme.md#use-http-01-through-a-webroot) on Linux. The agent can install the new certificate, reload the service, and verify the certificate it serves. For supported file deployments, the agent replaces certificate files atomically and can restore the previous version if a deployment check fails.
- **Renewal profiles** let you set how far in advance to renew each certificate. By default, TokenTimer adjusts the renewal window for short-lived certificates.
- **Windows IIS and Microsoft AD CS** let the Windows agent enroll and renew IIS certificates from an enterprise CA on domain-joined Windows Server. The agent installs the certificate in the Windows certificate store and updates an existing IIS HTTPS binding. See [verified deployment and agent platforms](#verified-agent-platforms).
- **Certificate distribution** publishes one version of a certificate, including single-name, multi-name (SAN) and wildcard certificates, to Vault or OpenBao KV v2, or Azure Key Vault Secrets. Assigned Linux agents can install the files or deploy them with a service reload and live TLS verification for NGINX, Apache or HAProxy. Reviewed rollouts support canary waves, maintenance windows, recurring verification and recovery after a partial deployment. Shared distribution to Windows/IIS requires separate qualification and enablement.
- **CA trust distribution and revocation** add or remove trusted CA certificates in machine trust stores on Windows, Debian/Ubuntu and RHEL/Fedora.
- **Job timelines and audit evidence** record timestamps and results for renewal, deployment, reload and verification. Where available, job timelines also show agent output. The audit log identifies who requested or approved a job. Supported deployments record installation and live TLS verification separately.
- **Approval gates, a kill switch and renewal-failure alerts** let you require review, pause certificate operations and notify the responsible team. An approval hash binds the decision to the reviewed job payload.
- **Certificate private keys** stay on your hosts or in your material store. The Vault and DNS credentials that agents use stay in your infrastructure.

[Certificate demo](https://www.youtube.com/watch?v=9dlDbMt8Ino&t=420s) · [Linux renewal](https://www.youtube.com/watch?v=mPhUbYYnfgo) · [IIS renewal](https://www.youtube.com/watch?v=WPqcaMPul4I) · [AD CS](https://www.youtube.com/watch?v=_f4amEJGjFA) · [Vault](https://www.youtube.com/watch?v=BYe8S1Ux9PI) · [CA trust](https://www.youtube.com/watch?v=nAY7Yx9Pd8Q)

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

<a id="alerts"></a>

### Flexible multi-channel alerting

- **Contact groups** route reminders to the team responsible for each asset. Each group can use the workspace’s alert thresholds or set its own.
- **Delivery channels** include email, Slack, Microsoft Teams, Discord, PagerDuty, WhatsApp, and webhooks.
- **[PagerDuty](docs/PAGERDUTY.md)** receives one alert per asset and destination, even as the asset crosses several expiry thresholds. Managers and administrators can acknowledge it from the asset’s alert history. TokenTimer can resolve it automatically after a verified renewal moves the expiry date beyond the alert window or after confirmed certificate retirement.

<p align="center">
  <img src="docs/assets/workspace-alerting.png" alt="Workspace alerting preferences: expiry thresholds, delivery window, contacts, and webhook setup guides for Slack, Discord, Teams, and PagerDuty" width="888" />
</p>

### MCP assistant access

- **Browser sign-in** connects your assistant over HTTPS after you enable the Model Context Protocol (MCP) on Core 0.19 or later.
- **Read-only access** lets assistants search inventory and inspect certificates and jobs in one workspace by default.
- **Optional write grants** let you authorize reviewed inventory changes, ACME issuance requests, and renewal requests independently. Certificate requests follow the workspace’s **Job approval** setting.

[Setup guide](https://tokentimer.ch/docs/api/mcp-setup) · [Video walkthrough](https://www.youtube.com/watch?v=UM4vT69EC4E)

<a id="teams-and-audit-logs"></a>

### Built for teams and audits

- **Workspaces and role-based access** let you group assets by team and control who can view or manage them.
- **[Single sign-on (SSO)](docs/AUTHENTICATION.md#single-sign-on)** supports one active OIDC or SAML identity provider per Core installation. Keycloak is the reference integration.
- **[Audit logs](docs/audit-events.md)** record sign-ins, alert deliveries, integration scans, auto-sync failures, and workspace membership changes. Filter events or export them as JSON or CSV.

[Watch the dashboard walkthrough](docs/assets/dashboard-overview.gif).

<p align="center">
  <img src="docs/assets/audit-log.png" alt="Audit log with filterable events for logins, alert deliveries, integration scans, auto-sync failures, and SSO membership changes, exportable as JSON or CSV" width="888" />
</p>

<a id="integration-credentials"></a>

### Security-first by design

- **Asset inventory** stores expiration metadata, ownership, and status.
  Secret values and certificate private keys stay in your infrastructure.
- **Integration credentials** are discarded after one-off imports. When you enable
  auto-sync, TokenTimer encrypts them at rest in the database for scheduled re-scans.

<br>

---

<br>

# Get started

| [![TokenTimer Cloud](docs/assets/readme/tokentimer-cloud-cta.svg)](https://tokentimer.ch) | [![TokenTimer Enterprise](docs/assets/readme/tokentimer-enterprise-cta.svg)](https://tokentimer.ch/pricing) | [![TokenTimer Core](docs/assets/readme/tokentimer-core-cta.svg)](QUICKSTART.md) |
|:---:|:---:|:---:|

### Run it on your own server

| [![Docker Compose](docs/assets/readme/docker-icon.svg)](docs/INSTALL_COMPOSE.md) | [![Kubernetes / Helm](docs/assets/readme/kubernetes-icon.svg)](docs/INSTALL_HELM.md) | [![Local Development](docs/assets/readme/local-dev-icon.svg)](DEVELOPMENT.md) |
|:--:|:--:|:--:|

Use [Docker Compose](docs/INSTALL_COMPOSE.md) for one server or [Helm](docs/INSTALL_HELM.md) for Kubernetes. After signing in, [send yourself a test reminder](docs/FIRST_ASSET.md).

Already running Core? [Install an agent on Windows](docs/certops/agent/install-windows.md) or [Linux](docs/certops/agent/install-linux.md) to manage certificates on that host.

<a id="verified-agent-platforms"></a>

### Verified deployment and agent platforms

| Platform | Server with Docker Compose | Certificate agent |
|---|:---:|:---:|
| Debian 12 and Arch Linux on WSL2 | ✅ | ✅ |
| Red Hat Enterprise Linux 9.9 on an Azure VM | ✅ | ✅ |
| SUSE Linux Enterprise Server 15 SP7 on an Azure VM | ✅ | ✅ |
| SUSE Linux Enterprise Server 15 SP7 on WSL2 | ✅¹ | ✅ |
| Ubuntu LTS 22.04, 24.04, and 26.04 | ✅ | ✅ |
| AlmaLinux 9 | ✅ | ✅ |
| Alpine Linux 3.24 | — | ✅ |
| Windows Server 2019, 2022, 2025 | — | ✅ |

✅ Passed · ❌ Failed · — No test result recorded

¹ The SUSE server test on WSL2 passed after a [local address change](docs/install/compose-options.md#local-http-on-sles-under-wsl2).

[See how we tested each platform](docs/PLATFORM_QUALIFICATION.md).

# Documentation

[Quick start](QUICKSTART.md) · [Guided tour](https://www.youtube.com/watch?v=9dlDbMt8Ino) · [Video tutorials](https://www.youtube.com/playlist?list=PLLNNSQoxXXug) · [Online guides](https://tokentimer.ch/docs)

| Task | Guide |
|---|---|
| Check your first alert | [Email settings](docs/CONFIGURATION_BASICS.md#smtp) · [Test a reminder](docs/FIRST_ASSET.md) · [Online guide](https://tokentimer.ch/docs/self-hosted/quickstart) · [Video](https://www.youtube.com/watch?v=g_EUVyACZnY) |
| Bring in existing assets | [Import and sync](docs/AUTO_SYNC.md) · [Manual scan API](docs/MANUAL_INTEGRATION_SCANS.md) · [OpenBao](docs/OPENBAO.md) · [Vault](docs/configuration/vault.md) · [Azure](docs/configuration/azure.md) · [Video](https://www.youtube.com/watch?v=RHF2afKACcE) |
| Add users | [Invitations and roles](docs/AUTHENTICATION.md) · [Single sign-on](docs/authentication/sso.md) · [SSO settings](docs/CONFIGURATION.md#single-sign-on) |
| Renew certificates | [Set up an agent](docs/certops/agent.md) · [Microsoft AD CS](docs/certops/agent/adcs.md) · [DNS and ACME](docs/certops/agent/dns-and-acme.md) · [Online guides](https://tokentimer.ch/docs/self-hosted/certificates) |
| Share certificates | [Distribution](docs/certops/distribution-lifecycle.md) · [Providers and support](docs/certops/distribution-extensions.md) · [CA trust](docs/certops/agent/trust-and-key-rotation.md#establish-ca-trust-on-a-host) |
| Manage Core | [Configuration basics](docs/CONFIGURATION_BASICS.md) · [All variables](docs/CONFIGURATION.md) · [Helm chart](deploy/helm/README.md) · [Backups](docs/BACKUP_RESTORE.md) · [Upgrades](docs/UPGRADE.md) |
| Develop or integrate | [Local development](DEVELOPMENT.md) · [Alert queue](apps/worker/queue-architecture.md) · [Executor API](docs/certops/executor-api.md) · [Certificate concepts](.github/maintainers/certops/CONTEXT.md) |
| Follow releases | [Release notes](CHANGELOG.md) · [Roadmap](ROADMAP.md) |

# Contributing

Start with [Contributing](CONTRIBUTING.md) and [local development](DEVELOPMENT.md). Use [GitHub Issues](https://github.com/tokentimerch/tokentimer-core/issues) for feature requests and bugs.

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
