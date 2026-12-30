# Changelog

All notable changes to TokenTimer Core are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- **Alert and endpoint diagnostics.** Share the reference shown on a failed delivery or endpoint check. The alert history also says where to retry the delivery. Administrators can follow an alert through discovery, delivery, and retry logs. [Find the logs for a reference](docs/FIRST_ASSET.md#find-the-logs-for-a-reference). **Operator action:** Update log searches and alerts that match old worker messages. Failures now give `errorCode`, `errorType` and `location` instead of `error` and `stack`, and monitors appear as `monitorId` instead of their URL. Recipient email addresses and provider replies no longer appear.
- **ACME HTTP-01 on Linux.** The agent can issue and renew certificates with Certbot through a directory your web server already publishes, without DNS provider credentials. Renewals stay on the recorded deployment agent. DNS-01 stays the default and is still required for wildcard certificates. **Operator action:** upgrade the agent, re-run the installer with `--acme-webroot`, then add `acmeWebroots` and `policy.allowedWebroots` to `config.json`. Every name must answer on public port 80. Behind a reverse proxy, forward `/.well-known/acme-challenge/` to the agent host. [HTTP-01 setup and limits](docs/certops/agent/dns-and-acme.md#use-http-01-through-a-webroot)
- **Workspace automation tokens.** Run provider scans and imports without a user session, CertOps, or MCP. Tokens expire after 90 days by default. Inventory reminders follow the token’s expiry. To change that date, replace the token in **Workspaces**. Imports must match scan findings, and cleanup requires a separate scope. With CertOps enabled, the `renew` scope lets CI preview, submit and check renewals. Workspace **Job approval** and pause still apply. [Token setup](docs/AUTHENTICATION.md#workspace-automation-tokens) · [CI setup and migration](examples/ci/README.md)
- **Memory limit for the Linux agent.** The packaged service, including the ACME client it starts, may use at most 512 MiB and no swap. The journal reports memory pressure during the service run. Undelivered job results survive a restart. **Operator action:** Upgrading the agent applies the limit. If your hooks start large programs directly, re-run the installer with your original options and a higher `--memory-max`. Later upgrades keep it. [Memory limit](docs/certops/agent/linux/installer.md#memory-limit)
- **Workspace access report.** Run a read-only command in the API container to find workspaces without an owner, accounts that may no longer need access, memberships managed by SSO and active automation tokens. The roles guide now lists what each workspace role can do. [Check workspace access](docs/authentication/administration.md#check-workspace-access)
- **Workspace owner recovery.** Operators can choose a new owner for a workspace that no longer has an active one, with a command in the API container. It requires a reason, which the audit history records as `WORKSPACE_ADMIN_RECOVERED`. [Recovery command](docs/authentication/administration.md#recover-a-workspace-without-an-owner)
- **Guided revocation checks.** Certificate details and onboarding list the CRL and OCSP addresses that certificates advertise, show why a check has no result, and prepare the agent setting that approves or removes an address. Agents never contact an address before you approve it locally. If a report is incomplete, check the agent file before changing approvals. **Operator action:** Upgrade the control plane before agents. To start checks, apply the prepared setting on the agent host and restart the agent. [Check revocation](docs/certops/agent/configuration/trust.md#check-revocation)
- **Immediate manual auto-sync.** **Sync now** starts in the API background on Compose and Helm. The dashboard follows the requested run from queueing to completion. The scheduled worker picks up saved requests when the API cannot start them. [Run a sync now](docs/AUTO_SYNC.md#run-a-sync-now)
- **Assistant activity in the audit log.** The **Audit** page shows workspace managers and admins when a remote assistant connects and which tools an assistant used to read data, remotely or through the local adapter. Repeated reads are grouped by hour. Events never contain credentials, prompts, tool arguments or returned data. [Assistant audit events](docs/audit-events.md#operator-interface)

### Changed

- **Contact groups for agent-discovered certificates.** New certificates inherit the agent’s contact groups. **Operator action:** before updating, review every agent under **Certificate Management → Agents → Edit alerting**, including agents with downtime alerts off. Check thresholds and weekly digests under **Workspace preferences → Contact groups**. [Alert routing](docs/certops/agent/configuration.md#contact-groups-for-discovered-certificates)
- **Windows agent verification.** Check the package with one signed script, `verify-agent.ps1`, instead of a long PowerShell block. It shows one line per check, says what to do if it stops, and extracts the package into a protected folder only if every check passes. It works for version 0.21.0 and later. From 0.24.0, the generic archive also comes with a signed inventory, which covers every packaged file. The dashboard uses the same commands. **Operator action:** if you mirror or script the download, also fetch `verify-agent.ps1`, `tokentimer-agent-X.Y.Z.inventory.json` and `tokentimer-agent-X.Y.Z.inventory.json.p7`. [Verify the archive](docs/certops/agent/windows/verify-archive.md#check-the-package)
- **Certificate details by role.** Workspace viewers follow certificates, their state, jobs and error codes. Server and agent names, paths, stores, bindings and agent messages are visible to workspace managers and admins, in the dashboard and in the certificate, location, job and audit API responses. For a viewer, the API returns these fields as null or leaves them out and adds `topologyRedacted: true`. Personal audit search and exports also follow current workspace access. **Operator action:** if a script reads them with a viewer session, use a manager session. [What each role sees](docs/certops/certificate-details.md#what-each-role-sees)
- **System admin removal.** System admins automatically become Manager of every workspace. When you remove the role, that person now loses this automatic access. They keep access they were given another way, and people they invited keep theirs. This also applies to roles granted by SSO. If no workspace is left, the person joins the Default workspace as Manager at their next sign-in, unless you [prevent it](docs/UPGRADE.md#upgrading-to-0240-system-admin-removal). The dashboard asks you to confirm the removal, then says in which workspaces older Manager access stays. **Operator action:** Automatic access from before 0.24.0 has no recorded origin and usually stays. When every API replica runs 0.24.0, list it and remove what is no longer needed. [Former system administrators](docs/authentication/administration.md#former-system-administrators)
- **Contact groups that cannot alert anybody.** The workspace default takes over at its own thresholds when no assigned group can receive an alert. Without a working fallback, **Control center** and the API report `blocked` instead of `suppressed` at the threshold. If email being off is the only cause, the status stays `suppressed`. **Operator guidance:** check the default group's contacts and WhatsApp expiry templates before upgrading. Previously undelivered alerts can arrive together. [When a contact group cannot alert anybody](docs/CONFIGURATION_BASICS.md#unreachable-group)
- **Linux installer re-run.** Each run replaces the folders the agent may write to. The installer now ends with a list of the folders that a run removes and the `--write-path` or `--acme-webroot` options that keep them, before a renewal fails.

### Fixed

- **Manual certificate jobs.** When solo confirmation is enabled, **Create manual job** shows the fields for the selected operation again. You can issue a certificate with DNS-01 or HTTP-01 and review the details before confirming.

- **Account Settings.** If a password or two-factor change was saved before your session ended, the page prompts you to sign in again. Export limits show when to retry next to the export button.
- Editing contact groups preserves the assignments of an existing empty group. In **Workspace preferences → Contact groups**, check groups marked **no recipients** and repair them. [Contact group routing](docs/CONFIGURATION_BASICS.md#unreachable-group)
- When **Job approval** is on, another manager can approve the first renewal of a discovered file certificate. The renewal profile is linked only after a verified success. **Operator guidance:** If an older setup still reports `CERTOPS_RENEWAL_PROFILE_INCOMPLETE`, reject it and run **Set up renewal** again.
- Expired assistant approval requests release an unstarted Windows store renewal, so operators can request another renewal for the same certificate.
- **Vault and OpenBao scans.** Mount selection is case-sensitive. A confirmed deletion or destruction of the current KV version lets the scan finish. Cleanup requires a complete, unfiltered scan from this release and applies only within the scanned scope. **Operator guidance:** Match each mount name exactly and restore any Vault version you want to keep before rescanning for cleanup. [Scheduled Vault imports](examples/ci/README.md#schedule-a-vault-scan-and-import)
- **Vault and OpenBao certificates.** KV paths containing `#` and certificate fields now keep separate inventory records. Import also rejects previews that predate a newer certificate observation. **Operator guidance:** Scan again if a preview is stale or ambiguous.
- **Shared certificate setup.** The agent settings in the setup guide use the key type of the published certificate. They always asked for EC, so agents refused an RSA certificate with `material_bundle_invalid`. If this stopped an installation, copy the settings again from the guide. The guide also lists every agent in the workspace, not only the ten newest.
- **Vault and OpenBao rotation deadlines.** Metadata-only edits no longer postpone a deadline based on **KV version created**. **Operator action:** rescan and review [rotation rules](docs/configuration/vault.md#rotation-rules) before reimporting. Corrected deadlines can be earlier.
- Reimporting an asset preserves its description, contacts, use, cost and renewal details when the scan supplies no replacement.
- Integration scans started from a signed-in session or an automatic schedule now appear in **Audit → This workspace**. Earlier scans keep their original audit scope. Their authors can find earlier session scans in **My actions**, and system administrators can find both kinds in **Organization (admin)**. [Audit events](docs/audit-events.md#tokens-integrations-and-monitors)
- After a long outage, an agent with many undelivered job results no longer loads all of them into memory, which could stop it before it delivered them.
- The Windows agent can read its credential and remove its used bootstrap token when PowerShell runs in Constrained Language Mode. File owner checks stay as strict. App Control for Business and AppLocker enforcement are not qualified yet. [Windows runtime](docs/certops/agent/windows-runtime.md#restricted-powershell)
- On a server with many PowerShell modules, Windows agent commands no longer exceed their time limit. They load only the modules of Windows itself, never those of a user or another product.
- **Set up renewal** now shows and keeps every recorded DNS name on a discovered file certificate. If the names change before confirmation, refresh the certificate and review them again.
- acme.sh 3.1.2 and 3.1.3 can register an account with a CA that requires External Account Binding (EAB). They ignored the configured key, so the first certificate was never issued. Accounts with different key IDs no longer mix, and the HMAC key is no longer an acme.sh argument. An account that acme.sh already registered stays in use. [Set up EAB](docs/certops/agent/dns-and-acme.md#use-external-account-binding)
- A failed **Windows Certificate Store only** ACME renewal no longer blocks the next one when the agent confirms that no order was placed, for example after a refused account or an unreachable CA. Automatic retries apply. An uncertain order still needs manual recovery, and its job now shows why the client failed. **Operator action:** Upgrade the control plane before the agents. Orders that are already uncertain stay so. [Uncertain results](docs/certops/agent/operations/job-errors.md#uncertain-results)
- acme.sh 3.1.2 and 3.1.3 can issue and renew certificates when the agent state path contains spaces. For later releases, [use a path without spaces](docs/certops/agent/dns/configuration.md#state-paths-for-acmesh). A failed client launch now identifies a missing executable or inaccessible working directory.
- A new shared certificate deployment that cannot read the store or validate the certificate before installation now fails without blocking future rollouts. Earlier uncertain attempts still require inspection.
- For shared certificates in the Windows Certificate Store without IIS, an approved inspection can clear a failed import even after the last retry when the agent confirms that no certificate or key remains. Upgrade the API and agent before requesting the inspection. The local command also works without a `policy` block. [Recover a consumer](docs/certops/wildcard-vault-operations.md#recover-a-consumer)
- **Uncertain jobs verified later.** When a later check proves the result of a job marked **Needs reconciliation**, the job list and the certificate history show **Reconciled**.
- **DNS-01 retry after an interrupted renewal.** A retry can reclaim a DNS lock as soon as the agent confirms that its holder has stopped. **Operator guidance:** Run containers with an init process such as Docker’s `--init`. Otherwise a stopped process can keep its lock until it expires after five minutes.
- **Windows Server in the certificate sharing setup.** Choose **Windows Server** on the first screen of **Share one certificate across servers**. The guide now remembers that choice, authorizes the agent before execution is enabled, generates its complete local configuration, and keeps a separate authorization for each Windows server. When you use an existing publication, the generated configuration now lists the names of that certificate. Installation is tested with HashiCorp Vault, OpenBao and Azure Key Vault on Windows Server 2022 and 2025. A Linux host still issues the certificate.
- **Integration host restrictions in Docker Compose.** The API now applies `VAULT_ADDRESS_ALLOWLIST`, `AZURE_VAULT_ADDRESS_ALLOWLIST`, `GITHUB_ADDRESS_ALLOWLIST` and `GITLAB_ADDRESS_ALLOWLIST` from `.env`. **Operator action:** Review any configured hosts before recreating the API container. A blocked host is reported with the setting to review.
- Workspace audit exports require a current admin or manager role, including for the person who created the workspace.
- **Account deletion with shared workspaces.** Deleting your account automatically removes workspaces you created if you are their only member. Review shared workspaces by name and ID before confirming deletion for everyone. Workspaces that remain keep their shared contacts and delivery history. TokenTimer disables the unchanged personal contact it can identify as created automatically for you. **Operator action:** API clients must send each `confirmed_workspace_id` and the `workspace_confirmation` returned by `ONLY_ADMIN`. Restart the review on `WORKSPACE_CONFIRMATION_CHANGED`. [Account deletion](docs/authentication/administration.md#account-deletion)
- **Failed account deletion.** The API confirms a deletion only after the database saves it. If a step fails, it returns `500 INTERNAL_ERROR` and keeps the account, its workspaces and its sessions. **Account Settings** explains when to sign in again, retry, or grant system access to another user.
- **Notifications on small screens.** The notification menu stays inside the window and scrolls, so every notification can be reached. **Mark all as read** also works with the arrow keys.
- **Access changes made at the same time.** Three cases no longer fail with `500 INTERNAL_ERROR`: adding several managers to a workspace at once, retiring an SSO provider while people sign in, and deleting a workspace or an account while roles change. SSO sign-in no longer fails when a workspace is deleted at that moment.
- The Linux agent now checks deployed certificates by site name (SNI) and attempts rollback if it cannot read the installed PEM during verification. A wildcard deployment that checks an IP can fail when the server rejects the guessed name. **Operator action:** On shared servers, set `verifyHost` to the exact hostname that serves the file and allow that destination in local policy. [Deployment check](docs/certops/agent/execution.md#renewal-execution-chain)
- Automatic ACME renewals can retry up to seven times over about four days after a client failure (exit code 1–127) or a lease or agent failure before execution. The first failure, the final failure and failures that require intervention can alert. If a later retry cannot start because the CA limit is reached or its agent is offline or retired, one alert per certificate expiry says so. **Operator guidance:** Eligible past failures can resume at the next sweep after upgrade. Set `CERTOPS_RENEWAL_PER_CA_CAP` (default 5 per workspace and CA) before upgrading to limit concurrent jobs. [Recover a failed job](docs/certops/agent/operations.md#recover-a-failed-job)
- Workers keep running when PostgreSQL restarts or fails over. A closed connection could stop the worker and leave a sync **running** until its protection expired.
- **Setup guide done again.** After a finished setup, a new one starts with no step marked **Done**, including for the same goal. Repeated clicks start only one reset. If another tab has moved on, the guide shows the latest progress and keeps it. Another agent, platform, certificate name or CA reopens the steps confirmed before, including who gets alerted, and gets its own certificate request. A request that returns an earlier job is shown for review instead of completing the step. An unfinished setup still resumes where it stopped.
- Old links to `/alert-preferences` and `/usage` open their page again instead of an empty one, and keep the workspace they name. The **Alert Preferences** button at the end of the import guide is fixed too.

### Security

- **Assistant access ends on account deletion.** Deleting an account revokes its assistant connections and unused setup codes. Unclaimed certificate requests are cancelled. A deleted workspace creator can no longer grant an assistant implicit administrator access.

- **Revocation checks refuse more metadata addresses.** An agent no longer contacts an approved CRL or OCSP name that resolves to a known cloud metadata address outside the link-local ranges. Private PKI addresses still work.

## [0.23.0] - 2026-12-21

### Added

- **Shared certificate distribution to the Windows Certificate Store.** Set up a Windows consumer to import the selected certificate and private key into `LocalMachine\My`, with an explicit service-account ACL and a non-exportable machine key. TokenTimer verifies installation. Verify application use separately. [Windows consumer setup](docs/certops/distribution-extensions.md#windows-certificate-store)
- **Renewal alert timeline.** Failed renewal jobs show alert requests, queued or skipped outcomes, and recorded delivery attempts. Group context is captured when available; queueing alone does not confirm delivery. [Job timeline](docs/certops/executor-api.md#8-timeline-in-the-dashboard)
- **CI renewal examples.** Use the manual GitHub Actions or GitLab CI examples to preview a certificate renewal, submit the reviewed plan and check its status. Protect the CI environment and follow workspace approval policy. [CI examples](examples/ci/README.md)
- **Certificate restoration.** Workspace operators can restore an incorrectly decommissioned fingerprint with a reason recorded in audit history. Resume management separately through normal admission.
- **Helm Gateway API support.** Enable `httpRoute.enabled` to serve the API and dashboard through an existing Gateway with Gateway API v1. Keep `ingress.enabled` off. [Helm configuration](deploy/helm/README.md#gateway-api-httproute)
- Vault and OpenBao can track KV v2 expiry with metadata permissions. Set dates in TokenTimer or calculate rotation deadlines with a duration and date source per path prefix. [Vault configuration](docs/configuration/vault.md)

### Fixed

- Re-adding a checker for the same retired certificate reuses its existing asset and matching certificate record when the match is unambiguous. The certificate remains retired.

### Security

- Core Alpine dashboard and worker images require patched BusyBox packages, including the fix for CVE-2026-38753. Rebuild custom images to pick up the updated packages.

## [0.22.0] - 2026-12-17

### Added

- **Provider sync diagnostics.** Open a failed or partial run for recovery guidance. Give your administrator the Run ID to correlate the scan or import request with worker logs. See [Auto-sync](docs/AUTO_SYNC.md).
- Workspaces can choose the weekly digest delivery day in **Alert Preferences**. Monday remains the default, and the worker checks hourly. **Operator action:** If a custom cron previously sent on another day, select that day for each affected workspace after upgrading. [Upgrade guidance](docs/UPGRADE.md#weekly-digest-schedules)
- **Solo CertOps confirmation.** Self-hosted installations can enable solo confirmation for eligible certificate jobs when workspace **Job approval** is off. It defaults to off. [Configuration](docs/CONFIGURATION.md#certops-job-approval)
- **Alert requeue diagnostics.** Control Center shows a request reference after requeuing eligible alerts. Use it to trace the delivery outcome. See [Verify an alert](docs/FIRST_ASSET.md#4-verify-an-alert).
- Compare a certificate’s SHA-256 fingerprint in the browser. Jobs show approval, scheduling and agent contact before the first pickup.
- Managers can open **Renew** from eligible local deployments and review the agent, IIS binding or file paths and reload services before submitting. Approvers see the domain, assigned agent and destinations recorded on the renewal job. Windows Store settings are separate from agent issuance. Check each HTTPS hostname separately to confirm the certificate clients receive.

### Changed

- **Windows Certificate Store without IIS.** AD CS issuance, recovery and read-only verification, plus ACME issuance, are now qualified on Windows Server 2019 and 2025 (AMD64, en-US) with RSA 2048. Use the [signed generic agent with system Node.js](docs/certops/agent/install-windows.md). Both systems recovered the original certificate. The interruption just before the AD CS receipt was saved was simulated locally.
- **Compose recovery.** Rehearse a host restart and a separate backup restore with the matching deployment configuration and encryption keys. [VM recovery guide](docs/INSTALL_COMPOSE.md#recover-a-single-vm-after-host-failure)

### Fixed

- Token inventory results, totals, and filters respect current workspace membership. Removing a member revokes access to that workspace inventory.
- SSO bootstrap preserves saved claim mapping and provider security settings when the manifest omits them. Explicit replacements and resets still apply.
- Open certificate details refresh the last renewal status even after rotation. Follow **Open current certificate** to inspect the new fingerprint. The original import fingerprint is labeled as historical.
- The Jobs list refreshes when the agent log finishes, even while the job dialog stays open.
- Restarted CertOps agents refresh their capabilities before claiming work so the first job can stream logs. Job output explains when streaming was unavailable because the capability was missing or stale.
- The Windows agent removes the used bootstrap token and its ID from the service registry when the configuration path contains non-ASCII characters. Recovery after an interrupted upgrade also preserves non-ASCII service paths.
- Set up automatic renewal for a discovered IIS SNI certificate using the DNS name declared by its owning Windows agent.

### Security

- **Container runtimes.** Rebuild and upgrade Core images with Node.js 22.24.0 to receive runtime security fixes.
- **API and agent builds.** Rebuilt the API discovery component with Go 1.26.12 and `golang.org/x/net` 0.64.0. The Linux revocation helpers and Windows agent binaries also use Go 1.26.12. **Operator action:** upgrade the API image and agent packages to pick up the updates.

## [0.21.1] - 2026-12-11

### Fixed

- Standalone Helm installs generate an API-only SSO keyring and preserve it on upgrade. Keep the original keyring when upgrading an SSO installation. [Helm keyring setup](deploy/helm/README.md#sso-keyring)
- New external PostgreSQL installs require the database password or an existing Secret.
- SSO callback URLs work with API URLs ending in `/api`. Compose forwards optional SSO settings and provides separate OIDC and SAML bootstrap examples.
- Bulk alert retries use the authorized workspace.

### Documentation

- The Certificate Management setting and Vault rollout guide explain which actions require a different approver even when workspace Job approval is off. [Vault rollout guide](docs/certops/vault-first-distribution.md)

## [0.21.0] - 2026-12-09

### Added

- **Windows agent verification.** Stable releases include `windows-authenticode.json` with the generic agent archive and checksum. Use it to verify the archive and each Windows executable and PowerShell script before installation. Windows installation uses system Node.js. The guided Windows setup commands verify this receipt before extraction. See [Verify the archive](docs/certops/agent/install-windows.md#verify-the-archive).

- **Signed Windows agent pilot.** The amd64 pilot bundles Node.js 24.22.3 with its upstream signature. The TokenTimer executables and PowerShell scripts inside the archive and the separate `tokentimer-agent-launcher.exe` carry Authenticode signatures. The launcher verifies the archive and SBOM against a signed inventory. The final pilot pair remains under qualification. **Operator guidance:** use the generic archive with system Node.js for production. See the [Windows installation guide](docs/certops/agent/install-windows.md).

- **Windows Store issuance and recovery.** Qualified agents install certificates with protected keys in `LocalMachine\My` without requiring IIS. New Store registrations track expiry with automatic renewal off by default. **Operator action:** enable a Store profile on the owning registration. If that profile is already attached and renewal is still off, save it again to turn renewal on. Opt in each IIS binding that should update, up to 32 per Store registration. Consent follows the observed listener address. Existing sets above 32 pause IIS updates while Store renewal continues. Verify the certificate the service serves. Native AMD64 agents advertise `windows-store-only-adcs-v1`, `adcs-store-proof-only-v1`, `windows-store-only-acme-v1`, and `windows-store-iis-consumers-v1` (qualified on Windows Server 2022; Server 2019 and Server 2025 Store campaigns remain unexecuted). Upgrade the agent and confirm the registration lists the capability before Store-only work. Install a private ACME intermediate into `LocalMachine\CA` before accepting a leaf-plus-intermediate PEM; otherwise `certreq -accept` fails with `CERT_E_CHAINING` (`0x800b010a`). Operators can request verification of an uncertain installation on its original agent and retry a failed installation with the issued certificate and protected key. In CertOps Renewals, the Enrollments list offers **Retry installation**, **Verify installation** (proof only, no reinstall) and **Recover enrollment**; the enrollment list response now includes `currentJobId`. Guided setup asks for the Windows destination: **Windows Certificate Store only** needs no IIS site or binding and completes once the certificate is verified in `LocalMachine\My`, with automatic renewal left off; the IIS choice keeps the existing binding path. See [Windows Store renewal](docs/certops/agent/adcs.md#operator-sequence).

- **ACME directory check and AD CS preflight.** Workspace managers can check API reachability and advertised capabilities before setting up issuance. Due renewals request a fresh CA check as needed and retry temporary failures. The issuer page shows check readiness, the next retry, and the action required for blockers. Critical preflight notifications open the affected issuer in CertOps Renewals. See [ACME configuration](docs/certops/agent/dns-and-acme.md#check-an-acme-directory) and [automatic preflight refresh](docs/certops/agent/adcs.md#automatic-preflight-refresh).

- **Shared outbound policy.** Set `OUTBOUND_ALLOWLIST` to restrict Core API and worker connections to approved hosts. Set `OFFLINE_MODE=true` to deny supported outbound connections when the list is empty. Both controls default to off. Domain discovery is unavailable while the policy is enabled. See [configuration](docs/CONFIGURATION.md).

- **Single sign-on.** Configure one active OIDC or SAML provider per installation and map groups to roles. Back up the database and keyring and keep a local recovery administrator. **Operator guidance:** Strict membership sync is off by default. An unmapped user can then join the default workspace as Manager or become its owner if sign-in creates it. Allow private IdP addresses with `SSO_ALLOWED_IDP_CIDRS`. Local-account linking requires `SSO_ALLOW_AUTO_LINK_LOCAL_ACCOUNTS`. Compose forwards it and `SSO_STRICT_MEMBERSHIP_SYNC` to the API; leave both unset so System Settings stays editable. See [Authentication](docs/AUTHENTICATION.md#single-sign-on).

- **OpenBao inventory import.** Import tokens can scan OpenBao KV v2 and PKI with a read-only token or AppRole, using the same inventory scanner as Vault. OpenBao 2.4.1 was verified. See [Import OpenBao inventory](docs/OPENBAO.md).

- **Observed certificate revocation.** Windows and Linux agents report leaf and issuing-CA revocation through OCSP and HTTP(S) CRLs, including delta CRLs. Unavailable checks retain the last verified finding. Managers can filter the observation history for a registration in certificate details. **Operator action:** allow the responder origins in `observedRevocation.allowedOrigins`. New installer configurations enable monitoring with an empty allowlist. Existing configurations without an `observedRevocation` block remain off. LDAP-only CRLs remain unsupported. Known revocation of a certificate or its issuing CA blocks certificate rollouts and CA trust distribution. Trust removal remains available. Upgrade agents and keep the control plane reachable for the final check before trust installation. See [agent configuration](docs/certops/agent/configuration.md) and [trust and key rotation](docs/certops/agent/trust-and-key-rotation.md).

### Changed

- **GitHub and GitLab auto-sync.** Scheduled scans now use the dashboard limit of 2,000 by default. Set `AUTO_SYNC_MAX_ITEMS` through Helm or Compose to override saved limits across the deployment. See [Auto-sync](docs/AUTO_SYNC.md#enable-a-schedule).

- **Certificate jobs and inventory.** Workspace managers can cancel eligible agent jobs in the job view. Pending distribution policy approvals stay on the distribution lifecycle and cannot be cancelled from the job view. If a real job may already have changed the host, the timeline flags the uncertain outcome for verification before retrying. A certificate can show several key places, such as the local agent, the OS store, and IIS. Distribution appears after the workspace has a published version and stays blank when every assigned host is current. Agents on those hosts retrieve and install the certificate. Sorting Renewal puts automatic renewal first. A certificate with no recorded key place stays with the certificates that are not automatic. **Operator guidance:** choose job timeline order under Preferences, Appearance. The browser remembers the choice. It is not stored on the server. See the [job timeline guide](docs/certops/executor-api.md#8-timeline-in-the-dashboard).

- **Agent runtime, installer, and database.** Apply migrations 115 through 129 together with this API, worker, and dashboard before using the CertOps and single sign-on changes. Linux and classic Windows installs enforce Node.js `>=22.0.0 <25.0.0`. The Windows service preserves explicitly configured CA settings. **Operator action:** a classic reinstall stops when machine `NODE_OPTIONS` contains CA settings. Set per-service trust before retrying. Set `caBundlePath` for a private API CA and configure private CA trust separately for the ACME client and DNS hook. Classic installs preserve enrolled identity. A controlled reinstall requires verified restored state and leaves the service disabled for inspection. If the installer reports `recovery_required`, preserve the staging files and contact support before retrying. A queued renewal for an old site and port identity stays unclaimed when the agent sees only a specific listener address. Explicit-IP reassociation is not available: leave that renewal on its wildcard or SNI target. The IIS opt-in list shows each binding's listener address. See the [Windows installer](docs/certops/agent/install-windows.md) and [Windows maintenance](docs/certops/windows-maintenance.md).

- **Audit, diagnostics, and delivery records.** CertOps audit details show issuer and template information, certificate fingerprints, and registration and renewal profile changes. Signed-in users can share dashboard error references with their administrator. Reports record only the error category and dashboard area. Certificate distribution rollout and approval references connect the API and CertOps worker logs. When some webhook endpoints succeed and others fail, `ALERT_PARTIAL_SUCCESS` records `failed_webhook_count` and the saved `queue_status` without webhook error text. Detailed creation metrics can include verified expiry for new inventory. **Operator guidance:** allow and select `expiration` to include the date or time in creation alerts. See the [CertOps audit reference](docs/certops/audit-events.md) and the [auto-sync metrics guide](docs/AUTO_SYNC.md#asset-expiration-labels).

### Fixed

- **GitLab inventory cleanup.** When the built-in filter excludes personal access tokens, cleanup preserves PAT inventory and can still clean up other eligible item types. Turn off the filter and run a fresh scan with the required GitLab permissions to clean up PATs.

- **Weekly digest delivery.** A Monday run in the scheduler's timezone can deliver or retry a digest during the workspace's configured delivery window. See [worker schedules](apps/worker/queue-architecture.md#default-schedules).
- **Integration discovery and cleanup.** GitLab and GitHub scans follow additional pages, including GitHub Actions secrets. Scopes with failed or invalid list results are ineligible for cleanup. Auto-sync retains existing associations when a requested scope is incomplete, and one-time imports skip cleanup when an item fails to import.
- **Manual certificate renewals.** Retrying the same request in an open dialog returns the original job if it was already created.

### Security

- Updated the Windows AD CS chain helper's Go dependency to remediate [GO-2026-5024](https://pkg.go.dev/vuln/GO-2026-5024). Updated the API's XML parser dependency to remediate [GHSA-474x-hrwr-fgx4](https://github.com/advisories/GHSA-474x-hrwr-fgx4).
- **Container runtimes.** Upgrade Core images to Node.js 22.23.5 and rebuild subfinder and the Linux revocation helpers with Go 1.26.11. Core container images require Alpine OpenSSL runtime libraries 3.5.10-r0 or newer and BusyBox runtime packages 1.37.0-r31 or newer. [Node.js security release](https://nodejs.org/en/blog/release/v22.23.5) · [Go release history](https://go.dev/doc/devel/release)

## [0.20.0] - 2026-11-19

### Added

- **Import filters across providers.** AWS, Azure Key Vault, Entra ID and GCP expose include/exclude rules for name, description and location, with exact or regex matching. Excluding inventory does not silence its alerts; contact groups, preferences and alert controls remain separate.
- **Separate Entra managed identities.** Scan all identities (default), exclude managed identities, or scan only managed identities, covering both assigned types. Managed credentials use `azure-ad:managedIdentities/...` locations without changing source identity; saved location rules also match the old path. **Operator guidance:** keep cleanup off on the first run when changing filters or identity mode. Verify inventory and alert associations before enabling it. See the [import and sync guide](docs/AUTO_SYNC.md).
- **GitLab PAT owner metrics.** Detailed auto-sync metrics can include a best-effort `owner_username` for newly imported GitLab PATs. **Operator guidance:** the label is off by default. Allow and select it only when metrics readers may see usernames. Apply migration 111 with matching API and dashboard versions. See the [auto-sync metrics guide](docs/AUTO_SYNC.md#gitlab-pat-owner-labels).
- **Certificate distribution.** Run reviewed, exact-version rollouts to Linux through Vault or OpenBao KV v2, or Azure Key Vault Secrets, with canary controls, verification and recovery. Retention is report-only. Exact-version Vault/OpenBao cleanup, shared Windows/IIS deployment and independent Linux staging remain disabled. **Operator action:** apply migrations through 114, upgrade the API, workers and all distribution agents together, and obtain fresh independent review of distribution authorizations after migration 97. See the [distribution guide](docs/certops/distribution-lifecycle.md).

- **Verified workspace-member recipients.** Contacts matching a current member's exact verified email can receive workspace notifications without another confirmation. Membership removal or lost mailbox proof ends this eligibility; explicit refusals still apply. Self-hosted verification remains off by default; use `shadow` to observe eligibility before enabling `enforce`.

### Changed

- **Certificate dashboard.** Distinguish same-name certificates by fingerprint and observed Windows use, inspect existing management events by certificate and period, and run a signed no-op simulation from the job form. AD CS issuer choices refresh immediately after confirmation.

- **Operator action:** `TRUST_PROXY_HOPS` now defaults to `0` instead of `2` for deployments that relied on the previous default. Before upgrading a proxied deployment, set it to the actual number of trusted HTTP proxy hops; restrict direct API access and ensure proxies sanitize forwarding headers. Otherwise client IP rate limits and HTTPS callback detection can be incorrect. See [configuration](docs/CONFIGURATION.md).

- **MCP contact creation.** When recipient verification is enforced, the response reports confirmation status for each email or WhatsApp destination. Creating a contact does not send an invitation.

- **Short-lived certificate renewal.** The default renewal window adapts to certificate lifetime; profile and deployment overrides take priority. AD CS profiles can inherit the default. **Operator guidance:** clients consuming `renewBeforeDays` must accept fractional values; schedule sweeps and jobs to fit the remaining lifetime.

- **Microsoft Teams alerts.** Alerts, weekly digests, and webhook tests use Adaptive Cards. **Operator action:** use a Teams Workflows webhook and confirm the card appears; retain any required proxy settings.

- **Dashboard usability.** Review recipient confirmations in a dedicated dialog, with clearer setup guidance and recovery states throughout the dashboard.

### Fixed

- **AD CS renewal schedule.** Valid native AD CS profiles no longer appear as incomplete in upcoming renewals, and CA-capacity waits remain visible.

- **AD CS enrollment.** Two registrations of the same IIS binding on one agent cannot start overlapping enrollments. An automatic renewal also skips a certificate already replaced on that binding. Attach the profile to the IIS binding only. See the [AD CS guide](docs/certops/agent/adcs.md).

- **Windows IIS wildcard deployments.** The agent checks for competing IP bindings before updating a wildcard. **Operator guidance:** if the update is blocked, review the competing bindings and verify what each IP serves before retrying. See [Windows maintenance](docs/certops/windows-maintenance.md).

- **Certificate management.** Deriving a renewal profile preserves tracking-only mode. Deleting a former certificate manager clears their attribution from closed management periods while retaining the history.

- **Webhook proxy delivery.** HTTP and HTTPS webhook requests use the configured proxy correctly when `NODE_USE_ENV_PROXY=1`, without being sent through the proxy twice.

- **API logging.** Successful health and metrics probes no longer generate completion logs; failed probes remain logged with their matching `X-Request-Id`. Background logs no longer inherit an unrelated request ID after its response ends.

- **GitLab PAT imports.** Incomplete scans, including incomplete owner classification, cannot trigger inventory cleanup.

### Security

- **MCP HTTP dependency.** Update `@hono/node-server` to 2.1.8 to address upstream security advisories. **Operator action:** upgrade API images that serve remote MCP. [GitHub advisories](https://github.com/advisories/GHSA-qv5m-9pm6-hqp3), [proxy path handling advisory](https://github.com/advisories/GHSA-jpvv-r467-5p4w).

## [0.19.1] - 2026-11-06

### Fixed

- **Helm example ingress routes.** Recipient verification and Twilio inbound requests now reach the API when using the external database or full test example. **Operator action:** reapply the updated example values if you use either ingress configuration.

### Security

- **Subfinder dependencies.** Update Brotli and zstd to address denial-of-service vulnerabilities ([GO-2026-6888](https://osv.dev/vulnerability/GO-2026-6888), [GO-2026-6865](https://osv.dev/vulnerability/GO-2026-6865)). **Operator action:** upgrade API images that include subfinder.

## [0.19.0] - 2026-11-06

### Added

- **MCP assistant access.** Connect by URL and browser sign-in without Node; the local adapter is optional. Inspect inventory and certificate state, or grant reviewed inventory updates, contact and webhook setup, viewer invitations, and ACME issuance and renewal requests. Certificate jobs follow workspace **Job approval**. Connections default to 30 days, with longer or explicitly acknowledged non-expiring access available. **Operator guidance:** MCP deployment flags default off; configure HTTPS access and grant only the permissions needed. Remote clients must support dynamic registration. See the visual [setup guide](https://tokentimer.ch/docs/api/mcp-setup).

- **Global auto-sync overrides.** System Settings can force metric exposure/labels and the monitoring group independently across all integrations. Managed controls prevent local changes; a Configured badge identifies active overrides. Otherwise, connections keep their saved choices. Import forms use consistent typography and structured run history. Environment values retain priority; extra asset labels default off and increase series/alert cardinality. Names/scopes cover future creations; existing provider counters stay unchanged. **Operator action:** apply migrations 81–82 with matching API/dashboard code.

- **API request correlation.** Responses include a generated `X-Request-Id` that matches `correlationId` in request-scoped API logs and completion records. Use it when reporting API failures; incoming request IDs are replaced to prevent forged or sensitive values from entering logs. Dashboard API errors display the matching request reference when available. Worker propagation remains follow-up work.

- **Recipient confirmation before workspace email and WhatsApp alerts.** Cloud requires consent; self-hosted delivery keeps verification off until enabled. **Operator action:** run the standard migrations before matching API/worker images; canonical main uses 84 for recipient verification and 85 for digest claims. Supported preview histories retain applied versions and timestamps. Set `RECIPIENT_FINGERPRINT_SECRET` and `PUBLIC_BASE_URL` or `API_URL` before invitations, then switch self-hosted to `enforce` after recipients confirm. Existing contacts remain unverified. Retries follow current contact routing and retain successful deliveries. Bulk requeue retries repaired webhook endpoints. Uncertain provider outcomes can delay retries, and SMTP cannot guarantee exactly-once delivery. See [recipient verification](docs/recipient-verification.md) for setup, limits and recovery.

- **PagerDuty incident actions.** Managers can acknowledge or resolve incidents from the token details. Resolve asks for a reason. TokenTimer also resolves the expiry incident after confirmed managed-certificate revocation or decommissioning. A pending or failed action leaves the incident open. See [PagerDuty setup](docs/PAGERDUTY.md).

### Fixed

- **Approved jobs remain discoverable while queued.** The Jobs filter **Approved (queued)** includes human-approved jobs waiting for an agent, with matching pagination totals.
- **Setup invitations respect workspace access.** Viewer and unresolved-role sessions keep management controls hidden. Setup copy describes the asset/site alert inventory rather than declaring the whole workspace empty.

- **Rollout authorization follows current workspace authority.** **Operator action:** apply migration 98 with matching API and worker images. Request a new rollout and, if required, fresh approval to continue pre-upgrade work; changes to manager membership, workspace ownership, pause state or approval policy also require a new request. Existing deployment evidence is retained.

- **Vault material setup** can recover after a failed publication and explains when the selected consumer needs an active assignment before installed material can be verified.

- Windows discovery reports non-SNI IIS sites with host headers that share an HTTP.sys certificate binding and distinguishes SNI sites when IIS binding metadata is available. **Operator action:** update affected Windows agents and install IIS Management Scripts and Tools.

- **AD CS on localized Windows agents.** Issuer preflight now returns the CA certificates needed for key confirmation on German and French hosts. **Operator action:** update affected Windows agents.

- **Alert dates and times stay correct on non-UTC API hosts.** The alert queue and asset delivery state preserve calendar due dates and the actual update, retry and delivery-attempt timestamps.
- **AD CS profile reattachment works after stopping management.** Creating a profile can attach it to the same certificate and start a new management period while keeping its history. The certificate must still be in inventory.

### Security

- Browser request and response diagnostics redact deeply nested metadata instead of returning unfiltered values at the nesting limit. **Operator guidance:** update the dashboard on development, staging and localhost installations where browser diagnostics are enabled.

## [0.18.2] - 2026-10-27

### Added

- **Auto-sync metrics survive restarts and cleanup.** API `/metrics` exposes durable creation and run-outcome totals, last-attempt and last-success timestamps, and enabled-connection counts by provider. Opt-in alerts cover creations, failed runs and stale activity. **Operator guidance:** apply migrations 79–80, establish a Prometheus baseline, and scrape one stable API target per database; do not sum replica copies. Historical activity is not backfilled.

### Fixed

- **Certificate retirement and renewal remain safe.** Retirement closes management periods while allowing the bound terminal key cleanup to finish. Discovered certificates with typed DNS names renew without duplicate SANs. **Operator action:** after observing a replacement for a retired certificate, use **Re-add management** to select its renewal configuration.
- **Vault setup supports consumer registration and recovery.** Create a bootstrap token for each new consumer and resume paused rollouts in the guide. Progress follows the selected group and current version, including active consumers assigned outside the guide; file-only completion confirms installation without claiming live verification. Retrying a deployment refreshes its timeline and agent output; certificate-trust and network failures retain their diagnostic classifications.
- **Workspace managers can complete AD CS setup and manage renewal profiles.** Disabled setup goals explain the required role; workspace members also appear on initial load without switching workspaces.
- **Linux agent reload and trust maintenance are more reliable.** The installer rejects legacy polkit backends that cannot enforce scoped service grants before changing an installation. Debian trust-anchor revoke uses the configured `--fresh` profile. **Operator guidance:** service reload requires a host with polkit 0.106 or later and JavaScript-rule support; use a compatible host or file-only delivery, and update affected agents.
- **GitHub and GitLab connections can be enabled after a successful scan**, including an empty result. Changing credentials or scope requires a fresh scan; failed or late scans cannot reuse prior approval.
- **Expiry dates remain consistent across timezones and daylight-saving changes.** Date-only values retain their stated calendar date, and relative labels, sorting and filters count calendar days.

### Security

- **Dashboard images include patched curl packages** for CVE-2026-92392. **Operator action:** upgrade and redeploy the dashboard image; rebuild custom images.

## [0.18.1] - 2026-10-26

### Added

- **Vault setup stays in the guide, with file-only delivery.** Send signed agent checks, assign consumers, copy their returned configuration revisions, and deploy a published version from the setup guide without running TokenTimer API commands in a terminal. Choose file distribution alone or also reload NGINX, Apache or HAProxy; file-only completion confirms installation and does not claim live TLS verification. The guide shows each deployment's evidence, and starting over creates a fresh publication attempt while keeping existing records. **Operator action:** apply migration 78 and deploy matching API/worker and consumer agents before using file-only delivery; older agents reject that policy before any change is made.

### Fixed

- **Restarted setup guides can run a new signed test.** A fresh setup no longer reuses another attempt's job request. New steps open at their heading, and background status refreshes keep your reading position.
- **AD CS setup stays in the guide after CA pinning.** Run the fresh CA/template check on the selected Windows agent inline; renewal setup waits for the post-pin check instead of sending you to Renewals.
- **Vault rollouts honor Job approval.** With workspace approval off, a single operator can start a rollout and its consumer deployments without a second account. Explicit per-request approval remains available; workspace-forced approval still requires another authorized user. Existing pending approvals are preserved. Settings and operator guidance clarify that enabling Job approval also holds scheduled renewal jobs, and that publishing a renewed certificate does not automatically request a consumer rollout.

## [0.18.0] - 2026-10-25

### Added

- **Guided setup at `/onboarding`.** A setup guide from the welcome modal, banner or Preferences covers website monitoring, assets, imports, alerts, and CertOps observe/automate (Linux, Windows, Kubernetes, AD CS, Vault). CertOps settings show a quickstart card. Progress is stored in `onboarding_sessions` (migration 77). The automate DNS step lists every production agent DNS-01 provider with credential examples. Subdomain discovery needs `subfinder` (bundled in the API image; otherwise `SUBFINDER_BIN` / `PATH`, or `503 DOMAIN_CHECKER_TOOL_MISSING`). Compose forwards the `DOMAIN_CHECKER_*` settings to the API.
- **Shared certificate distribution through customer Vault.** Publish immutable certificate versions to assigned Linux consumers (ordinary, SAN and wildcard). Private keys stay customer-local. Status is on Renewals; AD CS enrollment is a separate Windows/IIS path.
- **AD CS enrollment for Windows/IIS.** Agents enroll and renew only under explicit local CA, template, DNS and algorithm permissions. Issuers and profiles are managed on Renewals. Inventory renewal status recognizes native AD CS profiles (no ACME fields required). One open enrollment per certificate (`409 CERTOPS_ENROLLMENT_OPEN` on conflict). **Operator action:** upgrade API and agents together; configure `dnsScopes` and `keyAlgorithms` before enabling. Outside qualified scope: domain controllers, Windows Server 2016 and earlier, offline-root hierarchies ([AD CS guide](docs/certops/agent/adcs.md#qualification-scope)).
- **Agent output console.** Managers and admins can follow secret-filtered job output. **Operator action:** migration 69; keep the `certops` worker scheduled for log cleanup. `CERTOPS_AGENT_LOG_RETENTION_DAYS` (default `30`; `0` disables), `CERTOPS_AGENT_LOG_DAILY_BYTES` (default unlimited), `TT_AGENT_LOG_STREAM=off` per agent. See [configuration](docs/CONFIGURATION.md#certops-maintenance-sweeps-worker).
- **Alert groups on auto-sync.** `scan_params.contactGroupIds` assigns groups to assets a sync creates; existing assets keep their groups.

### Changed

- **Windows ACME requires fresh keys.** Explicit reuse fails with `WINDOWS_ACME_KEY_REUSE_UNSUPPORTED`. **Operator action:** set `keyRotationPolicy.rotateOnRenew=true` on existing Windows profiles. Linux key reuse is unchanged.
- **Upgrade API before agents that advertise executable capabilities on heartbeat.** Older APIs reject the new heartbeat fields. Agents also stop ACME clients after lease loss, expiry or timeout.
- **Revoked and decommissioned certificates** stay visible when observed but leave active counts and renewal. Retirement does not revoke at the CA or remove installed copies. Decommissioning is refused (`CERTOPS_MUTATION_RUNNING`) while an install-capable job is running. Retiring a certificate that an endpoint checker still serves lists those URLs and can remove the checker in one step.

### Fixed

- **A failed first issuance no longer locks its certificate path.** A later retry with a new idempotency key can reuse the abandoned order; competing retries that wait on the path lock recheck abandonment before admitting another job. A path still in use returns `409 CERTOPS_CERTIFICATE_PATH_IN_USE`.
- **Linux DNS-01 under the packaged systemd unit.** Propagation checks keep configured resolvers when the unit blocks interface listing. **Operator action:** upgrade Linux agents that use DNS-01.
- **Non-English Windows hosts.** Discovery, IIS deployment and retention no longer depend on localized command output. **Operator action:** upgrade affected agents; ensure Windows PowerShell 5.1; review TLS on previously renewed IIS bindings with `netsh http show sslcert`.
- **Certificate alerts after renewals and discovery.** Fingerprints and expiry windows stay current. **Operator action:** pause old workers, apply migration 73, deploy matching API/worker images, then resume.
- **`install-agent.sh` is executable in the release tarball again.** Re-running with `--reload-service` merges polkit grants instead of dropping them (`--replace-reload-services` for an authoritative list).

### Security

- **Integration base URLs refuse private addresses** (`400 INTEGRATION_PRIVATE_ADDRESS_BLOCKED`) for Vault, GitLab, GitHub and Azure Key Vault. **Operator action:** for a self-hosted instance on a private network, set `INTEGRATION_ALLOW_PRIVATE_IPS=true` (Helm `config.integrationAllowPrivateIps`).
- Windows private-key staging, backup and custody use restricted ACLs; certificate backups cannot escape allowed paths through symlinks or junctions. **Operator action:** redeploy existing filesystem certificate/key pairs to repair permissions; unpack releases into an ordinary directory.
- DNS provider errors redact reflected credentials. **Operator guidance:** upgrade agents using Azure DNS, Google Cloud DNS, Route 53, OVH or Exoscale and review retained provider-error logs.
- API image `subfinder` dependencies address Critical/High HTTP/2 findings, including [GO-2026-6612](https://pkg.go.dev/vuln/GO-2026-6612). **Operator action:** rebuild the API image.

## [0.17.3] - 2026-10-08

### Added

- `GET /api/csrf-token` is capped per client IP (60 requests per 15 minutes in production, 1000 in development and test). Over the cap it returns `429` with code `CSRF_TOKEN_RATE_LIMITED` and `Retry-After`. **Operator action:** if many users share one egress IP, raise `CSRF_TOKEN_RATE_LIMIT_MAX` or `CSRF_TOKEN_RATE_LIMIT_WINDOW_MS`. Compose forwards both on `api`; Helm uses `config.csrfTokenRateLimitMax` / `config.csrfTokenRateLimitWindowMs`.
- Release images (`tokentimer-core-api`, `-worker`, `-dashboard`, `-k8s-controller`) are signed with Cosign keyless signing through GitHub Actions OIDC. **Operator guidance:** verify a digest with `cosign verify` as shown in `deploy/helm/README.md`.

### Changed

- Inventory token names and auto-sync configuration names accept 1–255 characters (previously 3–100 for token names and 1–100 for auto-sync names). Related identity fields such as issuer, serial, and vendor also allow 255 characters. Integration import now rejects angle brackets in names the same way create/update do, instead of HTML-escaping them into storage. **Operator action:** apply migration 67 (`inventory_and_auto_sync_name_length`) before deploying API or worker processes that accept 255-character names. Names that are only whitespace (including tabs and newlines) become `unnamed`; other names are not rewritten. The new CHECKs are validated after commit without an exclusive write lock, and an interrupted validation is retried on the next migration run.
- The multiple auto-sync configurations activation in System settings names the worker floor explicitly: no auto-sync worker older than 0.17.0 may still be running.

### Fixed

- Helm: `twilio.webhookRateLimitWindowMs` / `twilio.webhookRateLimitMax` set as unquoted YAML numbers of 1000000 or more rendered in exponent form (`1.8e+06`), which the API read as 1. They now render as plain integers, and the chart schema rejects zero, negative or non-numeric values.

### Security

- `proxy-addr` 2.0.7 → 2.0.8 ([GHSA-jqcg-44mw-7w3h](https://github.com/advisories/GHSA-jqcg-44mw-7w3h), CVE-2026-90711): IPv4-mapped IPv6 trust subnets matched every IPv4 client, letting it spoof `X-Forwarded-For`. Core configures `trust proxy` as a hop count (`TRUST_PROXY_HOPS`), which this advisory does not affect.
- Alpine-based images (`tokentimer-core-api`, `-worker`, `-dashboard`, `-k8s-controller`) require `zlib` 1.3.2-r1 or newer (CVE-2026-85091, High).

## [0.17.2] - 2026-10-05

### Added

- **System settings** lets a system administrator activate multiple auto-sync configurations per provider. The Import tokens error links to that control, which is hidden after activation. **Operator action:** deploy the current API and fencing-aware worker image, drain older workers, then make both attestations in System settings before enabling this irreversible capability. Helm values cannot enable it.

### Fixed

- **Kubernetes controller provisioning** admits only one concurrent command poller, preserving the command attempt and lease for the winning controller.
- **Certificate details** use the same enclosed cards for Notes and Job history as other token details. Selecting a certificate inventory row opens its details without intercepting its action controls.

## [0.17.1] - 2026-10-04

### Fixed

- Badges share readable sizing and theme-aware colors across the dashboard, including CertOps certificates, renewals, jobs and agents. Certificate lifecycle colors remain independent of expiry; details show the countdown once, with severity colors in both light and dark themes.
- Tokens linked to different certificate fingerprints no longer combine certificate details or choose a retirement target automatically. Select the certificate in CertOps; linked tokens remain protected from permanent deletion.

## [0.17.0] - 2026-10-04

### Added

- CertOps shows one certificate per workspace SHA-256 fingerprint across endpoints, agents and imports. Certificate details combine linked token fields with observed locations and management history; long references wrap and expiry uses severity colors. Linked public details and Notes remain available after management ends or the source rotates.
- Management is source-specific: Stop managing closes a period permanently; explicit re-add creates a new period with selected renewal settings. Endpoint removal and recreation preserve history and reuse the certificate identity.
- Revocation and decommissioning remain attached to the fingerprint through rotation. Fresh service-use evidence blocks decommissioning; stored copies or uncertain visibility require acknowledgment and a reason. Recording revocation does not contact the CA. Retired certificates still observed remain visible.
- Quota counts each fingerprint with an open management period once, regardless of lifecycle. Closing the final period releases its unit; existing-source rotation may temporarily exceed quota while new enrollment remains blocked. Valid discoveries that cannot enroll remain visible as unmanaged observations.
- **Persistent operational incidents** (#140). Delivery and auto-sync failures remain visible in the dashboard bell until recovery, with repeated failures grouped into one open incident. Critical incidents escalate by email, capped by default at 10 per workspace per 24 hours. See [notification thresholds and limits](docs/CONFIGURATION.md#alerts-limits-and-webhooks) to configure escalation and the cap.
- **Multiple auto-sync configurations per provider and workspace** (#71, #282). Each configuration has a durable ID, editable name, independent schedule and health, paginated run history, and immutable token association history. Shared source assets remain one inventory row across overlapping configurations. Migration 61 preserves configuration IDs and leaves unproven legacy ownership unmanaged. Details show auto-sync controls only for assets with provenance; connection errors appear beneath their forms, and disabled configurations retain management navigation.
- **CertOps operator-supplied CSR workflow** (#245). Managers can upload and export a public CSR, import the signed public certificate, review issued-name changes, and complete installation through a matching observation or audited manual attestation. CSR controls live in the CertOps Certificates tab, including a viewport-sized dialog. The workflow preserves certificate identity and deployment history; private keys and key packages remain rejected. Database migration 60 adds the workflow records.

### Changed

- **Operator action:** back up the database and matching secrets, apply additive identity migrations 62–66, and upgrade API, workers and ingestion together before enabling lifecycle actions. Drain old automation and prevent lifecycle writes during the upgrade. Legacy retirement requests require an identity precondition; ambiguous historical retirement evidence remains available for review. See [fingerprint inventory upgrade guidance](docs/CONFIGURATION.md#upgrading-to-fingerprint-inventory).
- Auto-sync imports and cleanup use renewable leases, database generation/version fences, and positively complete scan scopes. Failed or partial scans retain associations; cleanup deletes only auto-sync-created inventory with no remaining associations. Manual imports adopt existing tokens as unmanaged, and deleting a configuration retains otherwise orphaned inventory with provenance.
- **Operator action:** activate duplicate configurations as a system administrator after old workers are drained and the new images are verified. Activation rejects legacy unfenced scans/imports; older API/worker images must not rejoin afterward. Roll forward or recover a pre-activation backup.

### Fixed

- Preserve Vault permission and forward-proxy rejection status without retrying a 403 as token expiry.
- GitLab rejects invalid credentials, redirects and invalid instance responses before scanning inventory.
- **`GET /api/tokens` pages stay distinct when many tokens share `created_at`.** Offset 0 and 1 no longer return the same row. The list sort now ties on `id`.
- **Certificate renewal failure webhooks use provider-specific payloads** (#275). Slack, Discord, Teams, and PagerDuty receive the certificate, job, and error context with provider-appropriate escaping.

### Security

- Updated Nodemailer to 10.0.12 and `ip-address` to 10.7.2 to address [GHSA-6vj9-mwq6-2f5v](https://github.com/advisories/GHSA-6vj9-mwq6-2f5v), [GHSA-rpw4-54j3-4h4q](https://github.com/advisories/GHSA-rpw4-54j3-4h4q), and [GHSA-2vr4-cq9g-pvrc](https://github.com/advisories/GHSA-2vr4-cq9g-pvrc).
- Updated Axios to 1.20.0 to address [GHSA-c29m-xwm3-cm6r](https://github.com/advisories/GHSA-c29m-xwm3-cm6r), [GHSA-mghh-pgcx-3jjj](https://github.com/advisories/GHSA-mghh-pgcx-3jjj), and [GHSA-x97p-jq2g-jp4f](https://github.com/advisories/GHSA-x97p-jq2g-jp4f).
- API, dashboard, worker and Kubernetes controller images require Alpine `libcrypto3` and `libssl3` 3.5.9-r0 or newer, avoiding superseded OpenSSL package pins.

**Operator action:** rebuild and roll the published images with this release.

## [0.16.1] - 2026-09-17

### Fixed

- **The published worker image could not start `certops-worker.js`.** The Helm CertOps CronJob failed at import because three API modules (`replaceAssetContactGroups`, `contactGroups`, `contactGroupPluralWrites`) were required at load time but not copied into the worker image. Lease reaper, stale-agent sweep, renewal scheduler, diagnostic-agent TTL, trust-anchor reconciliation, and worker-side agent-health / renewal-failed alerts did not run. Delivery, digest, and endpoint-check workers were unaffected. **Operator action:** rebuild and roll the worker image to 0.16.1.
- **Workspaces no longer shows a disabled Invite form when `DISABLE_MANUAL_INVITES=true`.** The form is hidden; the SSO/IDM alert stays. Invite POST is still `403 MANUAL_INVITES_DISABLED`.

## [0.16.0] - 2026-09-16

### Added

- An asset (token, certificate, or CertOps agent) can belong to more than one contact group. Overlapping recipients get one live alert and one weekly digest for the unioned assets, not one message per group. Existing single-group assignments keep working. **Operator guidance:** write and read `contact_group_ids`. `contact_group_id` still returns the lex-smallest assigned group (or null for the workspace default). Generic digest webhooks keep `contact_group` and add `contact_groups`. Digest skip keys HMAC the destination with `WEEKLY_DIGEST_RECIPIENT_KEY` (else `SESSION_SECRET`). A failed digest recipient is not retried by the default Monday 09:00 job; rerun the same week.
- Inventory, token and certificate details, and Control Center split **eligibility** (should an alert fire now) from **delivery** (what happened after queue). Expired-at-import and no post-expiry threshold are eligibility reasons, not delivery failures. `GET /api/tokens/:id/alert-state`, `GET /api/tokens/:id/alert-timeline`, and `GET /api/v1/workspaces/:id/control-center/alert-eligibility-summary`.
- **Azure Key Vault and Entra inventory scans accept an Entra app** (`authMethod: client_credentials`, tenant ID, client ID, client secret) in addition to a pasted access token. TokenTimer mints `vault.azure.net/.default` or `graph.microsoft.com/.default` from `login.microsoftonline.com/{tenant}/oauth2/v2.0/token`. Commercial Azure only; national clouds are not supported. Client-credential Entra scans attribute inventory to the tenant GUID from OpenID discovery. Key Vault mints against the supplied tenant and does not call OpenID discovery. A discovery rate-limit or Microsoft outage is reported as such, not as a bad tenant. Key Vault inventory lists metadata only, so Key Vault Reader is enough. Graph inventory recommends Application.Read.All. This is not CertOps Azure DNS. **Operator guidance:** existing pasted-token configs keep working.
- Vault inventory import supports AppRole (role ID / secret ID, optional custom `authMount`, optional Vault namespace) exclusive with a static token. Client tokens refresh at 80% of `auth.lease_duration`. A downstream 403 is not retried as expiry. A failed AppRole refresh aborts the scan. A mount list that fails after login is HTTP 403 `VAULT_PERMISSION_DENIED`, not 502. Recurring use needs a reusable SecretID. Address must be `http` or `https`. For a private Vault CA, set `NODE_EXTRA_CA_CERTS` on the API. See `docs/CONFIGURATION.md` (Vault AppRole authentication).
- A Vault scan that can list a mount but cannot read some objects reports `hasErrors` / `permissionDenied` on that mount. The import UI shows a warning, not a green success badge.

### Security

- Failed AppRole login responses log status and path only, never the Vault body. Credential fields (`token`, `roleId`, `secretId`, passwords, `Authorization`) are redacted from dashboard API request logs on localhost/dev/staging.
- GitHub and GitLab cloud detection now uses the URL hostname, not a substring of the whole URL.
- Webhook provider auto-detect matches Discord, Office 365, and PagerDuty by hostname suffix, so hosts such as `notdiscord.com` are no longer treated as Discord.
- Webhook test and delivery refuse HTTP 3xx redirects. The client resolves the destination itself, blocks private/reserved answers, and connects (directly or through `HTTP_PROXY`/`HTTPS_PROXY`) to those IPs. TLS SNI and the Host header still use the original hostname. **Operator guidance:** if private-IP enforcement is on (production default) and local DNS fails, delivery is blocked instead of letting the proxy resolve the name. Trust the proxy to filter destinations only when `WEBHOOK_ALLOW_PRIVATE_IPS=true`. Worker delivery honors proxy env without `NODE_USE_ENV_PROXY`; the Test button needs `NODE_USE_ENV_PROXY=1`. `NO_PROXY` accepts `*.example.com` and `host:port`.
- The Twilio WhatsApp status webhook uses its own limiter (`TWILIO_WEBHOOK_RATE_LIMIT_WINDOW_MS`, default 60s; `TWILIO_WEBHOOK_RATE_LIMIT_MAX`, default 1200 in production) instead of the plan API limiter. This is inbound StatusCallback only; product send does not set StatusCallback. **Operator guidance:** if provider callbacks return 429 `TWILIO_WEBHOOK_RATE_LIMITED`, raise `TWILIO_WEBHOOK_RATE_LIMIT_MAX`. Helm `twilio.webhookRateLimit*` still emit when `twilio.existingSecret` is set; put the limiter keys in that secret only if you prefer them there.
- Swagger UI and the OpenAPI spec file are covered by the API rate limiter.
- Invite and contact email checks reject quoted local parts, raw internationalized domains (use punycode `xn--`), ASCII/Unicode whitespace including NBSP, control characters, and extra text around the address. Ordinary plus-addressing and leading/trailing ASCII trim still work.
- Import filter regex rules reject overlapping quantified alternatives such as `(a|aa)+`. Remaining patterns must finish a 50ms match probe at save. Each match also runs under that 50ms budget; a timeout or unsafe pattern fails closed.
- CSRF double-submit checks run on every mutating `/api` and `/auth` route except logout, worker-to-API calls, and CertOps machine-token paths. Login, register, password reset, and 2FA verify now require `X-CSRF-Token`. CSRF is on in development as well as production; `NODE_ENV=test` still skips it. **Operator action:** cookie-session clients must `GET /api/csrf-token` and send the JSON `csrfToken` as `X-CSRF-Token`. Do not copy the cookie (`x-csrf-token` or `__Host-psifi.x-csrf-token`); it is an httpOnly HMAC, not the token. Missing header is 403 `EBADCSRFTOKEN`.
- `js-yaml` is pinned to 4.3.2, clearing [GHSA-2883-xcg3-v3hh](https://github.com/advisories/GHSA-2883-xcg3-v3hh). `nodemailer` is pinned to 9.1.1, clearing [GHSA-2x7j-588g-ccc2](https://github.com/advisories/GHSA-2x7j-588g-ccc2), [GHSA-8m3c-c648-2xjj](https://github.com/advisories/GHSA-8m3c-c648-2xjj), [GHSA-cc9r-2j5m-2m83](https://github.com/advisories/GHSA-cc9r-2j5m-2m83), and [GHSA-wmmp-3585-3rmp](https://github.com/advisories/GHSA-wmmp-3585-3rmp). `sharp` is pinned to 0.35.4, clearing [GHSA-rgj7-g3m4-5g8c](https://github.com/advisories/GHSA-rgj7-g3m4-5g8c). **Operator action:** rebuild the API, worker, dashboard, and k8s-controller images.

### Fixed

- **Workspace token transfer left endpoint monitors and managed certificates in the source workspace.** `POST /api/v1/workspaces/:id/transfer-tokens` now moves those rows, plus remapped contact-group assignments, in the same transaction. A fingerprint or job idempotency collision in the destination returns 409 `TRANSFER_CONFLICT` and leaves the source unchanged. (#265)
- **CertOps admin-only controls stay visible for managers and viewers.** Trust anchors on the Agents tab keep their title and say that only workspace admins can create and manage them, instead of an empty card. Job approval on Settings says only workspace admins can enable or disable it.
- **After sign-in, the dashboard returns to the last workspace that account can still open.** Email and 2FA keep the preference, and a later OAuth landing on `/dashboard` uses the same restore. A workspace in the URL still wins. If that workspace was deleted, frozen, or the account no longer belongs to it, another accessible workspace is used. Switching accounts in the same browser does not restore the previous account's workspace. Switching workspace on the asset inventory also clears section, status, search, and category filters so the previous workspace's view does not carry over.
- **Control Center Auto-sync rows now show the integration name** (GitHub, Azure KV, and the other import providers) instead of a blank title above the schedule.
- **GitLab and GitHub scans keep a path on the instance URL.** A GitLab relative URL root such as `https://git.example.com/gitlab`, and GitHub Enterprise `https://ghe.example.com/api/v3`, is no longer dropped, so API calls go under that prefix instead of at the domain root.

## [0.15.0] - 2026-09-08

### Added

- CertOps inventory tables (certificates, agents, upcoming renewals, and renewal profiles) now sort on the server and collapse to stacked cards on a narrow screen. Opening a certificate opens a dedicated details modal instead of the generic token inspector.
- **Agent execution capability is now visible before you pin a job to an agent.** The CertOps Agents tab has a new Execution column showing whether an agent declared any executable action on its last successful claim; hovering "No capability declared" explains it can mean observe-only mode or simply an agent that hasn't polled yet. The manual-job and trust-anchor distribute/revoke modals annotate an agent option and show an inline warning when the selected agent has not declared the operation being requested, and creating a trust job against an agent that is retired or outside the accepted compatibility range is now rejected up front instead of leaving the job stuck at "Pending" forever. A trust-anchor installation stuck in a pending transition with no error now shows the same advisory reason inline instead of a bare "Pending" badge.
- The CertOps agent fleet table has a new Compatibility column showing each agent's Compatible/Outdated/Blocked state. Compatible means the agent meets this control plane; Outdated means it can still claim jobs but is more than one minor behind the latest known build; Blocked means it is below the accepted minimum and cannot claim any job until upgraded. Dummy reject-ceilings such as `99.999.999` are not shown.
- The Trust anchors panel now marks a `pending_install`/`pending_remove` row that automatic reconciliation gave up on with a "Needs attention" badge and a plain-language explanation, instead of showing it identically to one still actively retrying or leaving the raw internal reason code on screen.
- The CertOps jobs list now shows when a job needs manual reconciliation instead of only on the Audit page: a job stuck as `orphaned_unknown_effect` gets a red "Needs reconciliation" badge (previously an unlabeled gray badge), and its row shows either the recorded error or, if none was recorded, an advisory line explaining the side effects could not be confirmed. Pending and claimed jobs also say why they are waiting (assigned agent ineligible, offline, or still waiting to be claimed) instead of a bare status.
- The jobs panel and evidence timeline now show who approved or rejected a certificate job and when, using the approver's display name, instead of only the Audit page.
- **Workspace setting to always require approval before a certificate job runs.** Admins can turn on `certOpsRequireApprovalAlways` in a workspace's CertOps Settings tab (`GET`/`PUT /api/v1/workspaces/:id/certops/settings`) so every new job starts `pending_approval`, including jobs created from the dashboard, machine API tokens, bulk renew, scheduled renewal, and trust-anchor distribute or revoke. The per-job approval checkbox cannot override it. Off by default. The dashboard's manual job-creation modal shows and locks the approval checkbox as checked while the setting is on. Turning it on or off is audited (`CERTOPS_WORKSPACE_APPROVAL_POLICY_ENABLED`/`_DISABLED`), same as the existing pause/resume kill switch. A request that sets both this and the pause flag together applies them as one transaction, so a failure partway through leaves neither setting changed.
- Certificates due for renewal but waiting on their issuing CA's per-CA capacity limit now show a distinct "At CA capacity" badge and a separate, non-alarming notice in the Upcoming renewals panel, instead of looking indistinguishable from a healthy auto-renewing certificate. The capacity wait itself clears automatically once earlier renewals for that CA finish.
- **GCP scans now discover certificates alongside Secret Manager secrets.** Secrets and Certificates checkboxes on the GCP import form cover Google Cloud's Certificate Manager (global-location certificates) and Compute Engine `sslCertificates`, both global and regional load-balancer certificates. Requires granting `roles/certificatemanager.viewer` and `roles/compute.viewer` on the project, in addition to the existing `roles/secretmanager.viewer`, to the identity that minted the scan token. Obsolete-item cleanup on import covers the new certificate kinds the same way it already covers GCP secrets: a certificate kind hit by an API error, cut short by the scan's shared item budget, or missing one or more regions the Compute Engine API could not reach for this scan, is reported incomplete, never complete-and-empty, so cleanup skips it instead of deleting real certificates. A Compute Engine certificate with the same name in two different scopes (e.g. `global` and a region) is tracked as two distinct items rather than colliding into one. A failed secrets or certificate sub-scan now names the real Google reason (API not enabled, missing permission, or the token belonging to a different identity than the service account you granted) instead of axios's `Request failed with status code 403`.
- The "Deploy an agent" wizard now shows an in-product hint if the registration wait runs past the usual window, naming the likely causes (unreachable API URL, blocked outbound connection, an expired or reused bootstrap token, a mismatched CA bundle) and the per-OS command to check the agent's own logs on the target host.

### Fixed

- **Retiring a certificate as revoked or decommissioned now stops expiry and renewal-failure alerts for that certificate.** Pending renewal-failure alerts for it are dropped immediately; pending expiry alerts are dropped once no live sibling remains on the shared token. New ones are not queued, and weekly digests omit a token whose lifecycle is retired. Endpoint-down alerts are unchanged.
- **A certificate whose renewal is pinned to a real, non-retired agent that can't currently claim the job (a version/protocol compatibility block, or a declared-capability mismatch) reported the generic "no agent is currently associated with this certificate's renewal" instead of naming the pinned agent's actual problem.** The renewal-path health check now reports a distinct `assigned_agent_ineligible` reason. When the agent declared other operations (for example issue and deploy) but not renew, the summary names those operations and says this is not a renew path. The Certificates inventory now shows that badge next to the renewal state, including on a certificate that is not yet profiled but already has a deployed agent assigned.
- The fleet table's clock drift badge ignored `CERTOPS_AGENT_CLOCK_DRIFT_WARN_MS`/`CERTOPS_AGENT_CLOCK_DRIFT_ALERT_MS` and always flagged drift past its own hardcoded 5 second threshold regardless of an operator's configured values. It now reads the server-computed drift state and shows a distinct badge once drift passes the alert threshold, not just the warn threshold.

### Security

- Transitive `qs` is pinned to 6.16.0 (from 6.15.2), clearing [GHSA-x5fp-wj9c-mxmx](https://github.com/advisories/GHSA-x5fp-wj9c-mxmx) and [GHSA-4mjr-xmp4-gh2g](https://github.com/advisories/GHSA-4mjr-xmp4-gh2g). Transitive `fast-uri` is pinned to 3.1.7 (from 3.1.5), clearing the later host-confusion and SSRF advisories on that 3.x line ([GHSA-5jgf-p345-68v8](https://github.com/advisories/GHSA-5jgf-p345-68v8), [GHSA-f65p-4m7j-42xc](https://github.com/advisories/GHSA-f65p-4m7j-42xc), [GHSA-fph4-wmhf-6fwf](https://github.com/advisories/GHSA-fph4-wmhf-6fwf), [GHSA-jqff-g426-hqxp](https://github.com/advisories/GHSA-jqff-g426-hqxp)). No operator action beyond the usual image rebuild.
- The `subfinder` binary in the API image is compiled against `golang.org/x/crypto` 0.56.0 (from 0.55.0), clearing [GO-2026-6354](https://pkg.go.dev/vuln/GO-2026-6354) / CVE-2026-78662 and [GO-2026-6355](https://pkg.go.dev/vuln/GO-2026-6355) / CVE-2026-56855. Both are High SSH-channel DoS findings. TokenTimer does not run an SSH server, so the path is not reachable; the pin moves so image scans stay clean. **Operator action:** rebuild the API image.

## [0.14.2] - 2026-09-01

### Fixed

- **`distribute-trust` crashed instead of returning a tagged failure on a read-only or unwritable Linux anchors directory.** An unguarded filesystem write let an EROFS/EACCES error escape as a generic, uncategorized failure, indistinguishable from any other crash. Now returns a tagged `trust_store_not_writable` failure, matching the handling `revoke-trust` already had for the same case.
- **AlmaLinux 9 (and other RHEL-family hosts) could report a genuinely successful install as failed, then strand that anchor permanently.** `update-ca-trust extract`'s underlying `p11-kit` step calls `chmod` on the extracted directory-hash bundle, an operation that needs ownership no POSIX ACL grant can confer, so `extract` can exit non-zero even while the consolidated trust bundle is correctly regenerated and the certificate is genuinely trusted. `distribute-trust` reported that as `os_mutation_failed` regardless, and the resulting `pending_install` receipt then made every later `revoke-trust` on the same target refuse with `receipt_pending_install` - permanently, since re-running `distribute-trust` hit the identical false negative again. `distribute-trust` now re-observes the real state of the update command's own output directory (the consolidated bundle it deposits, not the input anchor file the agent itself already wrote) before trusting a non-zero exit code, reporting `installed` (with the command's output carried as a non-fatal warning) only when the certificate is genuinely present there. `revoke-trust` can additionally unwind a `pending_install` receipt already stranded by this bug on an older agent, as long as the anchor is still observably present; the refusal is unchanged when it genuinely is not.
- **Revoking a trust anchor on Debian/Ubuntu could leave dangling `/etc/ssl/certs` symlinks.** Plain `update-ca-certificates` reports "0 added, 0 removed" and does not prune a just-removed anchor's symlink; only `update-ca-certificates --fresh` does, and no amount of retrying the previously-allowlisted plain command fixed it. `revoke-trust` now prefers a policy-supplied `--fresh` argv under a new, opt-in `trust-store:update-ca-certificates-fresh` profile when the operator has configured it, and otherwise falls back to the previous behaviour with a non-fatal `debian_fresh_command_ref_missing` warning on the result rather than silently leaving the symlink. **Operator action:** add the `trust-store:update-ca-certificates-fresh` profile (see `docs/certops/agent.md`) to self-heal existing dangling symlinks on future revokes; without it, revoke behaves exactly as before.
- Corrected the 0.14.1 changelog entry and `docs/certops/agent.md`, which both overstated the Linux trust-store grant: AlmaLinux 9 was claimed to be fully covered by the automatic ACL grant, when the grant is necessary but not sufficient (see above). See `docs/certops/agent.md` for the corrected AlmaLinux 9 and Debian-revoke guidance, and the new `certops-trust-store-linux` runbook for full operator-facing detail.

### Added

- `.github/maintainers/certops/CONTEXT.md` documents the previously-undocumented `GET /api/v1/workspaces/:id/certops/trust-anchors/:anchorId/installations` endpoint.
- `docs/certops/agent.md` documents `PrivateTmp=true` in the shipped systemd unit: without it, `ProtectSystem=strict` leaves `/tmp` read-only, and `update-ca-certificates`/`update-ca-trust extract` both fail at `mktemp` before ever touching the anchors directory - easy to mistake for the anchors-directory grant itself being missing.

## [0.14.1] - 2026-09-01

### Added

- **Trust-anchor management in the dashboard.** The CertOps Agents tab now has a Trust anchors panel: approve a CA certificate as a workspace trust anchor, list existing anchors with type, fingerprint and status, expand one to see every agent it has been distributed to and that installation's current state, and drive distribute or revoke from there. Jobs, audit, and the evidence timeline name the agent by hostname. Refresh sits beside Distribute and updates the rows in place. Retiring an anchor is confirmed in-place and states plainly that it stops new distributions without removing anything already installed. Previously trust anchors could only be managed through the API. Workspace-admin only, matching the `certops.trust_anchor.manage` permission.
- **`GET /api/v1/workspaces/:id/certops/trust-anchors/:anchorId/installations`** returns every installation row for a trust anchor (agent, store, transition state, provenance and last error). Read-only and workspace-admin gated. It deliberately still answers for a workspace whose certificate operations are paused, so an operator can inspect where an anchor landed while the workspace is halted.
- **Obsolete-item cleanup on import now covers Vault, AWS, Azure Key Vault, Azure AD and GCP Secret Manager**, not just GitHub and GitLab, and the auto-sync worker uses the same cleanup path for every provider via a per-config `cleanup_obsolete` flag. Cleanup scope is derived from a server-side scan record rather than from values the browser sends back, and only runs against sub-scopes the scan reported fully complete, so a truncated or partly-errored scan cannot delete tokens it never actually checked. Tokens carry structured provenance (provider, instance, owner, kind), so two instances of the same provider cannot delete each other's tokens. Each scan can drive at most one cleanup, and an older scan's cleanup cannot delete a token a newer concurrent scan just rediscovered. AWS All Regions + Global is one scan with a single `scan_id`. GitLab cleanup-on scans force include-revoked off so a just-revoked token is not kept. A GCP Secret Manager version-lookup miss still leaves the secrets kind complete (the secret was already listed). Azure AD FOUND counts are extracted secrets/certs, not Graph object counts. Vault cleanup copy is limited to the kinds that scan actually ran. **Operator guidance:** tokens imported before this release are left untouched by cleanup where their originating instance and owner cannot be established from the old location string; a later scan-bound import of the same name+location adopts that row instead of inserting a duplicate. New migration (`50`) adds the scan tables and the token provenance columns.

### Fixed

- **A bulk-renew request without an explicit idempotency key permanently blocked any later renewal of the same certificate.** Each item synthesized a key derived only from the certificate id, so the second renewal of a certificate always collided with the first. Bulk renew now leaves the key unset when the caller supplies none.
- **`dryRun` on bulk renew reported certificates as renewable without resolving their renewal profile**, so a certificate that would fail on a real call could pass the preview. The dry-run path now runs the same read-only preflight the real call does.
- The maintenance worker now exits non-zero when a CertOps sweep fails, instead of reporting success and letting a scheduler treat a failed maintenance pass as healthy.
- A trust-anchor job whose lease expired left its installation row stranded mid-transition unless the optional reconciliation sweep was enabled. The lease reaper now unwinds the transition itself, so the row is corrected even with that sweep switched off.
- A trust-anchor job result reported by an agent could fail ingestion with `Cannot find module 'ajv'` on a production install. `apps/api`'s and `apps/worker`'s `package.json` never declared a dependency on the workspace's own `packages/contracts`, so a production (`--filter`, non-hoisted) install never provisioned that package's `node_modules`, and both apps reach it by relative `require()`. Only surfaced once an agent actually reported a trust-anchor result on a production-built image; a full unfiltered `pnpm install` (dev, CI unit tests) always masked it.
- A GCP Secret Manager scan that failed with 403 told operators to grant Secret Manager Secret Accessor. That role can read secret values but cannot list secrets, which is what the scan does. The error now asks for Secret Manager Viewer (`roles/secretmanager.viewer`) on the project. The import form now says to paste a Cloud Shell access token (`gcloud auth print-access-token`), not a JSON key.
- Linux trust-anchor distribute failed with `EROFS` under the hardened unit: `ProtectSystem=strict` left `/usr/local/share/ca-certificates` and `/etc/ssl/certs` (Debian/Ubuntu) or the RHEL pki anchors read-only, and `tokentimer-agent` had no write ACL there. The agent still advertised `trust-anchor-deploy-v1` because the update command existed. **Operator action:** `install-agent.sh` now opens those directories automatically on Ubuntu 22.04/24.04/26.04 and AlmaLinux 9 (setfacl, or group-write with owner left root when the `acl` package is missing). Pass `--no-trust-store` to skip. Do not pass the CA directories as `--write-path`. Windows Server 2019/2022/2025 needs no extra grant (LocalSystem already has `LocalMachine\Root` / `LocalMachine\CA`); `install-agent.ps1` accepts `--trust-store` so a Linux command pasted into PowerShell does not fail. On an already-installed Linux agent, re-run the installer or add the family paths to the unit drop-in, grant write as above, then `systemctl daemon-reload && systemctl restart tokentimer-agent`. **Correction (0.14.2):** on AlmaLinux 9 this ACL grant is necessary but not sufficient - `update-ca-trust extract`'s `p11-kit` step can still exit non-zero even when the CA is genuinely trusted, which this release reported as a false-negative failure. See the 0.14.2 entry above.

## [0.14.0] - 2026-08-30

### Added

- **Machine trust-store distribution for CA trust anchors.** Operators can approve a CA certificate (root or intermediate) as a workspace trust anchor and distribute it to, or remove it from, a specific agent's machine trust store. Windows (`LocalMachine\Root` / `LocalMachine\CA`), Debian/Ubuntu (`update-ca-certificates`) and RHEL/Fedora (`update-ca-trust`) are supported. An agent advertises the `trust-anchor-deploy-v1` capability only where the required trust-store directory and update command actually resolve, and the control plane will not dispatch a trust job to an agent whose capability declaration is missing or stale.
  - Trust anchors are approved material: the certificate must parse and be a CA, and its SHA-256 fingerprint is pinned on the anchor record and every job referencing it. The agent re-verifies the fingerprint against the PEM before touching a trust store, and the destination store is derived from the approved anchor type rather than the certificate's own contents.
  - Distribution is reference-counted per (agent, store, fingerprint, owner) and records whether TokenTimer installed the material or found it already present, so removing a trust anchor never deletes a certificate TokenTimer did not install. Removing material that is already absent reports success. Already-present material is detected against the real trust store rather than a filename convention, so a CA an operator installed independently is reported as already-present instead of being duplicated.
  - Each transition requires an idempotency key and carries a generation number, so a replayed request cannot double-apply and a superseded transition's late result is rejected rather than applied out of order. The agent keeps a local ownership receipt, so an install interrupted between writing that receipt and completing the OS mutation is recoverable: the next attempt re-probes the OS store and reclaims the stale receipt when the fingerprint is genuinely absent, rather than refusing that (store, fingerprint) forever.
  - Retiring an anchor stops new distributions but never silently fans out removals; existing installations are removed only by an explicitly authorized removal. A worker reconciliation sweep reschedules transitions still in flight and reports ones that stop making progress instead of retrying them forever.
  - New endpoints: `GET`/`POST /api/v1/workspaces/:id/certops/trust-anchors` and `POST /api/v1/workspaces/:id/certops/trust-anchors/:anchorId/retire`, gated behind the new `certops.trust_anchor.manage` permission (workspace admin only). A malformed `agentId` is rejected with `CERTOPS_TARGET_AGENT_INVALID` (400) and an unregistered or cross-workspace one with `CERTOPS_TARGET_AGENT_NOT_FOUND` (404), before any job is created. Idempotency keys are scoped to the operation and full target tuple, so reusing a key against a different operation or target is rejected with `CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT` (409) rather than replaying the wrong job.
  - The agent-local `allowedCommands` policy gate covers trust work on every platform, including Windows under the `trust-store:certutil` profile name: a renew-only agent with no profiles configured refuses trust-anchor jobs rather than running them unconditionally.
  - New database migrations add the `certops_trust_anchors` and `certops_trust_anchor_installations` tables, installation-tracking columns, and a reference-release idempotency ledger. **Requires PostgreSQL 15+** (see Configuration).
  - Releasing a reference that is not the last one marks only that owner's row `removed` and creates no job, so one owner's `revoke-trust` never removes material another owner still depends on. Whether material is physically removed is decided from the tuple's full provenance history, and a reference that was only ever `preexisting` is released without dispatching a removal.
  - **Operator guidance:** a trust job that never leaves `pending` is usually waiting on the target agent to advertise `trust-anchor-deploy-v1`; it waits rather than failing loudly. Revoking one owner's reference does not remove the certificate while another owner still references the same anchor on the same agent; removal happens once the last live reference is released. A `receipt_finalize_conflict` means the OS mutation did succeed and the conflict is recorded in `last_error`; see `docs/certops/agent.md` section 9 for the recovery path.

### Changed

- **BREAKING: manual and bulk certificate renewal requests no longer accept an arbitrary execution-field payload override.** The renew and bulk-renew routes now resolve every execution field (`commandRef`, `caEndpoint`, `target`, `sans`, `keyAlgorithm`, `dnsProvider` and the rest) from the certificate's stored renewal profile, exactly as the scheduler does. Only `reason` may still be overridden; any other field is rejected with `CERTOPS_RENEWAL_OVERRIDE_INVALID` (400) before any certificate is touched, instead of being silently applied or dropped. **Operator action:** any integration passing execution fields on a manual or bulk renew call must remove them and rely on the certificate's renewal profile, or the call will now fail.
- **`CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID` now defaults to `true`.** A signed job missing `agentId` entirely is now rejected with a distinct incompatibility error instead of being silently tolerated. A job whose `agentId` is present but does not match the agent's own identity was already rejected unconditionally in every prior release and is unaffected. The `agent-id-binding-v1` capability is advertised automatically while the flag's effective value is `true`, and stops being advertised on the next heartbeat after it is overridden back to `false`. **Operator action:** set the flag (or `requireSignedAgentId` in `config.json`) back to `false` only as a temporary rollback, while this agent still talks to a control plane that has not finished emitting `agentId` on every signed dispatch; remove the override once that control plane is upgraded. The flag is planned for removal in a future release.
- Agent result reports may now carry a typed `trustResult` object, used only by trust-anchor jobs. Every other job family's result body is unchanged.
- New evidence event types `trust.distributed` and `trust.revoked`, and new audit events `CERTOPS_TRUST_ANCHOR_DISTRIBUTED`/`CERTOPS_TRUST_ANCHOR_REVOKED`, fired on a trust-anchor job's successful terminal transition. A terminal failure still uses the generic `CERTOPS_JOB_FAILED` event, carrying the same trust-result fields so a failed job's audit trail is no less informative. Trust-anchor audit actions carry the anchor's name, fingerprint and host alongside the IDs, and the dashboard's Audit page has a dedicated formatter and filters for them.
- The dashboard's manual job-creation modal no longer offers the execution-override fields for a `renew` operation, matching the renewal-override restriction above.
- New worker sweep, disableable independently of every other sweep: `CERTOPS_SWEEP_TRUST_ANCHOR_RECONCILIATION_ENABLED` (default on) and `CERTOPS_SWEEP_TRUST_ANCHOR_RECONCILIATION_TIMEOUT_MS`, reported on the new `certops_trust_anchor_reconciliation_installations` Prometheus gauge.

### Fixed

- The CertOps post-migration integrity check (`certops:integrity-check`) failed its capability-audit assertion for every agent that registered and never subsequently changed its declared capabilities. Registration audits as `CERTOPS_AGENT_REGISTERED`, but the assertion only accepted `CERTOPS_AGENT_CAPABILITIES_CHANGED`, so a healthy agent counted as missing its audit trail. It now accepts either action.
- Agent log lines had no timestamp, and the outbox-transmission-failure and lease-renew-failure lines carried a doubled `tokentimer-agent:` prefix. Every line now starts with an ISO-8601 UTC timestamp, the prefix is added once by the shared logger, and the job-finished line includes `errorMessage`/`failureCategory` when the job failed.
- `certificate_jobs.result_metadata` was left at its insert-time default (`{}`) for every deploy job, and no `certificate_job_log` row was written when an agent reported a real result. Agent-result ingestion now persists the reported result fields (`rejectionReason`/`keyRotated`, plus the full trust-result contract for trust-anchor jobs) and inserts a matching `certificate_job_log` row.
- The agent's local outbox retried a repeatedly-failing entry on every poll tick forever. It now backs off exponentially (15s, 30s, 60s, capped at 30 minutes). A failure the agent can classify as permanent (a 4xx other than 408/429/401/403) is quarantined into a `dead-letter` subdirectory immediately; an unclassified transient failure only after at least 8 delivery attempts **and** 48 hours measured from the entry's first attempt, so an agent powered off for a week still gets a full retry window instead of being dead-lettered on its first post-restart failure. Both directories are retention-capped (5000 entries; 7 days for the outbox, 30 days for dead-letter), dead-letter age is measured from when the entry was quarantined rather than when the job finished, and an entry too corrupt to parse is aged off its file mtime so a poisoned file cannot occupy the directory indefinitely. There is no automatic replay: inspect `dead-letter/` if a job's result never reaches the control plane.
- `@tokentimer/contracts` now declares `ajv`/`ajv-formats` as its own runtime dependencies instead of relying on a sibling workspace package's copy, which a production, workspace-filtered install (as the release Docker images use) does not make resolvable.

### Security

- The `subfinder` binary built into the API image is now compiled against `golang.org/x/crypto` 0.55.0 (from 0.53.0), clearing [GO-2026-6303](https://pkg.go.dev/vuln/GO-2026-6303) / CVE-2026-56854, a High finding where an SSH `source-address` restriction was not enforced for non-public-key auth callbacks. TokenTimer does not run an SSH server, so the affected code path was never reachable; the pin moves forward so image scans stay clean. `golang.org/x/net` (0.57.0), `golang.org/x/sys` (0.47.0) and `golang.org/x/text` (0.41.0) move with it to keep the module graph consistent.

## [0.13.3] - 2026-08-26

### Added

- **SMTP now supports anonymous (no-auth) relays.** `SMTP_USER`/`SMTP_PASS` (env or System Settings) can both be left unset to send through an internal relay that authorizes by source network instead of credentials; leaving only one of the two set is still treated as an incomplete configuration. With no `SMTP_USER`, set `FROM_EMAIL` (or the System Settings "From email") so there is still a sender address to send as. Nodemailer transporters are constructed without an `auth` block at all when unauthenticated, since passing an empty `auth` object requests authentication with blank credentials rather than skipping it.

### Fixed

- **SMTP/Twilio configuration precedence was documented backwards in `deploy/compose/.env.example` and `deploy/helm/values.yaml`.** Both claimed System Settings DB values override env vars; the actual resolution (`systemSettings` service) is **env var > System Settings DB > code default**, and env-set fields are locked read-only in the admin UI. Comments corrected.
- **A certificate's name could be shown as its entire raw subject string instead of its Common Name, when scanning Vault KV or PKI secrets.** Node's `X509Certificate.subject`/`.issuer` return a newline-delimited RDN string (e.g. `C=US\nO=Example\nCN=example.com`), with the Common Name conventionally last rather than first; the name-resolution logic assumed a comma-delimited, CN-first format instead, so whenever the CN wasn't the very first attribute (the common case for any certificate with country/state/org fields) the whole raw subject string was used as the item's name. Common Name extraction is now delimiter- and position-independent.

### Changed

- Version metadata bumped to 0.13.3 across all manifests, contracts, and the Helm chart.

## [0.13.2] - 2026-08-25

### Added

- **Vault scans can now be narrowed by secrets engine, asset kind, and include/exclude rules.** The Vault import form gained a secrets-engine picker (load the engine list and tick which KV/PKI mounts to scan), asset-kind checkboxes (certificates, secrets & keys; all selected by default), and the same ordered include/exclude filter-rules editor already available for GitHub and GitLab imports. Rules can match the Vault location (`vault:mount/path`), so a whole engine, a folder, or a single secret can be included or excluded. The scan endpoint accepts a matching optional `categories` parameter, now documented in the OpenAPI contract along with the previously undocumented `pathPrefix`, `maxItemsPerMount`, and `filterRules` request fields.

### Fixed

- **The webhook Test button could not reach Microsoft Teams destinations set up through Power Automate or Logic Apps.** The webhook destination allowlist only recognized the legacy `*.webhook.office.com` Teams connector hosts, not the `*.logic.azure.com` / `*.environment.api.powerplatform.com` hosts that Power Automate and Logic Apps flows actually use, nor the bare `office.com` / `office365.com` apex domains. All four are now in the built-in provider list.
- **`WEBHOOK_EXTRA_PROVIDER_HOSTS` was silently ignored by the webhook Test button and by `constants.testWebhookUrl`.** Both read the environment variable but never merged it into the allowlist check actually applied to the request, so a self-hosted operator who added a custom destination host could still not test (or persist, since a webhook must pass its test before it can be saved) a webhook pointed at it. Both call sites now consume the same shared allowlist helper as webhook delivery, so extras are honored everywhere consistently. This shared helper unions `WEBHOOK_EXTRA_PROVIDER_HOSTS` with its legacy alias `WEBHOOK_PROVIDER_HOSTS` (hosts from either are allowed if both are set) rather than treating one as a fallback for the other, matching `packages/config/src/network.js`'s existing union behavior.
- **Corporate HTTP(S) proxies were not honored for outbound webhook requests**, including the Test button and real alert delivery, even when `HTTP_PROXY` / `HTTPS_PROXY` were set on the host or in `.env`, because neither Docker Compose nor the Helm chart passed those variables into the containers, and Node's `fetch`/`undici` do not read them by default regardless. Setting the new `NODE_USE_ENV_PROXY=1` (Docker Compose) or `config.useEnvProxy: true` (Helm, alongside `config.proxyExistingSecret` pointing at a Secret with `HTTP_PROXY`/`HTTPS_PROXY` keys) now proxies both the Test button and delivery consistently.
- Node's own `[UNDICI-EHPA] EnvHttpProxyAgent is experimental` startup warning is now suppressed (`NODE_OPTIONS=--disable-warning=UNDICI-EHPA`, applied wherever `NODE_USE_ENV_PROXY` is set: Docker Compose and the Helm ConfigMap shared by the API and every worker CronJob) so enabling corporate proxy support does not add noise to normal startup logs.
- **`tests/integration/webhook-test-endpoint.test.js` intermittently reported the wrong status code post-merge.** The Power Automate/Teams and `WEBHOOK_EXTRA_PROVIDER_HOSTS` cases both reach the real network-fetch stage and arm the test-webhook endpoint's 5-second per-user cooldown; sharing one authenticated user across the whole suite let that cooldown leak into the unrelated IPv6-loopback and connection-error cases below, which then received `429` instead of their actual expected response. Each cooldown-arming case now uses its own authenticated user, and the `WEBHOOK_EXTRA_PROVIDER_HOSTS` case is exercised via `docker-compose.test.yml`'s API environment instead of mutating the test runner's own `process.env` (which never reached the separate Dockerized API and made that assertion pass for the wrong reason). All webhook-test-endpoint cases now also explicitly assert the response is never `429`.
- **HashiCorp Vault KV scans only reported one certificate per secret.** When a KV v2 secret stored several certificates under different keys (a common layout for CA bundles), the scanner inspected every key but stopped at the first certificate it found and reported the secret as a single inventory item, silently dropping the rest. Every certificate key in a secret is now returned as its own item; secrets with a single certificate keep their existing identity so previously imported tokens are updated in place rather than duplicated.
- **The Vault KV "Path Prefix" field returned no results when pointed at an exact secret instead of a folder.** The prefix was only ever resolved as a folder to `LIST`, so entering the full path to a specific secret (rather than its parent folder) returned an empty scan with no indication of why. The prefix now also resolves as an exact secret path when the folder listing comes up empty.
- **A Vault KV "Path Prefix" that included the secrets engine's own name returned an empty scan.** Prefixes are relative to each scanned engine, but a path copied from the Vault CLI or UI usually includes the mount name itself (e.g. `staging/team/app` for a secret at `team/app` inside the `staging/` engine). A leading prefix segment matching the scanned engine's name is now stripped instead of silently matching nothing.
- **An "Exact" filter rule on the Vault location field never matched, even when copied from the preview table.** The Vault scan preview only showed a "Path" detail (`mount/path`, no scheme), while filter rules actually match `location` (`vault:mount/path`), so a value copied from the table could never equal it exactly; a regex on the same text still matched as a substring, masking the mismatch. The preview now also shows the raw "Location" value, matching the convention already used by the GitHub and GitLab import forms.

### Changed

- The webhook host allowlist, its `WEBHOOK_PROVIDER_HOSTS`/`WEBHOOK_EXTRA_PROVIDER_HOSTS`/`WEBHOOK_ALLOW_ALL_HOSTS` environment variables, and the new proxy variables are now also configurable through the Helm chart (`config.webhookProviderHosts`, `config.webhookExtraProviderHosts`, `config.webhookAllowAllHosts`, `config.useEnvProxy`, `config.proxyExistingSecret`, `config.noProxy`), matching the existing Docker Compose support. NetworkPolicy egress rules gained matching `networkPolicy.egress.proxyCidrs`/`proxyPorts` for clusters that enable `useEnvProxy`.
- Version metadata bumped to 0.13.2 across all manifests, contracts, and the Helm chart.
- A new CI job (`pnpm run test:proxy-smoke`) proves the `NODE_USE_ENV_PROXY` behavior above end to end with a real local forward proxy and a real HTTPS target, for both `fetch` and `axios`, on every supported Node.js version, so a regression in either client's proxy handling now blocks the pipeline instead of only surfacing in a self-hosted operator's environment.

## [0.13.1] - 2026-08-21

### Security

- **Workspace invitation replay could restore removed membership or a downgraded role.** Login-time invitation processing matched on email/alias regardless of whether the invitation had already been accepted, so a stale, already-accepted invitation record could be reprocessed later and re-grant a membership that had since been removed, or restore a role that had since been downgraded. Invitation lookups now only consider invitations that have not yet been accepted, and acceptance now deletes the matched invitation by its own ID rather than by the address predicate that matched it. Credit: security researcher **pal0x**.
- **Integration scan routes did not enforce workspace authorization.** `POST` scan/detect endpoints for the GitHub, GitLab, AWS, Azure AD, GCP, and Vault integrations (plus their `vault/mounts` and `aws/detect-regions` helpers) were authenticated but not authorized against the target workspace, because the quota middleware they relied on for workspace scoping was a no-op. These routes now require the caller to be a member of the target workspace with a manager or admin role before a scan or helper request runs. Credit: security researcher **pal0x**.
- **Outbound integration requests did not re-validate redirects or provider follow-up URLs.** The initial request to a provider was checked against the configured destination allowlist, but a `3xx` redirect response or a provider-supplied follow-up URL (for example Azure's `nextLink` pagination cursor) was followed without re-checking the destination, which could be used to carry a credentialed request to an unintended origin. Outbound integration clients now refuse to follow credentialed redirects and enforce that every follow-up/pagination URL stays on the same origin as the original, allowlisted request. Credit: security researcher **pal0x**.
- **Webhook SSRF guard did not classify IPv6, IPv4-mapped IPv6, or AAAA-only destinations.** The private/reserved-destination check for webhook test and delivery requests only classified plain IPv4 literals and only resolved `A` records, so an IPv6 literal, an IPv4-mapped IPv6 literal (for example `::ffff:127.0.0.1`), or a hostname that resolves only to a private `AAAA` record could reach internal infrastructure undetected. The check is now a shared classifier that normalizes IPv4-mapped/translated IPv6 forms, blocks private/reserved ranges for both address families, and resolves both `A` and `AAAA` records, rejecting the destination if any resolved address is blocked. Self-hosted operators who intentionally point webhooks at a private network can still opt out via the existing `WEBHOOK_ALLOW_PRIVATE_IPS` environment variable, now also exposed through the Helm chart as `config.webhookAllowPrivateIps`. Credit: security researcher **pal0x**.

### Fixed

- **Azure AD and AWS integration scans rejected freshly issued access tokens.** Bearer/session-token length validation was capped below the length of real-world Azure AD access tokens and AWS STS session tokens, so a token that had just been issued could fail with "Invalid token format" before the scan ever reached the provider. The length ceiling has been raised for both integrations.
- **DNS-01 challenge propagation could fail permanently on IPv6-less hosts.** Authoritative name-server discovery can return IPv6-only servers; when the agent's host had no usable IPv6 route, the default `verificationMode: "all"` treated the resulting per-server query failure as a permanent propagation failure instead of dropping the unreachable address family from the poll set. Propagation now detects unreachable name-server address families up front and excludes them, and treats a per-query network-unreachable error against a remaining target as transient rather than a hard failure.
- **Switching provider tabs in the import-tokens modal could leak the other provider's URL.** Restored auto-sync scan parameters were shared between the GitHub and GitLab forms, so switching from a GitLab tab with a saved configuration to the GitHub tab could prefill the GitHub URL field with the GitLab instance's URL. Restored parameters are now tagged with the provider they belong to and are only passed to the matching form.
- A failed webhook test no longer shows a duplicate, generic error toast on top of the specific inline error already shown at the call site.
- `requireWorkspaceManager` now returns a clearer `403 Forbidden: insufficient role` response (`INSUFFICIENT_ROLE` error code) instead of a bare `Forbidden`.

### Changed

- `WEBHOOK_ALLOW_PRIVATE_IPS` is now also configurable through the Helm chart (`config.webhookAllowPrivateIps`), matching the existing Docker Compose support.
- Version metadata bumped to 0.13.1 across all manifests, contracts, and the Helm chart.

## [0.13.0] - 2026-08-20

### Added

- **`DISABLE_MANUAL_INVITES` environment variable.** When set to `true`, `POST /api/v1/workspaces/:id/members` returns `403 MANUAL_INVITES_DISABLED` instead of creating an invite, so an operator who provisions every user through an external identity provider can turn off the manual-invite path entirely rather than relying on unenforced convention. The dashboard's Workspaces page reads the new `manualInvitesDisabled` field from `GET /api/auth/features` and disables/hides the invite UI with an explanatory tooltip when the toggle is active, instead of only failing after submit.

### Changed

- `GET /api/auth/features` now includes `manualInvitesDisabled` in its response, documented in `packages/contracts/openapi/openapi.yaml`.
- `deploy/compose/.env.example` documents `DISABLE_MANUAL_INVITES` (commented out, defaults to enabled); `docker-compose.yml`'s `api` service now passes the variable through, and the Helm chart exposes it as `config.disableManualInvites`.
- Version metadata bumped to 0.13.0 across all manifests, contracts, and Helm chart.

## [0.12.4] - 2026-08-19

### Fixed

- **A CertOps availability outage could leave a job's evidence timeline spinning forever.** `useCertOpsJobTimeline` treated `enabled === null` exclusively as "still resolving", but the availability hook also returns `null` after a completed probe error. If the availability cache had expired and the probe then failed with a network/5xx error, expanding a job row showed an indefinite spinner with no error or retry path. The hook now distinguishes "not yet resolved" from "resolved with an error" and surfaces the failure with a retry affordance instead. (#170)
- **A cached "CertOps disabled" verdict could mask a real outage as "feature not enabled".** The availability probe caches its verdict briefly to avoid re-probing on every screen mount; the revalidation failure handler previously kept serving *any* cached verdict, including a cached `enabled: false`. If that verdict was cached from an earlier 404 and the background revalidation then failed with a network/5xx error, the UI kept showing "not enabled" instead of surfacing the outage. Only a cached `enabled: true` is now retained through a failed revalidation (the screens it gates make their own requests that surface the outage on their own); a cached `enabled: false` now surfaces the revalidation failure instead of silently masking it. (#170)

### Security

- **`nanoid`** bumped to `3.3.18`, fixing two infinite-loop denial-of-service issues: [GHSA-2v37-7h3g-55p8](https://github.com/advisories/GHSA-2v37-7h3g-55p8) (`customAlphabet`/`customRandom` loop indefinitely on a size of `0`) and [GHSA-28wg-ghj8-5hjv](https://github.com/advisories/GHSA-28wg-ghj8-5hjv) (`nanoid/non-secure` loops indefinitely on a negative size).
- **`postcss`** bumped to `8.5.26`, fixing [GHSA-r28c-9q8g-f849](https://github.com/advisories/GHSA-r28c-9q8g-f849) (path traversal in previous-source-map auto-loading lets an attacker-controlled `sourceMappingURL` disclose arbitrary `.map` files) and [GHSA-fxqj-rqcc-2cmp](https://github.com/advisories/GHSA-fxqj-rqcc-2cmp) (the same disclosure remained reachable when `from` was unset).
- **`@babel/core`** bumped to `7.29.6`, fixing [GHSA-4x5r-pxfx-6jf8](https://github.com/advisories/GHSA-4x5r-pxfx-6jf8) (arbitrary source-map file read via a crafted `sourceMappingURL` comment when compiling untrusted input).

## [0.12.3] - 2026-08-13

### Fixed

- **Env-configured SMTP sent verification and reset emails from the raw `SMTP_USER` credential instead of `FROM_EMAIL`.** With a single SMTP account, providers that enforce sender identity (e.g. Amazon SES) rejected the send whenever `SMTP_USER` was an IAM-style access key rather than a verified email address. `getFromForIndex()` in `apps/api/services/emailService.js` and `apps/worker/src/notify/email.js` now honors `FROM_EMAIL` in single-account mode; rotating multi-account SMTP setups keep using the authenticating account's address so senders still match what each account is authorized to send from. (#167)
- **Email failure logs dropped the underlying SMTP error.** `apps/api/routes/auth.js` now logs `error`, `code`, and `providerError` as structured fields when verification or password-reset emails fail to send, instead of a bare message with no detail.

### Changed

- Version metadata bumped to 0.12.3 across all manifests, contracts, and Helm chart.

## [0.12.2] - 2026-08-13

### Fixed

- **Alpha/beta chart versions were listed and could be shown as the default version on Artifact Hub.** Added an `ignore` rule to `deploy/helm/artifacthub-repo.yml` to exclude pre-release semver suffixes (`-alpha*`, `-beta*`) from the Artifact Hub listing.
- **Chart icon 404'd on Artifact Hub.** `deploy/helm/Chart.yaml`'s `icon` field points at `https://tokentimer.ch/icon.png`, which never existed; `tokentimer.ch` now serves an icon at that path so Artifact Hub can display the chart's logo.

### Changed

- **TokenTimer Core is now fully open source.** Relicensed from Business Source License 1.1 (source-available) to the GNU Affero General Public License v3.0 (AGPLv3), an OSI-approved open-source license, effective immediately for all versions. Self-hosting, modifying, and integrating TokenTimer Core remains free; running a modified version as a network service now requires publishing the corresponding source under AGPLv3. A commercial license without that source-disclosure obligation remains available (see `COMMERCIAL_TERMS.md`).
- Version metadata bumped to 0.12.2 across all manifests, contracts, and Helm chart.

## [0.12.1] - 2026-08-12

### Fixed

- **Renewal-setup jobs for non-Windows deployments failed with `renew job has no target.reference to use as the certificate CN`.** `renewalSetupJobCreator` never populated `payload.target` for filesystem-discovered certificates, even though the agent's `executeRenewJob` requires `target.reference` to build the renewal CSR's CN for every renew job, not just `windows-iis`. Now derives it from the certificate's `common_name` or first subject alternative name, stripping the typed SAN prefix (`DNS:`, `IP Address:`, etc.) that discovery records verbatim. Certificates with no usable name now fail fast with a clear `422 CERTOPS_RENEWAL_SETUP_NO_COMMON_NAME` instead of creating a job that can only fail downstream once an agent claims it. (#161)

### Added

- **Artifact Hub repository metadata for the Helm chart.** `deploy/helm/artifacthub-repo.yml` is now pushed to the chart's OCI repository (`oci://ghcr.io/tokentimerch/charts/tokentimer`) under the reserved `artifacthub.io` tag on every release, enabling Artifact Hub's verified-publisher check for the `tokentimer` chart.

### Changed

- Version metadata bumped to 0.12.1 across all manifests, contracts, and Helm chart.

## [0.12.0] - 2026-08-10

### Added

- **Windows/IIS certificate automation (CertOps).** CNG-native key custody (private key never touches disk), IIS binding rebind with automatic rollback on a failed verify, a crash-safe agent-local retention ledger, and observe-only discovery of Windows certificate stores and `http.sys` bindings. `windows-cert-store-v1` and `iis-binding-v1` are now qualified and advertised. Verified end to end against real Windows Server hosts (real CNG store, real IIS binding, real ACME order); hardened through four rounds of pre-merge review that closed edge cases around crash recovery mid-enrollment, cross-store locking, IIS binding-flag preservation, and certificate ownership provenance. (#148, ADR-0012)
- **Agent health monitoring and renewal-path visibility.** Per-workspace alert settings, worker-cron email delivery when an agent goes stale or offline, job-eligibility gating so a renewal is never dispatched to an agent that can't run it, and a renewal-path health badge (healthy/degraded/unavailable) on certificate instances and the Agent Fleet panel. (#151)
- **Protocol and agent-management groundwork** that the Windows/IIS surface builds on: a v2 signed-dispatch envelope that can be verified before JSON parsing (#118), `declaredCapabilities` on heartbeat so an in-place upgrade can advertise new capabilities without re-enrolling (#119), a native Windows service host with ACL-protected credentials (#117), diagnostic-agent isolation via a dedicated `protocol_smoke` operation (#122), node-free Bash/PowerShell reference clients (#124), and claim/lease/attempt visibility on the job timeline for managers/admins (#112). See `docs/certops/agent.md` and ADR-0012 for the full design record.
- **Operator tooling.** A nonce-ledger audit advisory (`certops:audit-nonce-ledger`, #127) and a heavier `verify:deploy` CI tier that runs the full suite against a live Docker Compose stack (#127); QA infrastructure for the new surface, including golden fixtures, decoder fuzzing, and a generated skip-inventory with a drift guard (#123).

### Fixed

- `install-agent.sh`'s hardened systemd unit failed on every fresh Linux install because the installer never created the `--write-path` directory it binds into `ReadWritePaths=`; it now creates, owns, and permissions the directory itself.
- `acmeKind: "acme.sh"` dispatch could hang and fail on internal-only domains, since acme.sh ran its own DNS propagation recheck after `certops-dns-hook` had already confirmed the record; now passes `--dnssleep 0` to skip the redundant check.
- Discord release announcements had silently stopped after v0.10.3 (lost in a branch-base mismatch during the v0.11.0 merge); restored as an independent, event-triggered workflow so a future `release.yml` change can't drop it again, and backfilled the missed announcements for v0.11.0-v0.11.3. (#111)
- A nested-compression bypass in the private-key-material detector let key material hide below the outer layer's size ceiling; now fails closed instead. (#131)
- CertOps sub-nav tabs had no visible keyboard-focus indicator, and `CopyableId`'s monospace id chip could overflow its container at narrow viewport widths. (#130)
- `react-router` was reintroduced at an incompatible 8.3.0 by a routine dependency bump, reopening a React 18 incompatibility that had already been reverted once; reverted again. (#135)
- The Linux agent's systemd unit had no core-dump suppression, so a crash could leave decrypted key material on disk; added `LimitCORE=0` plus a CI guard. (#133)
- Dashboard asset search reset filters and re-rendered on every keystroke instead of debouncing. (#134)
- The agent's post-deploy verify probe could fail a good deploy on multi-worker reloads (nginx, blue/green) by checking the certificate before every worker had cut over; added a bounded retry-with-backoff. (#143)

### Security

- Node.js base images bumped 22.23.0 → 22.23.2, clearing Grype High findings CVE-2026-56846, CVE-2026-56848, CVE-2026-58043. (#158)
- `js-yaml` workspace override bumped 4.3.0 → 4.3.1, patching CVE-2026-59870 / GHSA-5p4m-2wfm-xmqj. (#156, #157)

### Changed

- Version metadata bumped to 0.12.0 across all manifests, contracts, and Helm chart.

## [0.11.3] - 2026-08-01

### Fixed

- **Migration 38's own dedup pass could fail on upgrade, on exactly the data it was meant to clean up.** Its collision detection only scanned the *losing* side of a cross-source `managed_certificates` duplicate (introduced in v0.11.2), missing a data-dependent case where the keeper and loser already agreed on the same certificate fingerprint before the migration ran. The collision-detection query now includes the keeper's own rows too. Added an upgrade-path test seeded with the colliding shape.

## [0.11.2] - 2026-07-31

### Fixed

- **Duplicate `managed_certificates` rows** when Domain Checker and Endpoint Monitor both observed the same endpoint, since each source keyed its row independently. Certificate upserts now reuse an existing row from any source for the same monitor; migration 38 merges pre-existing duplicates.
- **Duplicate `domain_monitors` rows for the same URL** — the single-add endpoint didn't check for an existing monitor the way bulk import already did. Migration 37 merges duplicates and adds a unique index.
- **Minting a CertOps API token or agent-bootstrap token wasn't blocked while a workspace was paused**, unlike manual job creation. Both routes now carry the same pause gate.
- **Agent state directory: ACME subdirectories weren't hardened to `0700`** — only the top-level `state/` directory was; now `state/acme` is chmod'd too.
- **Fleet `compatibilityState` showed every agent as `outdated`** regardless of actual version, because the "latest version" check reused an unrelated, intentionally-unbounded config ceiling. Added a dedicated `CERTOPS_AGENT_LATEST_KNOWN_VERSION` that tracks the shipped agent version automatically.

## [0.11.1] - 2026-07-29

### Fixed

- **Release CI couldn't publish the Helm chart** — the packaged-chart smoke test never passed a required `config.adminEmail` value, failing every tag push and blocking the rest of the release pipeline.
- **v0.11.0's Helm chart was never published** as a result. Install v0.11.1 or later via Helm; Docker Compose and manual-manifest installs of v0.11.0 were unaffected.

## [0.11.0] - 2026-07-28

**Do not install this release via Helm** — the chart wasn't published for this tag (fixed in v0.11.1). Docker Compose and manual-manifest installs are unaffected.

### Added

CertOps agent and cert-manager controller: the first end-to-end path for TokenTimer to observe certificates on remote infrastructure and, once explicitly authorized, renew and deploy them.

- **Kubernetes cert-manager controller** (`apps/k8s-controller`) — read-only by default, watching cert-manager `Certificate` resources and reporting public-only observations (no key material ever leaves the cluster); an opt-in provisioning mode requests `Certificate` creation through narrowly-scoped, re-authorized commands.
- **Workspace CertOps kill switch** — a workspace-local pause for new jobs and dispatch, without blocking inventory, audit, or evidence for existing work.
- **TokenTimer Agent** (`packages/agent`) — an outbound-only execution process: Ed25519 job-signature verification with replay protection, certbot/acme.sh execution adapters, atomic deploy with backup/rollback, validate-then-reload for nginx/apache/haproxy, post-deploy fingerprint verification, a default-deny policy engine, and native DNS-01 solvers for twelve providers.
- **Control-plane agent backend** — bootstrap-token registration, heartbeat/claim/result routes, Ed25519 job signing, approval gates, and a maintenance worker (lease reaper, stale-agent/nonce sweeps, renewal scheduler).
- **First-time issuance (`issue` job operation)** so TokenTimer tracks a certificate from the moment it's created rather than only on renewal — previously a bare `renew` with no subject issued a real certificate that was never recorded anywhere. See ADR-0008.
- **Renewal automation control surface** — profile management routes and a dashboard page (`/certops/renewals`) with an automatic-renewal switch and lead-time control. Deployment details (ACME, CA, DNS, target) are immutable once issued, since changing them is a re-issuance, not a settings edit. See ADR-0010.
- **Renewal adoption** for certificates TokenTimer never issued (filesystem discovery, cert-manager observation, import) via `POST .../certificates/:certId/renewal-setup`.

### Changed

- `certops-route-compat` contract bumped to `0.17.0`: the agent register/heartbeat/claim/lease/results routes are now live, Ed25519-signed endpoints.
- New `outbox-drain` maintenance sweep — required for renewal-failure alerts to actually be delivered.
- Version metadata bumped to 0.11.0 across all manifests, contracts, and Helm chart.

### Known limitations

- The control plane (API/worker/scheduler) supports Linux with systemd only; Windows agent support for CNG/IIS custody shipped in v0.12.0.
- The certops-agent routes ship in Core only; Cloud and Enterprise pick them up once repinned to a Core release that includes them.

## [0.10.3] - 2026-07-23

### Fixed

- **Strange characters in imported token notes (mojibake)** — several source strings in the API (import warnings, autosync error notes, arrow separators) were double-encoded UTF-8 and ended up as sequences like `Å Ã` in token notes created by integration imports. All affected strings were repaired to ASCII-safe equivalents (`Warning:`, `-`, `->`), and a regression unit test now scans source files for double-encoded UTF-8 signatures so mojibake cannot silently reappear.
- **Import validation errors had no detail in error messages or audit events** — when a sync/auto-sync import hit per-item validation errors, the UI and audit log only reported a count. The `TOKENS_IMPORTED` audit event now includes created/updated/error counts plus a bounded sample of per-item error details, the auto-sync worker appends the same detail to `last_sync_error` (visible in the auto-sync status banner), and the `AUTO_SYNC_COMPLETED` audit metadata carries an `import_errors` sample. The Audit page renders the new fields.

### Changed

- Version metadata bumped to 0.10.3 across all manifests, contracts, and Helm chart.

## [0.10.2] - 2026-07-23

### Added

- **AUTO_SYNC_COMPLETED audit event for scheduled auto-sync runs** — the auto-sync worker now writes an audit event whenever a scheduled (planned) sync finishes with `success` or `partial` status, including provider, run status, scanned/imported item counts, and the config id. Previously only manual "run now" (`AUTO_SYNC_TRIGGERED`, written by the API) and failures (`AUTO_SYNC_FAILED`) left an audit trail, so worker-scheduled runs were invisible in the Audit log. The Audit page recognizes the new action in the action-type filter and renders its metadata (status, scanned, imported).

### Fixed

- **Import modal showed defaults instead of the saved auto-sync configuration** — reopening the GitLab or GitHub import view after configuring auto-sync now restores the saved base URL and all scan filters (token types, exclude regular-user PATs, include expired/revoked, GitHub include flags) from the stored `scan_params`, alongside the already-restored filter rules and cleanup setting. The token itself is never returned by the API and stays blank, with the "Credentials saved for auto-sync" placeholder. Previously only filter rules and the cleanup flag reached the form, so every other field silently fell back to its default.
- **Revoked GitLab deploy tokens were still imported by scans** — GitLab hides revoked/deleted deploy tokens in its UI but the API still returns them (`revoked: true`), often with a still-valid `expires_at`, so they kept showing up in TokenTimer. The deploy-token scan now skips revoked entries unless the "Include revoked tokens" filter is enabled, matching PAT and project/group token behaviour.

### Changed

- Version metadata bumped to 0.10.2 across all manifests, contracts, and Helm chart.

## [0.10.1] - 2026-07-22

### Added

- **Filter rules on the "location" field** — import filter rules can now include/exclude on `location` (exact or regex), the provider-side path every integration scan builds (e.g. `gitlab:projects/42/access_tokens/7`, `vault:secret/data/ci`, `aws:secretsmanager:eu-west-1:arn`). This makes it possible to scope imports to specific projects, groups, mounts, or regions without relying on naming conventions. Unlike `description`, `location` has no name fallback: an item without a location matches nothing, so provider-path rules never accidentally match token names.
- **Helm CSRF port-forward warning** — `deploy/helm/templates/NOTES.txt` now warns (when `config.nodeEnv` resolves to `production`, the default) that CSRF protection and Secure session cookies will reject plain-HTTP `kubectl port-forward` logins, and documents the `SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE=true` / `config.nodeEnv=development` workarounds for local testing. The chart README's existing TLS warning section was extended with the same guidance.

### Changed

- **CertOps enabled by default in Helm and Compose** — new `config.certopsEnabled` Helm value (default `true`, explicit `false` correctly honored via a ternary that distinguishes "unset" from "false") wires `CERTOPS_ENABLED` into the shared ConfigMap consumed by the API and worker pods. Compose (`docker-compose.yml`, `docker-compose.dev.yml`) now defaults `CERTOPS_ENABLED` to `true` for the `api` and `worker-endpoint-check` services instead of leaving it unset (previously the app-level default was `false` when unset; the `worker-certops` service added later in 0.11.0 sets it too, so all three CertOps-aware services share the default). `docs/CONFIGURATION.md` documents the app-level default alongside the Helm/Compose deployment defaults.
- Version metadata bumped to 0.10.1 across all manifests, contracts, and Helm chart.

## [0.10.0] - 2026-07-21

### Added

- **GitLab pipeline trigger token discovery** — the GitLab integration scan can now inventory CI/CD pipeline trigger tokens (`GET /projects/:id/triggers`, paginated) behind a new opt-in `includeTriggerTokens` filter (checkbox "Pipeline Trigger Tokens" in the import modal). Requires Maintainer role or above on the project. Trigger tokens never expire, so they are imported as perpetual entries with owner/project metadata.
- **Import filter rules (#69)** — ordered include/exclude rules (exact or regex match on token name or description) can be defined in the import modal, are applied server-side to every integration scan (Vault, GitLab, GitHub, AWS, Azure, GCP, Azure AD) and to the shared import endpoint, and persist in auto-sync `scan_params` so scheduled syncs honor them. The preview table gets a one-click "exclude this token" action that appends an exact-match exclude rule, and scan responses report matched/excluded counts. Regex patterns use JavaScript (ECMAScript) syntax, are statically checked for catastrophic-backtracking (ReDoS) shapes such as `(a+)+` before a scan runs, and are matched against input capped at 2000 characters. The "description" field falls back to the item's name when a token type (e.g. GitLab PATs, project/group/deploy tokens) has no separate description metadata.
- **Obsolete-token cleanup on import and auto-sync** — new opt-in "Remove previously imported tokens no longer found at the source" checkbox for GitLab and GitHub imports (persisted as `cleanupObsolete` in auto-sync `scan_params`). Deletes previously imported tokens of the token types scanned that no longer appear anywhere in the scan's results, regardless of which items are selected for import; token types not scanned are never affected. Matching tokens are hard-deleted with a `TOKEN_DELETED` audit event (`reason: "import_cleanup"` / `"auto_sync_cleanup"`); linked alert-queue entries and endpoint monitors are removed with them. A scan that returns zero items never triggers deletion.
- **Control Center perpetual assets and scopes/privileges now load incrementally** — the "Never expires" and "Scopes & privileges" lists are backed by two new paginated endpoints (`GET /control-center/never-expires`, `GET /control-center/privilege-highlights`) and scroll-to-load-more in the dashboard instead of being capped at a small preview; the headline counts reflect the true workspace-wide totals regardless of how many rows have been loaded.

### Changed

- **GitLab PAT exclusion keeps admin PATs** — the "exclude user PATs" scan filter now retains PATs owned by GitLab administrators in addition to service-account-like users; only regular-user PATs are filtered out. The modal label reads "Exclude regular-user PATs (keep admin and service accounts)".

### Fixed

- **Control Center perpetual asset count** — the "never expires" stat no longer shows the length of the 5-item preview list when the aggregated bucket count is available; the aggregated count now takes precedence.
- **Control Center scoped-credentials count undercounted** — the "Scoped credentials" headline stat used to fall back to the length of a small capped preview list instead of the true workspace-wide total; it now always reflects the aggregate count, with a "Loaded N of M, scroll to load more" hint while the paginated list is still loading.
- **GitLab pipeline trigger token scan returning 0 results** — `listProjects` no longer passes `owned: true` alongside `membership`/`min_access_level`, since GitLab's `ProjectsFinder` short-circuits to literally-owned projects when `owned` is set, silently excluding group/subgroup projects where the caller only has Maintainer access. `listPipelineTriggers` now paginates (was first-page-only) and propagates 401/403/404 instead of always returning an empty array, so a systemic permission problem is distinguishable from projects that truly have no triggers.
- **Import filter rules never matched on the "description" field** — most token types (GitLab PATs, project/group/deploy tokens, GitHub secrets, etc.) carry no separate description metadata, so a description rule always compared against an empty string. `description` rules now fall back to the item's `name` when no description/notes value is present.
- **Bell notification false "alerts will not reach anyone"** — contact groups whose only destination is a webhook (`webhook_names` / `webhook_name`) are now recognized as reachable, so assigning such a group no longer raises the unreachable-alerts warning.

### Security

- **Import filter rules hardened against ReDoS** — regex patterns are rejected at validation time when they contain a classic catastrophic-backtracking shape (nested quantifiers such as `(a+)+`, `(a*)*`) or exceed 10 quantifiers/groups, both server-side and in the modal's live validation. Matched field values are capped at 2000 characters before `.test()` runs, bounding worst-case backtracking cost regardless of input length. The regex is confirmed used only with `.test()` (never `.exec`, `.replace`, `eval`, or any shell/SQL/file-path sink) anywhere in the codebase.

## [0.9.1] - 2026-07-20

### Added

- **Machine-token expiration monitoring opt-in** — the CertOps machine API token creation modal now offers a checkbox (checked by default) that, on confirm, creates a linked TokenTimer token so the machine token's expiry is tracked and alerted on like any other credential.
- **CertOps audit metadata coverage** — all 11 `CERTOPS_*` audit actions (certificate register/import/retire, key-material and evidence rejection, evidence/executor-event acceptance, generic-secret redaction) now render human-readable metadata on the Audit page and are selectable in the action-type filter; previously only 3 of 11 types were formatted.

### Changed

- **`pnpm docker:up` rebuilds stale images automatically** — added `--build` to the compose `up` command so a dashboard/API/worker image left over from a branch switch is rebuilt before the stack starts (cache hit is a no-op when nothing changed); `pnpm dev:help` text updated to match.
- **Dashboard token list refreshes after machine-token monitoring is added** — creating the linked TokenTimer token now dispatches the same `tt:tokens-updated` event used by the import/endpoint flows, so the new entry (and its plaintext reveal) shows up without a manual page refresh.
- **`brace-expansion` override bumped to 2.1.2** — closes a high-severity ReDoS advisory (GHSA-3jxr-9vmj-r5cp) pulled in transitively via `swagger-jsdoc` and `react-query`'s dependency tree.
- **`js-yaml` override bumped to 4.3.0** — closes a high-severity ReDoS advisory (GHSA-52cp-r559-cp3m) reached transitively via `swagger-jsdoc` and directly by the dashboard.

### Fixed

- **CertOps machine tokens can no longer be created already expired** — both the create-token form (disabled submit, `min` datetime, inline helper text) and `POST /api/v1/workspaces/:id/certops/tokens` (400 `CERTOPS_API_TOKEN_INVALID`) reject an `expiresAt` in the past.
- **Revoking a CertOps machine token now deletes its linked TokenTimer monitoring token** — prevents stale alerts firing for a credential that no longer works; recorded as a `TOKEN_DELETED` audit event with `reason: "certops_api_token_revoked"`.
- **CloudNativePG TLS verification during migrations** — `DB_SSL=require` now sets `rejectUnauthorized` from `NODE_ENV=production` in `migrate.js`, matching the runtime API's connection pool instead of always disabling certificate verification.
- **Self-hosted 404 page and footer** — dropped the stale Twitter/Instagram links in favor of Discord, LinkedIn, and GitHub, and fixed the "view pricing" and "read the docs" links that pointed at localhost / outdated destinations.

## [0.9.0] - 2026-07-19

### Added

- **CertOps (self-hosted)** — gated certificate operations broker under `/api/v1/workspaces/:id/certops/*`, enabled with `CERTOPS_ENABLED=true`. TokenTimer remains zero-custody: private-key material is rejected at the API boundary and never persisted, logged, or returned.
- **Managed certificate inventory** — `managed_certificates`, `certificate_targets`, and `certificate_instances` persistence; public PEM import/upsert by fingerprint; inventory list/detail/retire APIs; endpoint/domain-monitor observation bridge; retire-first lifecycle (`revoked` / `decommissioned`) with status mirrored onto the linked token.
- **Dashboard CertOps surfaces** — token-detail enrichment (key locality, observation history, retire modal), Import tokens PEM path, Control Center / preferences entry to Certificate operations, and `/certops/operations` for machine API tokens, jobs, and evidence timelines.
- **Machine executor API** — workspace-bound CertOps API tokens with scopes `certops:read`, `certops:jobs:read`, `certops:events:write`, `certops:evidence:write`; bearer auth; CSRF exemption on machine routes; dedicated machine-token rate limiting; job/log/evidence persistence; aggregate and per-job executor event ingestion with idempotent replay and monotonic lifecycle transitions.
- **Manual job creation** — `POST /api/v1/workspaces/:id/certops/jobs` (session-authenticated, manager+) plus dashboard "Create manual job" for the pre-scheduler / break-glass path; jobs are always recorded with `source: "api"`.
- **Contracts and docs** — OpenAPI CertOps paths/schemas, route-compat and evidence/executor-event contracts, enablement docs, and ADR/CONTEXT updates for the CertOps broker model.

### Changed

- **Dashboard shell header alignment** — shared fixed `DASHBOARD_SHELL_HEADER_HEIGHT` so sidebar logo row and header bottom borders stay level.
- **Worker image module resolution** — compose/dev worker Dockerfiles symlink `apps/api/node_modules` to the worker install tree so copied CertOps bridge modules resolve `pg` / logging deps at runtime.
- **Version metadata bumped to 0.9.0** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Private-key rejection hardening** — JKS magic-header detection; key-rejection precedence before plan/role gates on write routes; fail-closed Unicode / mixed-script identity validation on certificate CN/SAN.
- **Retire and shared-token lifecycle** — retire-first delete gate for managed-backed tokens; terminal status mirrored onto a shared token only when no active sibling managed certificate remains; re-import and monitor observations never revive `revoked` / `decommissioned` rows.
- **Dashboard isolation and UX** — workspace-switch guards for CertOps loads; audit deep-link scope; show-once token reveal reset on workspace change; fail-closed delete while management status is unresolved; certificate-location empty vs 404 vs server-error states distinguished.

### Security

- **Zero-custody CertOps boundary** — private-key and keystore material rejected with audited `PRIVATE_KEY_MATERIAL_REJECTED`; generic secrets redacted from evidence/executor payloads before persistence; machine tokens never returned after one-time reveal.

## [0.8.3] - 2026-07-16

### Added

- **`WEBHOOK_ALLOW_PRIVATE_IPS` (#63)** — new opt-in env var for self-hosted deployments that allows webhook delivery to private/reserved IP ranges (RFC1918, loopback, link-local, CGN). Defaults to `false` (SSRF protection unchanged). Applies to worker alert delivery, the `/api/test-webhook` endpoint, and save-time webhook validation. Exposed in `docker-compose.yml` for the api, worker-delivery, and worker-weekly-digest services and documented in `docs/CONFIGURATION.md` and `deploy/compose/.env.example`. Note: in production (`NODE_ENV=production`) webhook URLs must still be HTTPS; the flag only lifts the private/reserved-IP block.
- **`WEBHOOK_ENFORCE_PRIVATE_IP_CHECK`** — test-infrastructure env var that forces the private-IP check even when `NODE_ENV=test`; set on the API service in `docker-compose.test.yml` so the integration suite exercises the SSRF guard (new `webhook-private-ip-blocking.test.js` plus unit coverage in `webhook-private-ip-gate.test.js`).

### Fixed

- **Webhook Test vs delivery parity (#63)** — the Test button and alert-settings save-time validation now run the same private/reserved-IP check as actual alert delivery (shared helpers in `apps/api/utils/webhookSafety.js`), so a webhook that would be blocked at delivery time fails fast with a clear error (`WEBHOOK_PRIVATE_IP_BLOCKED`) instead of a misleading successful test. Blocked-delivery errors now mention the `WEBHOOK_ALLOW_PRIVATE_IPS` remedy.

### Changed

- **Version metadata bumped to 0.8.3** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

## [0.8.2] - 2026-07-15

### Fixed

- **GitLab auto-sync (#63)** — `ImportGitLabForm.getCredentials()` now maps `includePATs` / `includeSSHKeys` into `scanParams.filters` (matching the scan endpoint's expected shape) instead of the unused `scanParams.include`; auto-sync filter selections for PATs and SSH keys are honored again.
- **Auto-sync "Save changes"** — filter changes (`scan_params`) are now sent on every save, even when the PAT/token field is left blank; only `credentials` remain gated behind re-entering a secret, since filters never contain sensitive data.
- **Auto-sync worker status** — a run is now recorded as `partial` (with a descriptive `last_sync_error`) instead of `success` when items were scanned but none were actually imported, or when the import step reports per-item errors; the dashboard surfaces this via a warning banner and toast instead of a silent success message.

### Changed

- **pnpm 11.13.0** — upgraded from 10.33.4 so `pnpm audit` uses npm's bulk advisories endpoint after the legacy audit API was retired (HTTP 410); migrated `onlyBuiltDependencies` to `allowBuilds` for pnpm 11 build-script policy.
- **Docker builds** — `apps/api` and `apps/dashboard` Dockerfiles now require repo-root build context (same pattern as worker/compose) so they copy the canonical `pnpm-workspace.yaml` `allowBuilds` allowlist; compose test/dev contexts, coverage flush-hook path, and V8 coverage path remaps updated accordingly.
- **Base images** — Node `22.22.2` → `22.23.0` and Go `1.26.4` → `1.26.5` across Dockerfiles to clear Grype high/fixed CVEs in the image binaries.
- **Version metadata bumped to 0.8.2** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

## [0.8.1] - 2026-06-22

### Added

- **Password reset + 2FA** — `POST /auth/reset-password` accepts optional `resetTwoFactor: true` to clear authenticator 2FA when completing a reset; Reset Password page adds a matching checkbox.
- **OpenAPI** — documented `since` / `until` audit filter query params on list and export routes.
- **Integration test** — `workspace-notifications.test.js` covers workspace operational notifications API.

### Changed

- **Dashboard shell** — notification bell action hints name Control Center, Preferences, and Import targets; deferred-alert notification href points to `/control-center` instead of legacy `/usage`.
- **Workspace context** — keeps `?workspace=` in the URL when navigating between dashboard routes; excludes frozen workspaces from auto-selection; resets normalization on pathname change.
- **Control Center** — auto-selects the first eligible workspace and syncs the URL query param on load.
- **Legacy Usage page** — reduced to a stub (`/usage` redirects to Control Center in `App.jsx`); removed unused `Navigation.jsx`.
- **Version metadata bumped to 0.8.1** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Audit filters** — date/time range filters convert browser local time to UTC ISO bounds before querying (fixes off-by-timezone filtering).
- **2FA setup modal** — Confirm & Enable footer no longer clips on narrow viewports; dialog footer layout stacks on mobile.
- **Alert preferences** — contact add, edit, and delete guarded when no workspace is selected; Add contact button disabled without a workspace.

## [0.8.0] - 2026-06-22

### Added

- **Control Center** — new `/control-center` route (replaces `/usage`) with expiry health buckets, needs-attention list, asset-source panels, perpetual-asset and privilege-highlight insight panels, and auto-sync health rows with deep links into token detail and Import manage.
- **`GET /api/v1/workspaces/:id/control-center/stats`** — workspace admin / manager RBAC; returns aggregated stats via `controlCenterStats.js` and shared `expiryBuckets` / `controlCenterStatsHelpers`.
- **Dashboard shell** — shared collapsible sidebar/topbar (`DashboardShell`), page layout primitives (`DashboardPageLayout`, `SettingsPageShell`), and inventory URL state sync (`useInventoryUrlState`).
- **Category-aware asset inventory** — `AssetFilters` + `AssetInventoryTable` with per-category columns, contact-group column, editable key/secret privileges, and multi-section OR filter semantics (API uses PostgreSQL `&&` overlap).
- **ThresholdDaysEditor** — chip-based alert threshold editing for workspace defaults and contact-group overrides; shared `alertThresholds.js` parse/validate helpers.
- **User preferences route** — `/preferences` for theme and display options.
- **Integration tests** — `control-center-stats`, `control-center-stats-rbac`, extended `audit-filtering`; suites registered in `core.txt` and `cloud-compatible.txt`.
- **Docs assets** — updated dashboard GIFs and new Control Center, workspace preferences, and system settings screenshots.

### Changed

- **Dashboard IA** — slimmed `/dashboard` to filters + inventory table; audit page full-width redesign; Help page removed; product tour and navigation updated for new routes.
- **Modal and toast UX** — centralized modal styling in `theme.js` via `useDashboardModalProps`; toasts moved bottom-right; Import modal light-theme parity and full-card source clicks.
- **Auto-sync worker schedule** — default cron aligned to `*/1 * * * *` across Compose, Helm, and worker runner (was hourly).
- **Dashboard XLSX dependency** — `xlsx` aliased to patched `@e965/xlsx@0.20.3` for import/export flows.
- **Docker images** — dashboard nginx Alpine pin updated to `1.28.3-r4` (CVE-2026-9256 / CVE-2026-49975; Alpine 3.23 patched revision).
- **Version metadata bumped to 0.8.0** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Settings UX** — sticky auth footers, disabled-button tooltips, workspace delete confirmation, duplicate webhook test toast removed, 2FA success toast with session refresh, contact groups mobile formatting.
- **Control Center deep links** — token modal via `?token-id=` supports string IDs; auto-sync rows open Import manage tab via `?import=&autoSyncManage=1`.
- **Inventory reload** — 100 ms debounced token reload on filter changes; prior rows kept visible until new data arrives.

### Security

- **SheetJS / xlsx** — dashboard import/export uses `@e965/xlsx@0.20.3` via pnpm alias (addresses GHSA-4r6h-8v6p-xvw6 and GHSA-5pgg-2g8v-p4x9 in legacy `xlsx@0.18.5`).

## [0.7.2] - 2026-06-15

### Added

- **WhatsApp template sanitization** — shared `apps/worker/src/shared/whatsappTemplateVars.js` strips invalid characters and enforces placeholder contracts before Twilio `ContentVariables` are sent.
- **CI supply-chain checks** — `check:lockfile-overrides` verifies security override pins in `pnpm-lock.yaml`; `check:secret-logging` blocks credential leakage in log statements.
- **Dev command map** — `pnpm dev:help` prints the local development command reference (`scripts/dev-help.js`).

### Changed

- **Root package scripts** — reorganized `package.json` scripts into labelled sections; contract and CI check scripts grouped under `// --- CI / contract checks ---`.
- **Docker images** — `COPY --chown` shrinks layers; Corepack pnpm caches are reusable in dev containers; dashboard Compose image pins nginx `1.28.3-r3` and routes nginx logs to stdout/stderr for non-root startup.
- **CI** — Grype action pinned by checksum; security override pins enforced at lockfile level.
- **Logger redaction** — API and worker loggers sanitize tokens, passwords, and connection strings before output.
- **Version metadata bumped to 0.7.2** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **WhatsApp alert delivery** — delivery worker sends only the six EXPIRES/EXPIRED placeholders and sanitizes values (removes extra keys like `expiration_date_iso` that Twilio rejects).
- **WhatsApp weekly digest** — weekly digest worker uses the shared sanitizer; `tokens_list` keeps all tokens on one line without a 250-character cap.
- **API runtime** — PostgreSQL server identity verified in production when `DB_SSL=require`; `testConnection` pool leaks closed; `User.update` no longer wipes omitted fields.
- **Domain checker** — `binaryRunner` reliably kills child process trees after scans complete.
- **Prometheus metrics** — API route labels bound to matched Express patterns instead of raw URLs.
- **Dashboard import deep-links** — unknown provider query params no longer open the import modal on an invalid tab.
- **Dashboard Compose nginx** — non-root container creates `/var/lib/nginx/logs` and symlinks access/error logs for reliable startup.

### Security

- **Dependency patches** — `nodemailer` bumped to `8.0.11` (GHSA-wqvq-jvpq-h66f, GHSA-r7g4-qg5f-qqm2, GHSA-268h-hp4c-crq3); `js-yaml` bumped to `4.2.0` (GHSA-h67p-54hq-rp68); `vite` bumped to `6.4.3`; `form-data` workspace override pinned to `4.0.6` (GHSA-hmw2-7cc7-3qxx); worker `ajv@6` aligned to `6.15.0` via workspace overrides.
- **Grype exclusions** — `.grype.yaml` updated for known false positives after image hardening.

## [0.7.1] - 2026-06-03

### Added

- **Worker runner** — `apps/worker/src/runner.js` long-running scheduler for local development and Docker Compose; reuses one-shot job functions with cron mode aligned to Kubernetes Helm defaults.
- **Cross-platform dev scripts** — `scripts/dev.js`, `scripts/run-with-env.js`, and `scripts/process-utils.js` make `pnpm run dev` and `pnpm run migrate` work on Windows, WSL, Linux, and macOS.
- **Zero-config local dev** — `pnpm dev` starts PostgreSQL via `deploy/compose/docker-compose.postgres.yml`, applies local defaults when no root `.env` exists, and runs DB migrations on API startup.
- **Dev helpers** — `pnpm dev:noDB`, `pnpm dev:postgres`, and `pnpm dev:ports:check` (detects port conflicts with other local development APIs).
- **Root `.env.example`** — documents minimum local development variables.
- **Unit tests** — worker runner, CLI entrypoint detection (`is-node-entrypoint.js`), root env loading, and dev port checks.

### Changed

- **Docker Compose workers** — each worker service runs `runner.js` instead of one-shot scripts in restart loops; cron schedules match Helm (`*/5`, `1/5`, hourly auto-sync, etc.).
- **Worker Compose env** — `TZ=UTC` on all worker services; `WORKER_*_INTERVAL_MS` wired through with empty defaults (cron default; set `*_CRON=interval` to opt in).
- **pnpm overrides** — moved from root `package.json` to `pnpm-workspace.yaml`.
- **Worker default startup** — `pnpm start` / Dockerfile CMD use `runner.js`; one-shot commands remain for tests, CI, and Kubernetes CronJobs.
- **Integration credential copy** — README and AWS import form clarify that scan credentials are discarded after one-off imports and stored encrypted when auto-sync is enabled.
- **Version metadata bumped to 0.7.1** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Windows dev shutdown** — `dev.js` and `run-with-env.js` terminate child process trees (`taskkill /t`) with bounded graceful and hard stop timeouts.
- **Windows worker entrypoints** — `is-node-entrypoint.js` fixes `import.meta.url` main-module detection across path formats.
- **Root env parsing** — quoted values with inline comments parse correctly in `scripts/load-root-env.js`.
- **Worker entrypoint races** — auto-sync and endpoint-check scripts use async IIFE + try/catch instead of `.catch().then()` exit races.
- **Runner cron validation** — `validateCronFeasibility()` rejects impossible expressions; cron lookahead capped to 35 days; 30s shutdown timeout for in-flight runs.
- **Runner lazy loading** — worker job modules load on first scheduled run, not at process start.
- **Local dev DB credentials** — Postgres Compose defaults and app env defaults stay in sync when no `.env` is present.
- **Dashboard Compose nginx** — non-root container can start on nginx 1.28+ by routing temp paths to writable `/var/cache/nginx/*` directories.

## [0.7.0] - 2026-05-26

### Added

- **Operational notifications API** — `GET /api/v1/workspaces/:id/notifications` returns dashboard bell items for workspace admins and managers: failed auto-sync configs (with API error text) and alerts waiting for the delivery window (`OUT_OF_WINDOW`).
- **Auto-sync failure pipeline** — worker `formatAutoSyncError()` surfaces integration API error bodies in `last_sync_error`; `recordAutoSyncFailure()` writes `AUTO_SYNC_FAILED` audit events on the first transition into failed state (no hourly duplicates).
- **Manage auto-sync tab** — Import modal sub-tabs **Scan & Import** | **Manage auto-sync** when auto-sync is enabled: view failure status, edit schedule, update credentials, disable without separate modals.
- **Dashboard bell** — Navigation loads operational notifications alongside alert-settings warnings; auto-sync failure items deep-link into Import tokens on the **Manage auto-sync** tab (`?import={provider}&autoSyncManage=1`); deferred alerts link to Usage.
- **Bell refresh hook** — Navigation listens for `tt:notifications-refresh` so the bell can reload without a full page refresh.
- **Audit UI** — labels and colours for `AUTO_SYNC_*` actions including `AUTO_SYNC_FAILED`.
- **Unit tests** — `auto-sync-failure.unit.test.js`, `rbac-require-not-viewer.test.js`.

### Changed

- **Import modal deep-link** — `ImportTokensButton` reads dashboard query params and opens the modal on the correct provider and Manage auto-sync tab when arriving from a bell notification.
- **Import GitHub/GitLab forms** — `autoSyncManageMode` hides scan UI on the Manage tab while keeping credentials and sync filters visible.
- **Auto-sync worker** — delegates failure persistence to shared `apps/worker/src/shared/autoSyncFailure.js`.
- **RBAC** — `requireNotViewer` bypasses viewer check for authenticated worker API calls (`req.isWorkerCall`).
- **Version metadata bumped to 0.7.0** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Import modal footer** — import action buttons no longer appear on the Manage auto-sync tab.
- **Import modal reset** — closing the modal resets the integration sub-tab to Scan & Import.
- **Bell notification UX** — auto-sync failure subtext matches deep-link behaviour; `openRequest` is cleared after the modal consumes it; Manage tab deep-link no longer sticks when auto-sync is not configured for the provider.

## [0.6.2] - 2026-05-25

### Added

- **Core auto-sync provider allowlist** — `apps/worker/src/auto-sync-providers.js` hardcodes GitHub and GitLab for the OSS worker; enterprise editions replace this module via file override.
- **Regression tests** — system-admin preserve-admin unit coverage; auto-sync provider allowlist and AWS integration tests.

### Changed

- **Auto-sync worker** — rejects providers outside the core allowlist with a clear failure metric instead of env-based edition flags.
- **Dashboard AWS import** — `ImportAWSForm` and `ImportTokensModal` build auto-sync payloads compatible with the all-regions scan API.
- **Plugin context contract** — documents that `setAutoSyncProviders` is reserved; enterprise enforces provider policy via file overrides in 0.6.x.
- **Version metadata bumped to 0.6.2** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **System-admin workspace expansion** — `ensureSystemAdminWorkspaceAccess()` no longer downgrades existing workspace `admin` memberships to `workspace_manager`; it inserts missing rows and upgrades `viewer` only. Preserves workspace-owner RBAC for creators who are also system admins.
- **AWS auto-sync region detection** — `detectAWSRegions()` uses per-region timeouts, batched parallel probes, and IAM key caps so all-regions scans cannot hang indefinitely.
- **Auto-sync worker AWS payload** — worker builds correct all-regions scan requests instead of passing `region: "all-regions"` to the API.

## [0.6.1] - 2026-05-25

### Added

- **System-admin organization audit** — users with `users.is_admin` can view and export the full organization audit log (not limited to workspaces where they hold `admin`); Audit UI shows SSO login and membership-sync metadata.
- **System-admin workspace sync on local login** — `POST /auth/login` and `POST /auth/verify-2fa` call `ensureInitialWorkspaceForUser`, which upserts `workspace_manager` on every workspace for system admins (adds missing rows and upgrades existing `viewer` memberships; existing workspace `admin` memberships are preserved).
- **Integration tests** — `audit-system-admin-org-scope.test.js`, `csrf-worker-exemption.test.js`.

### Changed

- **Dashboard audit access** — Audit nav and `/audit` route allow system admins (`session.isAdmin`) in addition to workspace admins and managers.
- **Test WhatsApp authorization** — `POST /api/test-whatsapp` now requires `whatsapp.test` (minimum role `workspace_manager`) instead of `workspace.update` (`admin`), matching 0.6.0 role semantics.
- **Version metadata bumped to 0.6.1** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **Auto-sync and worker API calls blocked by CSRF** — recent CSRF hardening required a token on all `/api` mutations; background worker requests (e.g. auto-sync import via `Authorization: Bearer WORKER_API_KEY`) had no session cookie and were rejected. Shared `internal-worker-auth` and `csrf-exempt` middleware restore the authenticated worker bypass; `requireAuth` accepts the same bearer.
- **Test WhatsApp 403 for workspace managers** — managers and workspace managers on the shared Default workspace were denied because the route required workspace `admin`.
- **Audit authorization fail-closed** — role-check errors on audit list/export now return **503** instead of continuing with a partial filter.
- **System-admin workspace sync skipped** — `ensureInitialWorkspaceForUser` no longer returns early when the user already has memberships, so system-admin workspace upserts run on every login.
- **Integration test suite (0.6.0 alignment)** — dedicated test workspaces for isolation on shared Default installs; audit cleanup respects immutable `audit_events`; import expiration assertions use PostgreSQL `::text` cast (avoids JS timezone drift on `DATE`); alert queue tests seed email contact groups required by queue-manager.

## [0.6.0] - 2026-05-23

### Added

- **System admin management** — system admins can grant or revoke installation-wide admin (`users.is_admin`) from **Workspaces → Members** via `PATCH /api/admin/users/:userId/system-admin`; session exposes `user.isAdmin`.
- **Unit tests** — `ensure-default-workspace.test.js` and `bootstrap-default-workspace.test.js` for shared Default workspace provisioning.
- **Regression tests** — `ensure-default-workspace.test.js` asserts system admins joining existing Default get `workspace_manager` (never `admin`); `admin-system-settings.test.js` asserts system admin with Default `workspace_manager` can still reach `GET /api/admin/system-settings`.

### Changed

- **Default workspace provisioning** — bootstrap and first-login provisioning use a shared **Default workspace** instead of per-user personal workspaces (`{name}'s workspace`). New users without membership join the existing default (or the sole workspace on legacy installs); existing personal workspaces are unchanged on upgrade.
- **Workspace member roles** — Members tab manages viewer/manager only; system admin is a separate toggle (not workspace-scoped `admin` promotion).
- **Dashboard navigation** — the **System Settings** entry (desktop and mobile) and the SMTP-not-configured notification link are now gated on `session.user.isAdmin` instead of workspace `admin` role, matching the API's `requireSystemAdmin` check on `/api/admin/system-settings`.
- **`docs/AUTHENTICATION.md`** — documents Default workspace behavior and system admin vs workspace roles.
- **Version metadata bumped to 0.6.0** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Fixed

- **System Settings nav visibility for SSO admins.** Dashboard previously hid the System Settings link whenever the session user lacked a workspace `admin` membership, even though `users.is_admin = TRUE` already authorised the API endpoint. The link is now driven by the session `isAdmin` flag and the SMTP warning routes there only for system admins (non-admins see read-only guidance to contact a system administrator).
- **Integration test suite** — login rate limiting no longer exhausts the IP bucket during long runs; `auto-sync-import` expiration assertion handles Postgres date types.
- **Account deletion vs last system admin.** `DELETE /api/account` blocks when the caller is the last active system administrator, clears `is_admin` during GDPR anonymization, and counts only live admins (excluding tombstoned `@example.invalid` accounts). System-admin demotion uses the same active-admin definition under a shared Postgres advisory lock to prevent concurrent delete/demote races from leaving zero active admins.
- **Release test path** — `pnpm run test:unit` runs `tests/unit/` via `scripts/run-unit-tests.js` (Node 24 CI cannot use `node --test tests/unit` as a directory); `test:ci` and `scripts/run-tests.sh` run unit tests before the integration suite; CI backend quality job runs unit tests on every push.

### Security

- **Default-workspace privilege-escalation hardening (pre-release).** `apps/api/services/workspace.js#resolveJoinRole` no longer reads `users.is_admin` when deciding the join role for the shared Default workspace; every automatic join after the workspace exists is `workspace_manager`. This prevents `users.is_admin = TRUE` (including the SSO bootstrap-admin group path) from being silently promoted to a workspace `admin` membership on the shared Default workspace during first-login provisioning. The first user who creates the Default workspace is still its workspace admin (creator branch unchanged), and bootstrap still seeds the bootstrap admin as workspace admin on the workspace it creates. No repair migration is shipped because 0.6.0 has not been released yet.

## [0.5.4] - 2026-05-23

### Added

- **`session-cookie-options.js`** — shared session/CSRF cookie and CORS origin resolution for split `APP_URL` / `API_URL` (`SameSite`, `Secure`, `SESSION_COOKIE_DOMAIN`, localhost override, logout `clearCookie` parity).
- **`runtime-labels.js`** — API log and rate-limit labels from `TT_MODE` / `.tokentimer-variant` (enterprise vs core) with optional env overrides.
- **Dashboard `resolveApiBaseUrl.js`** — local dev rewrites configured `localhost` API URLs to the page hostname (`127.0.0.1` vs `localhost`).
- **Tests** — Mocha unit suites for session cookies and runtime labels (in core integration suite); Vitest for `resolveApiBaseUrl`; integration logout asserts matching `sessionId` clear-cookie attributes.

### Fixed

- **Docker Compose login on localhost** — split HTTP ports (`5173` + `4000`, or Helm port-forward `8080` + `4000`) stay `SameSite=Lax` instead of `SameSite=None; Secure` (blocked as third-party cookies in strict browsers).
- **Logout and account deletion** — `clearCookie("sessionId")` matches express-session options (`sameSite`, `secure`, `domain`); no hard-coded `SameSite=Strict`.
- **`API_URL` fallback in cookie/CORS logic** — missing `API_URL` falls back to `APP_URL`, aligned with `constants.js` and Helm same-origin installs.
- **`__Host-` CSRF cookie** — disabled when `SESSION_COOKIE_DOMAIN` is set (Host-prefix cookies cannot include `Domain`).
- **`SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE`** — honored only when both `APP_URL` and `API_URL` are local HTTP; ignored on public HTTPS even if the flag is set.
- **Production CORS** — localhost dev origins omitted unless `ALLOW_LOCAL_DEV_CORS=true`; OPTIONS preflight uses the same CORS options as other routes.
- **Dashboard `resolveApiBaseUrl`** — classifies local API hosts via URL hostname, not substring match (avoids query-string false positives).
- **Integration test drift** — `auto-sync-import.test.js` expects HTTP `201` on `POST /api/v1/integrations/import` and uses the test stack `SESSION_SECRET` for worker bearer auth (was mismatched hard-coded secret).

### Changed

- **API logger and rate limiter** use `getRuntimeLabels()` instead of hard-coded `tokentimer-core-api` / `oss`.
- **Compose** — dashboard service receives `API_URL` for runtime `env.js`; **Helm** — `API_URL` defaults to `baseUrl` when `apiUrl` is omitted.
- **`docs/CONFIGURATION.md`** — split-host cookies, optional `SESSION_COOKIE_DOMAIN`, `ALLOW_LOCAL_DEV_CORS`, localhost override guard, Helm vs Compose vs runtime URL table.
- **Domain checker UI** — removed outdated Pro/Team badge copy from the SSL monitor modal.
- **Version metadata bumped to 0.5.4** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

### Security

- **pnpm override `qs@6.15.2`** — addresses [GHSA-q8mj-m7cp-5q26](https://github.com/advisories/GHSA-q8mj-m7cp-5q26) (moderate DoS in `qs.stringify` via Express).

## [0.5.3] - 2026-05-19

### Changed

- **Helm chart rollouts on `helm upgrade`.** API, dashboard, and worker Deployments (and CronJob pod templates) now carry `checksum/config` and `checksum/secret` annotations derived from rendered ConfigMap data and stable secret inputs, so pods restart when `tokentimer.config`, SMTP, Twilio, or DB-related values change. Dashboard also checksums `dashboard.env`.
- **`checksum/helm-release-revision`** on API, dashboard, and workers so umbrella charts (for example enterprise SSO env from a parent ConfigMap) trigger a rollout on every upgrade when subchart Deployments cannot see parent-only resources.
- **Helm README** documents automatic rollout behavior and notes that env vars are read only at pod start.
- **Version metadata bumped to 0.5.3** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

## [0.5.2] - 2026-05-18

### Fixed

- **Dashboard nginx on port 8080** in compose-built images and Helm (`containerPort: 8080`, Service still exposes port 80). Fixes `bind() to 0.0.0.0:80 failed (13: Permission denied)` when Kubernetes drops all capabilities (`securityContext.capabilities.drop: [ALL]`).

### Changed

- **CloudNativePG Cluster template** exposes optional CNPG spec fields with sane defaults (`maxSyncReplicas: 2`, `minSyncReplicas: 1`, 10Gi storage, 512Mi-1Gi resources). Power users can pass any other `Cluster` spec field via `postgresql.cloudnative.parameters` or `postgresql.cloudnative.extraSpec`.
- **Version metadata bumped to 0.5.2** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

## [0.5.1] - 2026-05-18

### Added

- **Helm tpl support for `api.envFrom`, `worker.envFrom`, and `extraVolumes`.** `configMapRef.name`, `secretRef.name`, and `secret.secretName` values may use Helm `tpl` (for example `{{ .Release.Name }}-overlay-env`) so umbrella charts can wire release-scoped ConfigMaps and Secrets without hard-coded names.
- **`helm-template-verify` default-values scenario and CNPG SSL assertion.** The script now templates chart `values.yaml` and fails if `DB_SSL: require` is missing when CloudNativePG is enabled.

### Fixed

- **CloudNativePG installs rejected non-SSL database connections.** The chart ConfigMap now sets `DB_SSL: require` whenever `postgresql.cloudnative.enabled` is true, matching the default `pg_hba` rules (`hostssl` + `hostnossl reject`) and fixing API startup errors such as `pg_hba.conf rejects connection ... no encryption`.

### Changed

- **Version metadata bumped to 0.5.1** across package manifests, contract files, OpenAPI, and Helm chart `version` / `appVersion` / image tags.

## [0.5.0] - 2026-05-18

### Added

- **Plugin-ready system settings JSONB column registry.** `systemSettings.js` now exposes `registerJsonColumn(columnName, options)` so enterprise and plugin layers can add encrypted JSONB columns to `system_settings` at startup without touching core. Each column participates in the existing env > DB > default precedence and supports per-column `featureGate(req)` predicates to enforce entitlement boundaries at the API layer.
- **System settings GET/PUT surface registered JSONB columns.** `GET /api/admin/system-settings` merges registered plugin columns (subject to their feature gates) into the response alongside `smtp` and `whatsapp`. `PUT` accepts and persists plugin column payloads alongside core fields.
- **`TRUST_PROXY_HOPS` env var** lets operators control the number of trusted reverse-proxy hops in front of the API (`0` = no proxy, `1` = single ingress, `2` = LB + ingress, default). Affects `req.ip` and `req.protocol` resolution used for rate-limit keys and SSO callback URL generation. Documented in `docs/CONFIGURATION.md`, `.env.example`, Helm `values.yaml`, and `configmap.yaml`.
- **`disableAdminBootstrap` Helm value** (`config.disableAdminBootstrap: false`). Set to `true` to skip automatic admin account creation on first boot — useful when all users are managed via SSO. Propagated through `configmap.yaml` as `DISABLE_ADMIN_BOOTSTRAP=true`.
- **SMTP TLS knobs: `SMTP_SECURE` and `SMTP_REQUIRE_TLS`.** Force SSL (`secure`) or require STARTTLS (`requireTls`) without relying on auto-detection. Available via env vars, `docker-compose.yml`, and Helm `smtp.secure` / `smtp.requireTls` values.
- **Configurable NetworkPolicy egress CIDRs.** `networkPolicy.egress.smtpCidrs` and `networkPolicy.egress.httpsCidrs` in `values.yaml` replace the hard-coded `0.0.0.0/0` catch-all. Default to `[0.0.0.0/0]` to preserve existing behaviour; operators can narrow to known relays or provider IP ranges.
- **`alerts_delivery_last_success_unix` Prometheus gauge.** Set by the delivery worker after each run to the DB timestamp of the most recent successful delivery. Powers time-based alerting on stale alert queues.
- **`weekly_digest_last_sent_unix` Prometheus gauge.** Set by the weekly-digest worker to the DB timestamp of the most recent digest send. Powers `WeeklyDigestNoSendsWeek`-style alerts.
- **`requireAnyAdmin` middleware caching.** Result is stored on `req._adminCheckResult` and the session-deserialized `req.user.is_admin` is trusted directly, saving a DB round-trip per admin API call.
- **`compose_validation` CI job.** New GitHub Actions job validates `docker-compose.yml`, `docker-compose.images.yml` overlay, and `docker-compose.dev.yml` with `docker compose config -q` on every push, catching env-variable and YAML errors before they reach production.
- **`helm:lint` and `helm:template` root scripts.** Added to `package.json` for developer convenience.
- **Healthchecks for `api` and `dashboard` services** in `docker-compose.yml`. The API uses a native `node -e` HTTP probe (no curl required in Alpine); the dashboard uses `wget`.
- **Unit tests for `systemSettings` JSON column registry** (`tests/integration/system-settings.unit.test.js`). Covers `registerJsonColumn` validation, `getJsonColumn`, `setJsonColumn`, secret-field encryption, env-var override, and feature-gate logic.

### Changed

- **`ADMIN_EMAIL` is no longer required when `config.disableAdminBootstrap` is true.** The `required` guard in `configmap.yaml` is skipped, removing a Helm install blocker for SSO-only deployments.
- **`docker-compose.yml` env var coverage extended.** `WORKER_API_KEY`, `ALERT_THRESHOLDS`, `ALERT_MAX_ATTEMPTS`, `ALERT_RETRY_DELAY_MS`, `DELIVERY_WINDOW_*`, `ENABLE_METRICS`, `PUSHGATEWAY_URL`, and `ENVIRONMENT_SUFFIX` are now forwarded to the relevant worker containers, removing the need for manual `docker-compose.override.yml` stubs.
- **`docker-compose.dev.yml` parity.** `SMTP_SECURE`, `SMTP_REQUIRE_TLS`, `ENABLE_METRICS`, and `ENVIRONMENT_SUFFIX` forwarded to the dev API service.
- **Helm `values.schema.json` extended.** Added schemas for `config.adminName`, `config.disableAdminBootstrap`, `config.nodeEnv`, `config.trustProxyHops`, `networkPolicy.ingressNamespace`, `networkPolicy.monitoringNamespace`, and the new `networkPolicy.egress` object.

### Fixed

- **Repeated `system_settings` table-missing log noise suppressed.** Boot sequences (and tests without the schema seeded) no longer flood logs — the warning fires once (`42P01`), then drops to debug-level for subsequent misses.
- **`whatsapp-webhook-status` test stability fix.** Corrected an assertion that was timing-sensitive in CI.
- **`.gitignore` extended** to exclude `/AGENTS.md`, `/docs/agents/`, and `/.scratch/` (local agent-skill scaffolding artifacts).

## [0.4.0] - 2026-05-09

### Added

- **Bulk token section assignment via a single API call.** New `PUT /api/tokens/bulk` endpoint accepts up to 500 token IDs and a `section` value, applies the update in one SQL statement, and returns per-token success/failure detail. The dashboard's multi-select section workflow now uses this endpoint instead of N individual requests, and the new endpoint is fully documented in OpenAPI.
- **`EndpointSslMonitorModal` extracted to its own component file.** The endpoint monitor and SSL certificate modal is now a standalone `apps/dashboard/src/components/EndpointSslMonitorModal.jsx`, making the file smaller and the component independently testable.
- **Domain utilities extracted.** `domainStatusColor`, `domainSslBadge`, `domainFormatUrl`, and `domainValueToUrl` are now in `apps/dashboard/src/utils/domains.jsx`, shared across components without duplication.
- **Auto-sync Prometheus metrics.** Three new metrics pushed to Pushgateway after every worker run: `auto_sync_runs_total{provider,status}` (counter), `auto_sync_items_imported_total{provider}` (counter), and `auto_sync_last_run_timestamp{provider,status}` (gauge). Two ready-to-use PrometheusRule alert definitions (`AutoSyncProviderFailures`, `AutoSyncNotRunning`) added to `deploy/helm/examples/values-full-test.yaml`.
- **Server-side credential validation for auto-sync configs.** The `POST` and `PUT /api/v1/workspaces/:id/auto-sync` endpoints now validate that required credential fields (e.g. `token` for GitHub/GitLab, `accessKeyId`+`secretAccessKey` for AWS) are present and non-empty before encrypting and storing. Returns HTTP 400 with a descriptive error instead of silently storing unusable credentials.

### Fixed

- **Auto-sync rework and credential decryption fix.** Reworked the auto-sync worker to delegate token import to the existing `POST /api/v1/integrations/import` endpoint (the same one the dashboard uses) for all providers, so deduplication, sanitization, and audit logging are identical to a manual import. Fixed a credential decryption bug where the worker used a SHA-256-derived key while the API encrypts with `scryptSync`; the legacy SHA-256 path is kept as a fallback for older records.
- **Auto-sync `API_URL` hardcoded in Docker Compose and Kubernetes CronJob.** The worker service in `docker-compose.yml` previously derived `API_URL` from the user-facing `.env` variable, which defaults to `http://localhost:4000`. Since `localhost` inside a container resolves to the container itself, every scan request failed with a network error. `API_URL` is now hardcoded to `http://api:4000` in the Compose service definition. The Helm CronJob template applies the same fix by injecting `http://<release>-api:<port>` directly, overriding whatever `config.apiUrl` is in the ConfigMap.
- **Kubernetes NetworkPolicy updated for auto-sync.** The worker egress policy was missing a rule for port 4000 to the API pod, and the API ingress policy did not allow traffic from the `auto-sync` component. With NetworkPolicy enabled, every HTTP call from the auto-sync CronJob was silently dropped. Both policies are now updated.
- **Auto-sync credential reading fixed in the import modal.** All integration form components (`ImportGitHubForm`, `ImportGitLabForm`, `ImportAWSForm`, `ImportAzureForm`, `ImportGCPForm`, `ImportVaultForm`) now expose a `getCredentials()` method via `useImperativeHandle`. The parent `ImportTokensModal` reads live form state through these refs instead of stale parent-scope state variables that were never updated, which caused every auto-sync save to silently store an empty token.
- **Auto-sync worker pre-flight credential validation.** The worker now checks required credential fields immediately after decryption and throws a descriptive error (`token (empty)` vs `token (absent)`) before attempting any HTTP call, replacing a confusing HTTP 400 from the downstream scan endpoint.

### Changed

- **System color mode enabled by default.** The dashboard now follows the OS light/dark preference (`useSystemColorMode: true`, `initialColorMode: "system"`). Previously the dashboard was always light.
- **Modal animations disabled for `ImportTokensModal`.** Added `motionPreset="none"` to remove the open/close animation, which was causing visual jank on slower machines.
- **Backdrop blur removed from Chakra dialog containers.** Removed `backdropFilter: blur(10px)` from both light and dark dialog theme overrides to avoid a GPU compositing layer on every modal open.
- **`CreateTokenNotesField` memoized with `flushSync`.** The notes textarea in the create/duplicate token forms is now a memoized component; `flushSync` ensures uncommitted note input is flushed to state before form submission.
- **Bulk section assignment error messages surfaced.** The dashboard now shows the API-returned error string on failure instead of a generic "Failed to assign section" toast.
- Updated pnpm from **10.33.0** to **10.33.4** across `package.json`, all three Dockerfiles, and CI.
- Updated release metadata from **0.3.2** to **0.4.0** across all package and contract version files.

### Security

- Upgraded `axios` from **1.15.0** to **1.16.0** in all three packages (`api`, `dashboard`, `worker`) — fixes multiple prototype-pollution and SSRF advisories (GHSA-pmwg-cvhr-8vh7, GHSA-q8qp-cvcw-x6jj, GHSA-pf86-5x62-jrwf, GHSA-6chq-wfr3-2hj9, and others).
- Upgraded `express-rate-limit` from **8.3.1** to **8.5.1** in `api`.
- Upgraded `@aws-sdk/client-acm/iam/secrets-manager/sts` from **3.990.0** to **3.1045.0** in `api`.
- Added `fast-xml-builder@1.2.0` and upgraded `fast-xml-parser` override from **5.7.2** to **5.7.3** to resolve GHSA-5wm8-gmm8-39j9 in the AWS SDK transitive chain.
- Upgraded Grype from **v0.111.0** to **v0.112.0** in CI.
- Updated the Go builder stage in `Dockerfile.api` from `golang:1.26.2-alpine3.23` to `golang:1.26.3-alpine3.23` to resolve stdlib CVEs in the subfinder binary.

## [0.3.2] - 2026-05-04

### Changed

- **Removed embedded docs from the self-hosted dashboard.** The in-app `/docs` route and all bundled documentation pages (Intro, Teams, Tokens, Alerts, Audit, Usage, API) have been removed from the dashboard bundle. Every docs link in the dashboard — Navigation bar, mobile nav, Footer, Help page, NotFound page, WelcomeModal, ProductTour, ImportTokensModal, and all import provider forms — now opens `https://tokentimer.ch/docs/self-hosted` in a new tab. This reduces the dashboard bundle size and ensures self-hosted users always read the latest documentation.
- Updated `COMMERCIAL_TERMS.md` and `README.md` docs references to point to `https://tokentimer.ch/docs/self-hosted`.
- Updated release metadata from **0.3.1** to **0.3.2** across package and contract version files.

### Fixed

- Fixed `docker-compose.yml` healthcheck for the `api` service: the compose-level override used `curl`, which is not present in the Alpine Node image, causing the container to report `unhealthy` despite the API being fully operational. The override is removed; Docker now falls back to the `HEALTHCHECK` instruction baked into the Dockerfile, which uses `node -e` and includes a 10 s start-period grace window.

## [0.3.1] - 2026-04-30

### Fixed

- Fixed account deletion for users that already had audit events, so right-to-be-forgotten cleanup no longer fails on those audit references.

### Changed

- Refined README wording to explicitly mention public subdomain discovery, SSL certificate imports, and HTTPS endpoint checks.
- Updated release metadata from **0.3.0** to **0.3.1** across package and contract version files.
- Updated licensing metadata to use the registered company name **Tokentimer Sàrl, Switzerland**.

## [0.3.0] - 2026-04-27

### Added

- **Domain Checker.** Discover publicly known subdomains for a root domain with subfinder's default passive discovery behavior, review results in the dashboard, and import selected live SSL certificates as tokens in a single click. Domain Checker does not scan private DNS or internal network records.
- **Bulk endpoint monitor creation from Domain Checker.** When importing discovered hostnames, optionally create an endpoint monitor for each hostname in one step, with the same settings as the Add endpoint form (health check, check interval, alert after failures, contact group). Hostnames that already have a monitor are skipped automatically.
- **New audit events for Domain Checker.** Every lookup and import now emits a dedicated audit event (`DOMAIN_CHECKER_LOOKUP`, `DOMAIN_CHECKER_IMPORT`) with rich metadata (domain, counts of imported / skipped / duplicate / invalid certificates, and, when applicable, the monitor settings used). Both events are filterable in the audit log and documented in `/docs/audit`.
- **Resilient self-hosted discovery.** Domain Checker runs subfinder with process timeouts, safe argument handling, configurable result/import limits, and clear warning text when discovery is unavailable or capped.
- **Rate limiting for Domain Checker.** Certificate discovery is limited to one lookup per workspace every 60 seconds (configurable). Rate limit responses include a standard `Retry-After` header so clients can back off cleanly.
- **Domain Checker REST API.** Two new endpoints let integrations trigger discovery and import programmatically:
  - `POST /api/v1/workspaces/{id}/domain-checker/lookup`
  - `POST /api/v1/workspaces/{id}/domain-checker/import`

### Changed

- Renamed the dashboard **"Monitor Endpoint"** action to **"Endpoint & SSL monitor"** (button and modal title), since the same place now covers both single-URL endpoint (SSL) monitoring and domain-wide SSL discovery via the Domain Checker. Matching updates in `/docs/tokens` and in the `Endpoint & SSL monitoring` solutions page.
- Refined the dashboard UX for Endpoint & SSL monitoring and token management: endpoint tables now support column-header sorting, health and interval filters, full multi-line URLs, clickable token domain links, bulk section assignment, and a compact non-persisted **Last import summary** after Domain Checker imports.
- Added build scripts for the API and worker packages so the root build can syntax-check backend entry points during release verification.
- Bumped TokenTimer Core from **0.2.0** to **0.3.0**.

### Fixed

- Fixed Audit Log pagination so **Load More** appends the next page without immediately collapsing back to the first page.
- Fixed Domain Checker import refresh behavior so the discovered-results table clears after a successful import while the endpoint monitor table and import summary remain visible.
- Fixed manual endpoint health checks so clicking **Run health check now** refreshes monitor data without moving the modal scroll position.

### Security

- Build `subfinder` v2.13.0 from source in the API Docker images instead of downloading a bundled binary, and remove unnecessary runtime packages from the production image.

### Dependencies

- Updated security-related dependency pins and overrides, including `uuid` 14.0.0, `fast-xml-parser` 5.7.2, and `postcss` 8.5.12.

## [0.2.0] - 2026-04-22

### Added

- **Workspace invitation management (two new HTTP endpoints),** documented in OpenAPI and covered by integration tests:
  - **`GET /api/v1/workspaces/{id}/invitations`** lists **pending** invitations (`accepted_at IS NULL`) with pagination (`limit`, `offset`). The invite **`token`** is never returned in the JSON payload.
  - **`DELETE /api/v1/workspaces/{id}/invitations/{invitationId}`** cancels a **pending** invitation only (`accepted_at IS NULL`), emits an **`INVITATION_CANCELLED`** audit event, and increments the invite-cancelled metric. Unknown IDs or invitations that are already accepted return **404** (no row deleted, no audit for spurious cancel on accepted rows).
- **Prometheus metric** `tokentimer_invite_cancelled_total` (counter) on successful pending-invitation cancellation (`apps/api/utils/metrics.js`, wired from `apps/api/routes/workspaces.js`).

### Fixed

- **Dashboard session UX on unknown routes.** The API client only treats **401** as “session expired” with redirect to `/login` after the app has observed a logged-in session (`hasObservedLoggedInSession`), so anonymous users on non-app URLs (for example a client-side **404**) no longer see a spurious expiry toast or forced redirect.

### Changed

- Align contract and spec versions with the app version. The following files are bumped from **0.1.3** to **0.2.0** so consumers can pin on a single release:
  - `contracts.manifest.json`
  - `packages/contracts/openapi/openapi.yaml`
  - `packages/contracts/api/auth-route-compat.contract.json`
  - `packages/contracts/runtime-extensions/plugin-context.contract.json`
  - `packages/contracts/runtime-extensions/plugin-context.example.json`

### Dependencies

- **No dependency or lockfile changes** are part of this release; `pnpm-lock.yaml` and root `pnpm.overrides` are unchanged from **0.1.3**.

## [0.1.3] - 2026-04-18

### Security

- **Session invalidation on password change.** `POST /api/account/change-password` now deletes every other session for the acting user from the `connect-pg-simple` `session` table and rotates the acting session id via `req.session.regenerate` + `req.login`, so other browsers and devices are logged out immediately. Mitigates OWASP **ASVS 3.3.1** and the attacker-persistence-after-password-change scenario.
- **Session invalidation on password reset.** `POST /auth/reset-password` (token-based, unauthenticated) now deletes all sessions belonging to the reset user, so any live attacker session is revoked when the legitimate user completes a reset from an email link.
- **Session invalidation on 2FA enable.** `POST /api/account/2fa/enable` now deletes every other session for the acting user and rotates the acting session id. A concurrent session that pre-dates the 2FA enrollment no longer skips the new second factor.
- **Session invalidation on 2FA disable.** `POST /api/account/2fa/disable` (password-gated) now deletes every other session for the acting user and rotates the acting session id, so a 2FA downgrade cannot silently leave other devices authenticated.
- Revocation is transactional to the request but wrapped in a best-effort `try/catch` so a transient `session` store error cannot block the credential or 2FA update itself; the audit entry (`PASSWORD_CHANGED`, `PASSWORD_RESET_COMPLETED`, `TWO_FACTOR_ENABLED`, `TWO_FACTOR_DISABLED`) is still emitted.

### Added

- Integration suite `tests/integration/auth-session-invalidation.integration.test.js` asserting, for every covered flow: acting session survives, every other session row for the user is deleted, `Set-Cookie` is emitted (session rotation), old credentials are rejected, new credentials work, other users are unaffected, and `reset-password` wipes every session for the target account only. New describe blocks cover `POST /api/account/2fa/enable` and `POST /api/account/2fa/disable`, driving real TOTP tokens through `otplib` against the live `/api/account/2fa/setup` + `/auth/verify-2fa` endpoints.

### Changed

- Align contract and spec versions with the app version. The following files are bumped from **0.1.0** to **0.1.3** so consumers can pin on a single release:
  - `contracts.manifest.json`
  - `packages/contracts/openapi/openapi.yaml`
  - `packages/contracts/api/auth-route-compat.contract.json`
  - `packages/contracts/runtime-extensions/plugin-context.contract.json`
  - `packages/contracts/runtime-extensions/plugin-context.example.json`

## [0.1.2] - 2026-04-14

### Security

- Bump direct **axios** dependencies to **1.15.0** and add a root **pnpm** override so **follow-redirects** resolves to **1.16.0** (regenerated lockfile).
- Bump Grype in CI to [v0.111.0](https://github.com/anchore/grype/releases/tag/v0.111.0) (same pinned `install.sh` pattern as before).
- On Alpine-based production and dev Docker stages, run `apk update && apk upgrade --no-cache` so `libcrypto3`, `libssl3`, and `musl` pick up fixes from the current Alpine 3.23 package index (keeps Grype `--fail-on high --only-fixed` passing when base image layers lag mirrors).

### Changed

- Remove explicit **libpng** `apk` installs from Alpine-based Dockerfiles; rely on official **nginx** and **node** Alpine images instead of brittle version pins.

## [0.1.1] - 2026-04-08

### Security

- Patch transitive `ajv` ReDoS vulnerability by overriding `ajv@6` to `6.14.0`
- Patch transitive `lodash` code injection and prototype pollution by overriding to `4.18.1`
- Pin all GitHub Actions to immutable SHA digests across CI, release, publish, and performance workflows to prevent supply-chain attacks through tag manipulation
- Gate Grype container image scans with `--fail-on high --only-fixed` so the pipeline fails on fixable high/critical vulnerabilities
- Pin Grype to v0.110.0 and Helm to v3.20.1 in CI workflows to eliminate unpinned `curl | bash` supply-chain risk
- Pin all Docker base images to exact versions: `node:22.22.2-slim`, `node:22.22.2-alpine3.23`, `nginx:1.28.3-alpine3.23`
- Add `.grype.yaml` ignore list for 10 false positives caused by Grype's stale vulnerability database (picomatch, brace-expansion, Node 22.22.2 CVEs, zlib)
- Patch `nodemailer` SMTP command injection (GHSA-vvjj-xcjg-gr5g) by bumping to `8.0.5`

---

## [0.1.0] - 2026-04-01

First public release. Complete extraction of the self-hosted core from the
hosted SaaS codebase into a standalone, variant-agnostic repository.

### Added

#### Architecture

- Standalone monorepo (apps/api, apps/worker, apps/dashboard, packages/config, packages/contracts)
- Variant composition model: cloud and enterprise overlay on core without forking
- Contract catalog (contracts.manifest.json) with API surface, queue schemas, and DB baseline validation
- Shared config package with environment-driven settings for all components
- OpenAPI 3.0 specification with optional Swagger UI (/api-docs)

#### Token management

- Full token lifecycle: create, read, update, delete, bulk operations
- Rich metadata model (certificates, API keys, licenses, secrets, custom categories)
- Workspace-scoped tokens with configurable expiration thresholds
- Import from external providers (HashiCorp Vault, GitHub, GitLab, AWS, Azure, GCP, Azure AD)
- Scheduled auto-sync for continuous provider imports

#### Alert system

- Five-stage pipeline: discovery, queuing, delivery, retry, and audit
- Multi-channel delivery: email (SMTP), WhatsApp (Twilio), webhooks (Slack, Discord, Microsoft Teams, PagerDuty, generic)
- Configurable delivery windows with timezone support
- Backoff, cooldown, and retry logic with per-alert tracking
- Contact groups with channel routing and fallback chains
- Weekly digest emails for token expiration summaries

#### Endpoint monitoring

- SSL certificate and HTTP health checks on domain monitors
- Automated alerting for certificate expiry, endpoint downtime, and recovery

#### Workspaces and collaboration

- Multi-workspace support with per-workspace settings and token isolation
- RBAC roles: admin, workspace_manager, viewer
- Email-based workspace invitations with token-gated registration
- Workspace token transfer between workspaces

#### Auth and security

- Local email/password authentication with bcrypt hashing
- TOTP two-factor authentication (setup, enable, disable, verify)
- Email verification and password reset flows
- Session management with PostgreSQL-backed store
- CSRF double-submit cookie protection
- Tiered rate limiting (global, login, password reset, API)
- Webhook SSRF protection (private IP blocking, DNS validation, host allowlists)
- Helmet CSP, HSTS, CORS with strict origin allowlist
- Immutable audit log with trigger-enforced integrity

#### Admin and compliance

- Global admin system settings (SMTP, Twilio configuration via UI)
- GDPR/SOC2 data export and right-to-be-forgotten (account deletion)
- Audit event log with workspace-scoped filtering and CSV export

#### Deployment

- Helm chart on GHCR OCI registry with CloudNativePG, ingress, HPA, PDB, ServiceMonitor, PrometheusRules, and per-component network policies
- Docker Compose stacks for development, production, and testing
- Production Dockerfiles with non-root user, read-only root filesystem, and security contexts
- Prometheus metrics endpoint with counters/histograms for HTTP, auth, delivery, DB, and SMTP
- Health endpoint with database connectivity check

#### Testing and CI

- 530 integration tests covering auth, tokens, workspaces, alerts, webhooks, endpoints, integrations, and security
- Contract tests for API endpoint coverage, OpenAPI conformance, and queue schema validation
- GitHub Actions CI/CD: lint, audit, contract checks, integration tests, Docker builds, Helm chart publishing

### Security

#### Application layer

- CSRF double-submit cookie protection on all state-changing endpoints
- Tiered rate limiting: global, per-IP login, per-email login, password reset, email verification, API
- Slowdown middleware in production for brute-force mitigation
- Helmet CSP, HSTS, X-Frame-Options DENY, referrer policy, XSS filter
- CORS with strict credential-bearing origin allowlist
- Session cookies: httpOnly, secure, sameSite strict, PostgreSQL-backed store
- bcrypt password hashing with minimum complexity requirements
- TOTP two-factor authentication
- Webhook SSRF protection: private/reserved IP blocking, DNS validation, provider host allowlists
- Vault scan address allowlist (VAULT_ADDRESS_ALLOWLIST)
- JSON request body size limits (10 MB)
- Suspicious request logging (path traversal, SQL injection patterns, anomalous user agents)
- Immutable audit log enforced by database trigger

#### Infrastructure layer

- Non-root containers across all Dockerfiles (UID 1001/1000)
- Read-only root filesystem with explicit tmpfs mounts
- Pod security contexts: runAsNonRoot, seccompProfile RuntimeDefault, drop ALL capabilities
- Per-component Kubernetes network policies: default-deny baseline, scoped ingress/egress per workload
- CNPG database egress locked to cluster pods when CloudNativePG is enabled
- pnpm audit enforced at moderate severity in CI

### Not included in Core

- Google OAuth / SAML / OIDC (enterprise variant)
- Billing, plan limits, usage quotas (cloud variant)
- Marketing pages, analytics (cloud variant)

---

[0.3.1]: https://github.com/tokentimerch/tokentimer-core/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/tokentimerch/tokentimer-core/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/tokentimerch/tokentimer-core/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/tokentimerch/tokentimer-core/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/tokentimerch/tokentimer-core/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/tokentimerch/tokentimer-core/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/tokentimerch/tokentimer-core/releases/tag/v0.1.0
