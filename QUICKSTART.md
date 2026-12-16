# TokenTimer Core quick start

Install Core, sign in and verify that a reminder reaches the right inbox. You need an SMTP service and an address you can check. If you already have a workspace, [start with the sample asset](#after-sign-in).

<a id="tokentimer-core---quick-start-guide"></a>
<a id="prerequisites"></a>
<a id="tokentimer-core--quick-start"></a>

<a id="previous-quickstart-sections"></a>

## Choose an installation

<a id="option-1-docker-compose-fastest"></a>
<a id="1-clone-and-configure"></a>
<a id="2-edit-env"></a>
<a id="3-start-all-services"></a>
<a id="4-access-the-dashboard"></a>
<a id="5-check-status"></a>

[Docker Compose](docs/INSTALL_COMPOSE.md) runs the published images and PostgreSQL on one server. You need Git, Docker with Compose, Bash and OpenSSL. Plan for HTTPS before you sign in.

<a id="option-3-kubernetes-helm"></a>
<a id="1-install-the-helm-chart"></a>
<a id="2-wait-for-pods"></a>
<a id="3-access-dashboard"></a>

[Helm](docs/INSTALL_HELM.md) runs Core on Kubernetes. You need Kubernetes 1.29+, Helm 3.14+, `kubectl`, Bash and an Ingress controller. Use CloudNativePG for in-cluster PostgreSQL or [connect an external database](docs/install/helm-options.md#external-postgresql).

<a id="option-2-local-development"></a>
<a id="1-install-dependencies"></a>
<a id="2-configure-environment"></a>
<a id="3-start-development-servers"></a>
<a id="4-access-the-dashboard-1"></a>

[Local development](DEVELOPMENT.md) runs Core from source for testing and development.

<a id="first-steps-after-installation"></a>
<a id="1-login-as-admin"></a>
<a id="2-invite-team-members-optional"></a>
<a id="3-add-your-first-token"></a>
<a id="4-configure-alerts"></a>
<a id="5-test-alerts"></a>

## After sign-in

Follow [First asset and alert check](docs/FIRST_ASSET.md) in a workspace where you can manage alerts.

1. Send an SMTP test and check who belongs to the default contact group. Other members may also receive the reminder. If recipient confirmation is enforced, [verify your address](docs/FIRST_ASSET.md#2-choose-recipients) before testing the reminder.
2. Create a sample asset that expires tomorrow. Record only metadata, never an actual password, API key or private key.
3. Check **Control Center → Workspace alerting → Activity** for a successful delivery and find the matching reminder in your inbox. The SMTP test alone does not check the alert workers or recipient settings.

<a id="troubleshooting"></a>
<a id="api-wont-start"></a>
<a id="worker-not-sending-alerts"></a>
<a id="dashboard-shows-errors"></a>
<a id="login-returns-401-on-localhost-in-production-mode"></a>
<a id="health-checks"></a>
<a id="api-health"></a>
<a id="database-health"></a>

## If something goes wrong

- **API unavailable:** Check [Compose services and migration status](docs/INSTALL_COMPOSE.md#step-4---verify) or [Kubernetes pods and scheduled workers](docs/INSTALL_HELM.md#verify). If migrations failed, resolve the database error before testing login.
- **Dashboard errors:** If health checks pass, [check the dashboard deployment](docs/UPGRADE.md#dashboard-errors-after-deployment). For repeated sign-in prompts, check your [public URLs](docs/CONFIGURATION.md#canonical-urls-and-api-docs) and HTTPS. For a local test only, see [local HTTP](docs/install/compose-options.md#local-http).
- If email is missing, [check the recipient and delivery window](docs/FIRST_ASSET.md#4-verify-an-alert).

<a id="configuration-reference"></a>
<a id="minimum-required-variables-docker-compose"></a>

## When you need more

For initial setup, check the [required Compose settings](docs/INSTALL_COMPOSE.md#step-2---edit-env). For an existing installation, see [configuration basics](docs/CONFIGURATION_BASICS.md) and the [variable reference](docs/CONFIGURATION.md).

<a id="backup-and-restore"></a>
<a id="backup-database"></a>
<a id="restore-database"></a>

Back up the database and its encryption keys together. Follow the restore procedure for [Compose](docs/BACKUP_RESTORE.md#docker-compose) or [Kubernetes](docs/BACKUP_RESTORE.md#kubernetes-helm--cloudnativepg).

<a id="upgrading"></a>
<a id="docker-compose"></a>
<a id="kubernetes"></a>

Before upgrading, [check prerequisites](docs/UPGRADE.md#before-upgrading), then use the [Compose](docs/UPGRADE.md#docker-compose) or [Kubernetes](docs/UPGRADE.md#kubernetes) procedure. If verification fails, [follow the recovery steps](docs/UPGRADE.md#recover-a-failed-upgrade).

<a id="uninstalling"></a>
<a id="docker-compose-1"></a>
<a id="kubernetes-1"></a>

Before uninstalling, verify that you can restore the backup. Keep the PostgreSQL volume if you need the Compose data. On Kubernetes, [removing the release can delete database storage](docs/BACKUP_RESTORE.md#pvcs-on-uninstall).

<a id="getting-help"></a>
<a id="next-steps"></a>

If you need help, record the release, deployment method, failed step and redacted error. Never include `.env` files, tokens or private keys.

Once the reminder arrives, [invite a teammate](docs/AUTHENTICATION.md#adding-users-invitation-flow) or [set up an agent](docs/certops/agent.md) to issue or renew certificates.
