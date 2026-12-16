# TokenTimer Core quick start

Install Core and send yourself one reminder. You can add certificate renewal later.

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

[Docker Compose](docs/INSTALL_COMPOSE.md) runs Core on one server. Use this option if you have Docker and want to use the published images.

<a id="option-3-kubernetes-helm"></a>
<a id="1-install-the-helm-chart"></a>
<a id="2-wait-for-pods"></a>
<a id="3-access-dashboard"></a>

[Helm](docs/INSTALL_HELM.md) runs Core on Kubernetes. You need Kubernetes 1.29+ and Helm 3.14+. You can use the included PostgreSQL database or connect your own.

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

[Send your first reminder](docs/FIRST_ASSET.md). Use a sample asset that expires tomorrow. Check the delivery history and your inbox. Never enter an actual password, API key or private key in an asset.

<a id="troubleshooting"></a>
<a id="api-wont-start"></a>
<a id="worker-not-sending-alerts"></a>
<a id="dashboard-shows-errors"></a>
<a id="login-returns-401-on-localhost-in-production-mode"></a>
<a id="configuration-reference"></a>
<a id="minimum-required-variables-docker-compose"></a>
<a id="health-checks"></a>
<a id="api-health"></a>
<a id="database-health"></a>

## If something goes wrong

- Check [Compose services](docs/INSTALL_COMPOSE.md#step-4---verify) or [Kubernetes pods](docs/INSTALL_HELM.md#verify).
- For sign-in issues, check your [public URLs](docs/CONFIGURATION.md#canonical-urls-and-api-docs) and use HTTPS.
- If email is missing, [check the recipient and delivery window](docs/FIRST_ASSET.md#4-verify-an-alert).

<a id="backup-and-restore"></a>
<a id="backup-database"></a>
<a id="restore-database"></a>
<a id="upgrading"></a>
<a id="docker-compose"></a>
<a id="kubernetes"></a>
<a id="uninstalling"></a>
<a id="docker-compose-1"></a>
<a id="kubernetes-1"></a>
<a id="getting-help"></a>
<a id="next-steps"></a>

## When you need more

[Invite a teammate](docs/AUTHENTICATION.md) · [Change settings](docs/CONFIGURATION_BASICS.md) · [Back up or restore](docs/BACKUP_RESTORE.md) · [Upgrade](docs/UPGRADE.md)

To issue or renew certificates, [set up an agent](docs/certops/agent.md).
