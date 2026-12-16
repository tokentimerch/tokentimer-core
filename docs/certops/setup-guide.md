# Use the setup guide

Open the guide in the workspace where you want to save your work. Use a workspace administrator account for full setup. For certificate tasks, you also need access to the host and the relevant certificate authority (CA) or DNS service.

## Open the guide

Choose **Preferences → Setup guide → Open setup guide**. For certificates, you can also use **Certificate Management → Settings → CertOps quickstart**. Pick a task and continue any saved work. Core and Enterprise use the same host setup. Cloud runs email and workers for you and supports one-time imports.

## First asset and alert route

1. Choose **Monitor a website certificate** and enter a reachable HTTPS URL. Check the expiry date. You can also enter an asset by hand or import one.
2. Select the contact group that should receive reminders. Creating the group alone does not assign it.
3. Check thresholds, delivery hours and time zone. Positive days mean before expiry, zero means the expiry day and negative days mean after expiry. Check for group overrides.
4. Finish and find the saved record in the same workspace. [Test delivery to your inbox](../FIRST_ASSET.md#4-verify-an-alert).

## Certificate setup

1. Prepare the destination and [local permissions](agent/configuration.md). Follow [Windows](agent/install-windows.md), [Linux](agent/install-linux.md) or the [fleet procedure](agent/operations.md#deploy-and-update-agents-at-scale). If the agent is registered, choose **My agent is already set up** and keep its identity and keys.
2. [Test a signed job](agent.md#test-a-signed-job). Keep dry-run protection on while you complete the checks for your task.
3. Follow the matching guide below. Only turn off dry-run protection when you are ready for the agent to make changes. Restart the agent and continue the saved guide.
4. If a service uses the certificate, [check what it serves](verify-live-service.md).

| Task | Next step |
|---|---|
| Use a Microsoft CA | [Check the CA, confirm its key and run the second check](agent/adcs.md#operator-sequence) on the same Windows agent. |
| Issue without IIS | [Install in the Windows Certificate Store](agent/dns-and-acme.md#windows-acme-store-only-issuance). Configure DNS-01 and the ACME client. The guide defaults to Let's Encrypt staging. |
| Share one certificate | [Choose the receiving hosts](vault-first-distribution.md). Choose **Distribute certificate files only** for files or **Distribute and reload a service** to check live TLS. |
| Distribute a trusted CA | Open **Agents → Trust anchors** or [use Group Policy](adcs-gpo-trust.md). |

For Windows Store issuance, check the certificate and key in `LocalMachine\My`. If the CA chain is missing, [check your trusted intermediate and root certificates](windows-maintenance.md#keep-private-ca-trust-paths-separate). Trust staging CAs only on test hosts. Enable automatic renewal separately.

## Start again

**Preferences → Setup guide → Start over** clears progress. Your inventory and job history stay in place. For a new distribution, leave reuse off. Reusing a previous distribution can return an earlier job.
