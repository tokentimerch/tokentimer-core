# Use the setup guide

Keep one workspace selected while configuring and verifying your first result. Use a workspace administrator for the full configuration workflow; certificate tasks also require access to their target hosts and CA/DNS services.

## Open the guide

Use **Preferences → Setup guide → Open setup guide**. For certificate work, use **Certificate Management → Settings → CertOps quickstart**. Choose assets, alerts or certificate management, then the result you need. Existing work can be continued instead of recreated.

Core and Enterprise share the host workflow. Cloud manages platform SMTP and workers, and provider imports are one-time.

## First asset and alert route

1. Choose **Monitor a website certificate**, enter a reachable HTTPS URL and the offered monitoring options, then inspect the returned certificate expiration. You can instead enter asset metadata or import a file/service scan.
2. Select the intended contact group. Creating a group makes it available; selecting it assigns the asset's route.
3. Review thresholds, delivery window and timezone. Positive days are before expiry, zero is expiry day and negative days are after expiry. Group overrides apply where configured.
4. Finish, reload inventory/monitoring in the same workspace and find the saved records. Then follow the [first-asset email check](../FIRST_ASSET.md#4-verify-an-alert) supplied with your installation. A saved route or eligible alert does not prove delivery to an inbox.

## Certificate setup

1. Prepare the existing service and [local policy](agent/configuration.md). Install/register an agent or choose **My agent is already set up**. If you select **Create bootstrap token** in the setup guide, it supplies the name. In **Agents → Deploy an agent**, you must fill in **Name** yourself. Merge into existing config and preserve its enrolled identity, credentials and custody state.
2. Run the [signed no-op smoke check](agent.md#test-a-signed-job) with execution enabled and local dry-run protection on. It checks dispatch/reporting, not later issuance permissions or external effects.
3. Complete the issuer-specific prerequisites. AD CS needs a real read-only CA/template check, independent CA-key confirmation, pinning and a fresh post-pin check on the same agent. A qualified agent can [issue to the Windows store without IIS](agent/adcs.md#operator-sequence).
4. Deliberately allow real mutating execution only when ready for issuance/enrollment/deployment. Restart only the agent, then continue the same saved guide.
5. Follow the operation's evidence. If a service uses the certificate, verify the [certificate actually served](verify-live-service.md); a completed form or job is not proof that a listener uses it.

For ACME issuance without IIS, choose **Windows Certificate Store only** on a compatible agent and configure the ACME client and DNS-01. The guide defaults to the Let's Encrypt staging CA. If the chosen CA chain is missing, provision its approved intermediate in `LocalMachine\CA` and root in `LocalMachine\Root`. Keep staging CA trust on test hosts. Confirm the certificate and its private key in `LocalMachine\My`. Enable automatic renewal explicitly when ready. See [Windows ACME store-only issuance](agent/dns-and-acme.md#windows-acme-store-only-issuance).

For multiple hosts, see [fleet deployment](agent/operations.md#deploy-and-update-agents-at-scale). Continue with [Linux](agent/install-linux.md), [Windows/IIS](agent/install-windows.md), [Microsoft AD CS](agent/adcs.md#operator-sequence) or [shared certificate distribution](vault-first-distribution.md). The guide runs the AD CS post-pin check inline. The distribution guide walks through signed tests, consumer assignment and exact-version rollout. Choose **Distribute certificate files only** for installation evidence or **Distribute and reload a service** to verify live TLS. Configure each host locally. Manage trust anchors under **Agents → Trust anchors**.

## Start again

**Preferences → Setup guide → Start over** resets progress, not inventory or job history. After a finished setup, **Track something else** and **Change what I am setting up** do the same. An unfinished setup resumes where it stopped. If you choose another agent, platform, certificate name or CA, confirm again the steps that follow. For a new distribution, leave existing-distribution reuse off. Reusing an earlier verified distribution is a separate explicit choice; an idempotent replay can return an older job rather than create fresh work.

To distribute public CA trust to domain clients, see [Distribute AD CS trust with Group Policy](./adcs-gpo-trust.md).
