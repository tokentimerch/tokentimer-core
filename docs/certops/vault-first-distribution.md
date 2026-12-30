# First shared certificate distribution

Publish one certificate version and install it on Linux consumers. For Windows servers, prepare the store and issuer here, then follow [Windows Certificate Store](distribution-extensions.md#windows-certificate-store). Choose file delivery alone, or also reload and verify a service. The issuer owns issuance/renewal; consumers retrieve that exact version instead of issuing independently. TokenTimer stores public evidence, not the bundle's private key.

## Prepare

Prepare a Vault or OpenBao KV v2 mount or an Azure Key Vault Secrets vault reachable over HTTPS. The issuing agent also needs CA and DNS access. Register consumers in **Connect and validate consumers**. Only service-reload delivery requires a web service. Check the [installation’s approval mode](../CONFIGURATION.md#job-approval) before you start. Keep one workspace throughout.

**Operator action:** file-only delivery requires the matching API/worker migration 78 and updated consumer agents. Older agents reject the new `installed` policy before changing files; do not work around that by approving an empty reload command.

Open the [setup guide](setup-guide.md) and choose **Share one certificate across servers**, then **Linux server** or **Windows Server** for the destination. Select existing agents where appropriate. Preserve their identity, allowlists and local custody state.

Complete **Turn on execution safely → Send a test job** for the issuing agent before **Configure material store**. Use the inline **Send a test job** control for each Linux consumer as well, with `execution.enabled: true` and `execution.dryRun: true`. The guide shows the returned status, evidence and read-only Agent output. This checks dispatch/reporting, not later publication or deployment permissions. Do it before queuing real work: enabling polling with local dry-run protection can claim and block a queued real publication.

## Allocate the group and configure hosts

The first publication job allocates `job.payload.publication.groupId`. Use that UUID in the local configuration for the issuer and each authorized consumer. Follow your provider's guide for [Vault host configuration](wildcard-vault-operations.md#host-configuration) and [authentication](vault-agent-authentication.md), [OpenBao KV v2](distribution-extensions.md#openbao), or [Azure Key Vault Secrets](distribution-extensions.md#azure-key-vault).

- If ordinary job approval is required, keep the publication unapproved while preparing store access and agent configuration.
- If approval is off, set issuer `execution.enabled: false` and restart **before** allocation. Keep polling disabled until the returned group is configured and readiness checks pass. Submission alone does not hold work.

Keep store credentials, private bundles and filesystem destinations on the hosts. Each consumer needs its own identity, read-only bundle access, deployment profile and authorization revision. In **Connect and validate consumers**, choose a **Verification policy** before assigning:

- **Installed files only:** configure a destination directory. The agent installs and reads back the certificate/key pair; no web server, placeholder certificate, reload permission or TLS probe is required. The guide completes from fresh installation evidence.
- **Served** or **Trust:** choose NGINX, Apache or HAProxy and configure its paths. This adds service setup, allowlisted validate/reload commands and a live TLS probe. All required reload and listener checks must pass.

Choose before assigning consumers. Existing assignments retain their policy; changing that policy requires a new reviewed assignment and matching local configuration. The provider step proves publication; the consumer step proves installation or listener verification. Service-specific instructions appear only when needed.

Use version metadata for status checks. Vault and OpenBao expose numeric KV v2 revisions. Azure Key Vault Secrets uses an opaque secret version. The raw certificate bundle contains private key material.

If an RSA installation fails with `material_bundle_invalid`, compare the allowed names and key type in the agent settings with the published certificate. If they differ, copy the settings again from the guide and keep your local paths and credentials.

## Publish, assign and roll out

After readiness checks, deliberately set `execution.enabled: true` and `execution.dryRun: false` on the prepared hosts and restart their agents. Do not insert another dry-run polling phase while the real publication is queued. Approve the held job if required and follow the original publication under the actual workspace policy. Inspect its public receipt; publication alone is not installation.

If publication fails, repair the reported cause. In **Configure material store → Prepare a real publication**, review the original job, complete any required host-local reconciliation, acknowledge that review and choose **Retry original publication**. This preserves the original version and request; do not delete an uncertain provider checkpoint or create another order to hide the failure.

In **Connect and validate consumers**, select **First consumer** (use **Refresh consumer evidence** after registration), assign it and use **Additional consumer → Add consumer** for the second. Each assignment returns its actual authorization revision and a matching host configuration. Signed checks here belong to that selected host, not the issuer. Copy the configuration to that host, preserve the enrolled identity, and confirm the saved configuration after restarting the agent. A confirmation records your action; it is not deployment evidence.

For a fresh consumer, use **Create a consumer bootstrap token** under **Register a new consumer**. Each host needs a separate single-use token; paste it at the installer's hidden prompt. Existing registered agents keep their identity and need no new token.

Choose the **Published certificate version** and **Maximum parallel deployments**. With solo confirmation enabled and workspace **Job approval** off, choose **Review rollout in Distribution**, check the version and destinations, then confirm. A different operator approves requests that require independent approval in **Jobs**.

Follow each consumer's evidence. For file delivery, look for **Certificate
files installed on all selected consumers**. For service reloads, look for
**All selected consumers verified**. Review the [job approval exceptions](../CONFIGURATION.md#certops-job-approval) before requesting a retained version
or deployment to a protected destination. Later publications remain manual
by default. See the [distribution lifecycle guide](distribution-lifecycle.md)
for settings and automatic rollout.

To continue a pre-upgrade rollout, request a new rollout and obtain fresh approval if required. Changes to manager membership, workspace ownership, pause state or Job approval policy also require a new request; restoring the previous setting does not revive the old authorization. Existing deployment evidence is retained.

If a required deployment fails, repair the host and follow the guide's reconciliation instructions before **Retry deployment**. Then use **Resume rollout** in the same guide. It resumes the existing version and assignments; fresh deployment evidence is still required before the guide reports success.

## Confirm the selected result

For file delivery, inspect the installation/readback evidence and installed certificate/key paths. Completion does not claim an application has loaded or served those files. Service preparation and live checks do not block this mode.

For service reload, inspect each install, reload and validation result in the timeline/read-only **Agent output**, then [probe the concrete TLS listeners](verify-live-service.md). Match the intended fingerprint and validity with hostname and CA trust checks.

In **Certificates → certificate → Deployments**, review desired/observed versions, file-only versus service verification policy and evidence freshness. Use **Manage distribution** for consumers, calendars, post-publication policy, recurring verification, incident/recovery and retention previews. Renewals contains the source profile. **Published → files installed → verified in use** are distinct outcomes; a later source renewal publishes another version but does not prove every consumer rolled out. For failures or uncertain effects, preserve state and follow the [distribution recovery reference](distribution-lifecycle.md#discovery-and-recovery).
