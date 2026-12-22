# Certificate distribution

Use Distribution to publish a certificate to a customer-controlled store, deploy its exact version to registered consumers and track whether each service uses it. Private keys and store credentials remain on customer systems.

## Before you start

Use matching API, worker and agent versions. Follow [Set up certificate distribution](vault-first-distribution.md) to register agents, configure local store and deployment profiles, and explicitly choose shared-key mode. Vault, OpenBao KV v2 and Azure Key Vault Secrets are material-store providers. The signed 0.23.0 [Windows Certificate Store](distribution-extensions.md#windows-certificate-store) campaign used OpenBao; Azure Key Vault to Windows needs separate native end-to-end qualification. Shared Windows IIS deployment, independent Linux staging and exact-version Vault/OpenBao cleanup are gated separately.

## Configure consumers and rollout

Open **Certificate Management → Distribution**, or select **Manage distribution** from a certificate's Deployments view. Add consumers using registered agents and customer-local deployment-profile aliases. Mark each consumer required or optional and configure its wave, activation method and verification policy. Disabling a binding does not release its agent/profile alias. A binding cannot be reassigned while its previous destination has live or uncertain work.

Select a published version and review the exact destinations. With workspace
**Job approval** on, a different authorized operator approves the request in
**Jobs**. When it is off and [solo confirmation](../CONFIGURATION.md#certops-job-approval)
is enabled, you can confirm an eligible rollout yourself. Retained versions
and disruptive or approval-required deployments still need a second operator.
Manual distribution is the default. Changes to scope, membership or policy
can require a fresh review. A deployment of a known-revoked published version
fails with `CERTOPS_ROLLOUT_VERSION_INVALID`.

## Maintenance and activation

Configure a consumer's maintenance calendar with its IANA time zone, allowed windows and blackouts. Blackouts take precedence; disruptive activation waits for an allowed window. Supported Linux targets can install files and use an approved local reload profile; unsupported service actions remain unavailable. An administrator may request a scoped, time-limited emergency exception that still requires rollout approval.

Independent Linux preparation, when separately qualified, stages material before activation without changing the destination or proving service use. Activation remains a separate authorized job and requires unchanged scope, intact staged material and an open window. Windows independent staging is unavailable.

## Verify and monitor

Published, installed, served and trusted are different states. Select each consumer's required assurance and freshness policy. Recurring verification and incidents are off by default; enable them deliberately and configure eligible notification recipients. A new source publication does not prove consumers have converged. Required failures and stale canary evidence can pause a rollout; inspect Jobs and explicitly resume when safe.

Distribution PagerDuty recovery targets each integration that accepted the original alert, even if contact groups change. If an endpoint or routing key is removed or rotated, restore the original configuration to deliver recovery, or resolve the incident in PagerDuty. Recovery waits while distribution incident alerts are disabled. If a trigger response is lost, recovery still targets its original integration without assuming acceptance. Failed recovery retries continue with backoff. Legacy blocked alerts with failures in other channels may need manual review, even if only webhooks remain in the retry list. See [PagerDuty incidents](../PAGERDUTY.md).

Discovery reports observed relationships and coverage. A certificate found in a machine store is not proof that a service uses it.

## Discovery and recovery

Use preflight to check current prerequisites without deploying material. For uncertain work, request a separately approved read-only reconciliation before changing the consumer or starting another rollout. The original agent must still have the original local authorization and exact protected journal and installation proof; missing or replaced proof remains unresolved. An inspection can settle an older obligation after a previous edit or rollout, but does not change the original outcome or establish current consumer verification. If its approval becomes stale, request a new inspection and approval.

## Retention

Retention starts in report-only mode. Preview the protection reasons before requesting any action. Referenced, uncertain and rollback-protected versions remain protected. For the qualification, opt-ins and exact-version review required for Vault/OpenBao soft deletion, see [Retention and cleanup](distribution-retention-cleanup.md).

For upgrade precautions, see [Migration compatibility](distribution-compatibility.md).
