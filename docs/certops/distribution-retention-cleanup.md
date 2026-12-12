# Retention and exact-version cleanup

Retention preview is report-only by default and never authorizes deletion. Existing workspaces retain at least 30 days, three versions and seven days of rollback preservation by default. The duration starts at publication, or creation if publication time is unavailable; it is not a guarantee measured from last use. Active references and uncertain operations remain protected.

Vault and OpenBao KV v2 exact-version soft deletion require separately qualified agent capabilities, explicit API, group and customer-local opt-ins, and a human decision on the exact version. Both cleanup capabilities are absent from the current production manifest. Azure version cleanup, purge, destroy and metadata deletion are not supported.

## Operator workflow

1. Review the store namespace, consumer references and retention policy in Distribution. Keep **Report only** enabled while inspecting eligibility and protection reasons.
2. Once the relevant cleanup capability is qualified, configure the agent's local cleanup policy and metadata-only credential, enable CERTOPS_MATERIAL_CLEANUP_ENABLED on the API, and allow cleanup requests for the group.
3. Select the eligible version and review the cleanup request. Confirm it when [solo confirmation](../CONFIGURATION.md#job-approval) is enabled. In independent mode, a different authorized operator approves it in **Jobs**.
4. Inspect the job and retention view. A claimed cleanup permanently fences its version against reuse; approval, claim and completed deletion are distinct states. History remains visible.

The agent needs permission to read the exact object's metadata and soft-delete its selected version. Use a separate customer-local cleanup credential; do not grant bundle reads, destroy, metadata deletion or purge. Customer-local policy can enforce stricter retention than the group. At least two available versions remain protected.

## Interrupted cleanup

Keep the original job and customer-local journal. After correcting the cause, retry the original authorized intent. The agent checks provider metadata before attempting deletion. If authority expired or changed, review the same fenced version again using the installation’s approval mode. Retry and fresh review preserve the fence. Missing or invalid provider evidence leaves the outcome uncertain.

See [Distribution](distribution-lifecycle.md) for consumer setup, verification and recovery, and [Migration compatibility](distribution-compatibility.md) for upgrade precautions.
