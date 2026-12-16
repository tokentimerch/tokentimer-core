# TokenTimer Agent

<a id="1-what-the-agent-is"></a>

Install the agent on the server that holds your certificate keys. The agent connects to TokenTimer over HTTPS. You do not need to open an inbound port.

TokenTimer records each job. The agent checks the permissions you set on the server. Private keys stay there unless you [share a certificate](vault-first-distribution.md) through your own store. TokenTimer never receives the private key.

## Start here

Choose a task in the [setup guide](setup-guide.md#certificate-setup). Install the agent on [Windows](agent/install-windows.md) or [Linux](agent/install-linux.md). For several hosts, [deploy in batches](agent/operations.md#deploy-and-update-agents-at-scale). Check that **Agent fleet** shows a recent heartbeat for the server.

With `execution.enabled: false` the agent can report certificates it finds. It will not run jobs. For discovery only, leave this setting off.

## Test a signed job

A **No-op** job checks that the agent can receive a signed request and send back a result. It makes no certificate changes.

1. In [`config.json`](agent/configuration.md#config-directory), set `enabled` and `dryRun` to `true` inside `execution`. Keep your other settings. If the block is missing, add `"execution": {"enabled": true, "dryRun": true}` to the top-level object.
2. Restart the agent with `Restart-Service TokenTimerAgent` in PowerShell as Administrator or `sudo systemctl restart tokentimer-agent` on Linux. Wait for the next heartbeat.
3. Open **Jobs → Create manual job**. Select **No-op**, **Simulation (dry run)** and your agent. Create the job and get approval if needed.
4. Check for **Dry-run complete** (`dry_run_complete`). If you see `succeeded`, check that you chose a simulation.

The test does not check DNS access, certificate installation or service reloads. With `dryRun` on, the agent refuses jobs that make changes. Review the target and its permissions before turning it off and restarting. For [AD CS](agent/adcs.md#operator-sequence), keep it on through both CA checks.

## Task guides

- [Issue a certificate with DNS and ACME](agent/dns-and-acme.md) or [Microsoft AD CS](agent/adcs.md).
- [Share a certificate](vault-first-distribution.md) and [check supported providers](distribution-extensions.md).
- [Check the certificate your service presents](verify-live-service.md).
- [Edit an enrolled Windows agent](windows-maintenance.md) or [change trust settings](agent/trust-and-key-rotation.md).
- [Fix a failed job, upgrade or retire an agent](agent/operations.md).

## Advanced reference

<details>
<summary>Run the signed test through the API</summary>

1. Call `GET /api/v1/workspaces/{workspaceId}/certops/agents`. Match `items[].agentId` to the `agentId` in the agent's configuration.
2. Use that row's `items[].id` as `assignedAgentId`. Send `POST /api/v1/workspaces/{workspaceId}/certops/jobs` with `{"operation":"noop","mode":"dry_run","assignedAgentId":"REPLACE_WITH_FLEET_AGENT_ROW_UUID"}`.
3. Approve the job if needed. Check that the signed request keeps `mode: "dry_run"` and the job ends in `dry_run_complete`.

</details>

<a id="previous-reference-sections"></a>
<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>
<a id="installer-flags"></a>

[Linux installation](agent/install-linux.md) and [installer flags](agent/linux/installer.md#installer-flags)

<a id="config-directory"></a>
<a id="first-run-registration"></a>
<a id="encrypted-registration-recovery"></a>
<a id="config-reference-configjson"></a>

[Agent configuration reference](agent/configuration.md)

<a id="3-protocol"></a>
<a id="protocol-validation-parity"></a>
<a id="which-agent-gets-a-job-exclusivity-vs-assignment"></a>
<a id="dry-run-and-reconciliation-statuses"></a>
<a id="7-contract-status-and-forward-compatible-fields"></a>

[Agent protocol and job contracts](../../.github/maintainers/certops/agent/protocol.md)

<a id="4-job-security-model"></a>
<a id="ed25519-signature-verification-with-tofu-pinning"></a>
<a id="canonical-payload"></a>
<a id="replay-cache"></a>
<a id="clock-drift-window-checks"></a>
<a id="agent-local-policy"></a>
<a id="6-zero-custody-guarantees"></a>

[Agent security model](agent/security.md)

<a id="signing-key-rotation-lifecycle"></a>
<a id="trust-anchor-distribution-and-revocation"></a>

[Trust distribution and signing-key rotation](agent/trust-and-key-rotation.md)

<a id="5-renewal-execution-chain"></a>
<a id="fail-closed-lease-start"></a>
<a id="lease-renew-endpoint"></a>
<a id="side-effect-journal-and-crash-recovery"></a>

[Job execution and crash recovery](agent/execution.md)

<a id="dns-01-providers"></a>

[DNS and ACME configuration](agent/dns-and-acme.md)

<a id="8-windows-notes"></a>

[Windows runtime reference](agent/windows-runtime.md)

<a id="9-troubleshooting"></a>
<a id="fleet-compatibility-clock-drift-and-liveness-control-plane"></a>
<a id="forced-agent-retirement-and-in-flight-work"></a>
<a id="clean-exit-on-retirement-exit-code-86"></a>
<a id="supported-platform--tool-version-matrix"></a>
<a id="wire-contract-compatibility-upgrade-ordering"></a>

[Agent operations and troubleshooting](agent/operations.md)
