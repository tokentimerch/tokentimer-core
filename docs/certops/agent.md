# TokenTimer Agent

<a id="1-what-the-agent-is"></a>

The agent runs on the host that holds certificate keys. TokenTimer plans and audits work; the agent enforces local policy and executes allowed jobs. It connects outbound to the control plane over HTTPS and does not accept inbound connections. Agent-local private keys stay on that host. Explicitly configured certificate distribution transfers a certificate/key bundle through your material store to authorized consumers while the private key stays outside TokenTimer's control plane.

A locally assembled agent can provide a v1 deployment destination adapter for signed, read-only validation. The job names an opaque zone, destination and material revision that must match local policy. The agent reports a claim-bound receipt with the affected services, permitted effects and snapshot digests. Core does not admit these jobs by default. See the [deployment destination contract](../../packages/contracts/certops/deployment-destination.schema.json).

After an uncertain or blocked appliance deployment, the appliance stays reserved for the same agent. Do not delete the agent's ownership records or database rows. **Operator action:** run an ownership observation, validate the destination again, then queue a deployment that names that observation. When workspace [Job approval](../CONFIGURATION.md#certops-job-approval) is on, a second person approves it. The controller policy must allow owner recovery. If the appliance already serves the new certificate, deploy the next issued certificate instead of repeating the same one. If the agent refused the job before it reserved the appliance locally, queue a new deployment without an observation.

## Start here

1. [Enable CLM](../CONFIGURATION.md#certops-certificate-operations) on the control plane and prepare a workspace bootstrap token.
2. Open the [setup guide](setup-guide.md) and select the result you need. Prepare [local policy](agent/configuration.md) before allowing certificate work.
3. Follow [Linux](agent/install-linux.md) or [Windows](agent/install-windows.md) installation when the guide requests it, verify signed dispatch with a no-op, then opt into the selected operation. From the job
   form, choose the no-op operation and **Simulation (dry run)**. A successful
   simulation reports **Dry-run complete**.

[Deploy and update agents at scale](agent/operations.md#deploy-and-update-agents-at-scale).

## Test a signed job

An agent with `execution.enabled: false` registers, heartbeats, and can report configured certificate discovery; it does not poll for or claim jobs. To test signed jobs, set `execution.enabled: true` and keep `execution.dryRun: true`, then restart and request a job with `mode: "dry_run"`. Real mutating jobs are refused while that safety switch is on. AD CS preflight is a separate real read-only check and can run with local dry-run protection enabled; signed preflight `mode: "dry_run"` is blocked. A no-op proves dispatch/reporting, not the permissions or success of later issuance. Enabling execution does not bypass local policy.

In **Jobs → Create manual job**, choose **No-op**, select **Simulation (dry run)** and the agent, then create the job. Confirm **Dry-run complete**.

## Task guides

- [DNS and ACME](agent/dns-and-acme.md): provider credentials, zone routing, DNS-01, HTTP-01 through a web server directory on Linux, and the external HTTP-01 workflow.
- [Microsoft AD CS](agent/adcs.md): domain-joined Windows enrollment from an enterprise CA. The agent contacts a CA only when a local enrollment rule names that CA and template. Linux and non-domain hosts do not enroll over DCOM. Use a domain-joined Windows agent, or an ACME gateway.
- [Shared certificate distribution](vault-first-distribution.md): publish one version and verify file installation or live TLS on each consumer.
- [Distribution extensions](distribution-extensions.md): OpenBao and Azure Key Vault Secrets, and the separate gate for Windows/IIS shared consumers.
- [Verify the live certificate](verify-live-service.md): compare the actual served identity after installation or renewal.
- [Windows configuration maintenance](windows-maintenance.md): preserve enrolled identity, protected state and private-CA trust.
- [Check revocation](agent/configuration/trust.md#check-revocation) and approve OCSP and CRL addresses.
- [Trust and signing-key rotation](agent/trust-and-key-rotation.md): CA distribution/revocation and signing-key changes.
- [Operations](agent/operations.md): upgrades, troubleshooting, compatibility, and retirement.

## Advanced reference

<details>
<summary>Run the signed test through the API</summary>

For an API-created no-op smoke test, list `GET /api/v1/workspaces/{workspaceId}/certops/agents`, match `items[].agentId` to the local configuration's `agentId`, and use that row's `items[].id` as `assignedAgentId`. Send `POST /api/v1/workspaces/{workspaceId}/certops/jobs` with `{"operation":"noop","mode":"dry_run","assignedAgentId":"REPLACE_WITH_FLEET_AGENT_ROW_UUID"}`; approve it if required by workspace policy, then poll its job endpoint for `dry_run_complete`.

</details>

<a id="previous-reference-sections"></a>
<a id="2-install-and-run"></a>
<a id="installer-script-linux-systemd"></a>
<a id="installer-flags"></a>

[Linux installation](agent/install-linux.md#install-and-run) · [Installer flags](agent/linux/installer.md#installer-flags) · [Windows installation](agent/install-windows.md#install)

<a id="config-directory"></a>
<a id="first-run-registration"></a>
<a id="encrypted-registration-recovery"></a>
<a id="config-reference-configjson"></a>

[Config directory](agent/configuration.md#config-directory) · [First registration](agent/configuration/state.md#first-run-registration) · [Registration recovery](agent/configuration/state.md#encrypted-registration-recovery) · [Configuration fields](agent/configuration.md#config-reference-configjson) · [Contact groups](agent/configuration.md#contact-groups-for-discovered-certificates)

<a id="3-protocol"></a>
<a id="protocol-validation-parity"></a>
<a id="which-agent-gets-a-job-exclusivity-vs-assignment"></a>
<a id="dry-run-and-reconciliation-statuses"></a>
<a id="7-contract-status-and-forward-compatible-fields"></a>

[Agent protocol](../../.github/maintainers/certops/agent/protocol.md#protocol) · [Validation](../../.github/maintainers/certops/agent/protocol.md#protocol-validation-parity) · [Assignment](../../.github/maintainers/certops/agent/protocol.md#which-agent-gets-a-job-exclusivity-vs-assignment) · [Dry runs and reconciliation](../../.github/maintainers/certops/agent/protocol.md#dry-run-and-reconciliation-statuses) · [Contract status](../../.github/maintainers/certops/agent/protocol.md#contract-status-and-forward-compatible-fields)

<a id="4-job-security-model"></a>
<a id="ed25519-signature-verification-with-tofu-pinning"></a>
<a id="canonical-payload"></a>
<a id="replay-cache"></a>
<a id="clock-drift-window-checks"></a>
<a id="agent-local-policy"></a>
<a id="6-zero-custody-guarantees"></a>

[Job security](agent/security.md#job-security-model) · [Signing key pinning](agent/security.md#ed25519-signature-verification-with-tofu-pinning) · [Signed payload](agent/security.md#canonical-payload) · [Replay cache](agent/security.md#replay-cache) · [Clock drift](agent/security.md#clock-drift-window-checks) · [Local policy](agent/security.md#agent-local-policy) · [Key custody](agent/security.md#zero-custody-guarantees)

<a id="signing-key-rotation-lifecycle"></a>
<a id="trust-anchor-distribution-and-revocation"></a>

[Signing key rotation](agent/trust-and-key-rotation.md#signing-key-rotation-lifecycle) · [Trust distribution and revocation](agent/trust-and-key-rotation.md#trust-anchor-distribution-and-revocation)

<a id="5-renewal-execution-chain"></a>
<a id="fail-closed-lease-start"></a>
<a id="lease-renew-endpoint"></a>
<a id="side-effect-journal-and-crash-recovery"></a>

[Renewal execution](agent/execution.md#renewal-execution-chain) · [Lease start](agent/execution.md#fail-closed-lease-start) · [Lease renewal](agent/execution.md#lease-renew-endpoint) · [Crash recovery](agent/execution.md#side-effect-journal-and-crash-recovery)

<a id="dns-01-providers"></a>

[DNS-01 providers and credentials](agent/dns-and-acme.md#dns-01-providers)

<a id="8-windows-notes"></a>

[Windows runtime reference](agent/windows-runtime.md#windows-notes)

<a id="9-troubleshooting"></a>
<a id="fleet-compatibility-clock-drift-and-liveness-control-plane"></a>
<a id="forced-agent-retirement-and-in-flight-work"></a>
<a id="clean-exit-on-retirement-exit-code-86"></a>
<a id="supported-platform--tool-version-matrix"></a>
<a id="wire-contract-compatibility-upgrade-ordering"></a>

[Troubleshooting](agent/operations.md#troubleshooting) · [Fleet compatibility and clock drift](agent/operations/compatibility.md#fleet-compatibility-clock-drift-and-liveness-control-plane) · [Supported versions](agent/operations/compatibility.md#supported-platform--tool-version-matrix) · [Upgrade order](agent/operations/compatibility.md#wire-contract-compatibility-upgrade-ordering) · [Forced retirement](agent/operations/retirement.md#forced-agent-retirement-and-in-flight-work) · [Exit 86](agent/operations/retirement.md#clean-exit-on-retirement-exit-code-86)
