# Retire an agent

Retire the agent in the fleet panel after its jobs finish. `install-agent.sh --uninstall` or `install-agent.ps1 --uninstall` removes the service and app while preserving state. Review and back up custody and recovery state before any manual deletion.

## Forced agent retirement and in-flight work

A retire without `force` is **refused** while the agent still holds actively
leased jobs (`countActivelyLeasedJobs` in `agentRegistry.js`):
`409 CERTOPS_AGENT_RETIRE_BLOCKED` with a `dependencies.leasedJobs` count.
Waiting for the job to finish is the normal path.

`force: true` requires an attributable `reason`, enforced server-side
(`400 CERTOPS_AGENT_RETIRE_REASON_INVALID`), not merely in the dashboard
form: a forced retire can abandon real work, so the audit trail must say
why. When an operator force-retires an agent (`POST .../agents/:id/retire`
with `force: true`), the control plane does **not** wait for the lease
reaper:

1. Jobs still in `claimed` (no execution start reported) are immediately
   `cancelled` with `error_code: CERTOPS_AGENT_FORCE_RETIRED`.
2. Jobs in `running` are moved to `orphaned_unknown_effect` with
   `needsOperatorReconciliation: true`, because a side effect (for example a
   deploy) may already have happened without a reported result.
3. Subsequent result/evidence submissions from that agent are rejected with
   HTTP 410.

The response reports both id lists (`fenced.cancelledJobIds`,
`fenced.orphanedJobIds`) and the `CERTOPS_AGENT_RETIRED` audit event records
`force`, `reason`, `leasedJobs`, and both lists. Retirement is idempotent:
retiring an already-retired agent returns 200 with the original `retiredAt`
and fences nothing a second time.

Operators must review the jobs list for `needsOperatorReconciliation` (or
status `orphaned_unknown_effect`) and reconcile hosts manually before
re-dispatching work for the same certificate/target.

## Clean exit on retirement (exit code 86)

A retired agent that learns of its own retirement (heartbeat/claim answered
410) exits with **`AGENT_RETIRED_EXIT_CODE = 86`**
(`packages/agent/src/index.js`), matched by `RestartPreventExitStatus=86` in
`packages/agent/scripts/tokentimer-agent.service`. The unit is
`Restart=always`, so without that pairing systemd would respawn a
decommissioned agent into an endless heartbeat-410 loop (ADR-0002 clean
retirement).

Operational consequence worth stating for support: a unit sitting
`inactive (dead)` with `status=86` is **not** a crash. It is the designed
terminal state of a retired agent, and it is visually easy to confuse with
the `activating (auto-restart)` / `status=1/FAILURE` loop that a genuine
startup or registration failure produces. Only the latter needs
`journalctl -u tokentimer-agent` triage.

[Uninstall the service](../operations.md#upgrade-and-uninstall)
