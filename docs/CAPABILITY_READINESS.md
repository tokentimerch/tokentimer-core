# Capability readiness

The **Workspace readiness** panel in the Control Center, below the asset overview, shows what works in a workspace, what does not and what to do next. It covers imports, auto-sync, agents, issuers, renewals and alert channels.

Workspace managers and admins can see it. Viewers cannot open the Control Center.

Opening the panel reads results that TokenTimer already stored. It never contacts an agent, an issuer or a delivery provider.

## States

| State | Meaning |
|---|---|
| **Ready** | An end-to-end result proves that the capability works, and that result is still recent. |
| **Needs attention** | A known problem or an unconfirmed result needs a person. |
| **Not verified** | The capability is set up, but nothing recent proves that it works. |
| **Not configured** | Nothing is set up yet. |

A saved configuration that has never been used is **Not verified**. A connected agent is also **Not verified** until it completes a job, because a heartbeat does not prove that the agent can deploy a certificate.

A capability takes the state of its most urgent item. If one of five connections fails, the capability shows **Needs attention** and names that connection.

A feature that your edition, plan or deployment does not offer shows **Unavailable** with the reason. It has no state.

## What counts as proof

| Capability | Proof | Stays valid for |
|---|---|---|
| Asset import | The last import completed without errors | 30 days |
| Auto-sync | The last sync succeeded | Until one hour after the next sync was due |
| Agents | The agent is connected and completed a job | 90 days for the job. The [agent offline threshold](CONFIGURATION.md) applies to the connection |
| Issuers | The issuer issued a certificate | 90 days |
| Renewals | One renewal succeeded, and each certificate set to renew has an available path | 90 days for the renewal |
| Alert channels | The provider accepted an alert or a test message | 30 days |

An import from a file, an integration, a certificate (PEM) or the domain checker counts. Hosts that the domain checker could not reach count as errors. The dashboard sends these hosts in batches, and a missing batch counts as an error too. A cancelled import is not a completed one.

A sync that stops before it finishes, for example because the worker restarted, shows **Needs attention** until a later sync completes.

A certificate is set to renew when TokenTimer manages it, it has a renewal profile and automatic renewal is on. A renewal that waits for the issuer counts once the certificate is installed. A job that an agent refuses counts as failed.

An AD CS renewal needs a CA check from the last 24 hours. TokenTimer requests one when a renewal is due, so an older check is not a problem before that.

For alert channels, the provider accepting a message does not prove that a person received it. Check the inbox or channel yourself after you set one up.

## Unconfirmed results

Sometimes an action ends without a clear answer. A webhook can receive a test and fail to reply in time, or an agent can lose contact during a renewal. Repeating the action could apply it twice, so the panel asks you to check what happened first.

The panel stops asking when one of these happens:

- For an alert channel, a later test or alert is accepted.
- For an agent job, TokenTimer gets proof that the certificate is installed, or a later job succeeds for the same certificate and the same kind of work.

## Certificates with a coverage gap

The panel also counts managed certificates with a gap. Each count opens the certificate list with the same certificates.

| Gap | Meaning |
|---|---|
| **No renewal failure alerts** | Nobody would be told if the renewal failed. The list shows why: the certificate is not linked to an asset, the workspace has no admin to notify, or its contact groups have no email or webhook. |
| **No renewal profile** | The certificate has no renewal profile. |
| **Renewal turned off** | The profile is disabled or archived, or automatic renewal is off for the certificate. |
| **Key not deployable by an agent** | An agent cannot renew the certificate because it cannot use its private key. |

A certificate can have more than one gap.

## Reasons and next steps

Reason codes are stable and can be used in scripts. The wording can change.

The next step appears as a link when your role allows it. Otherwise the panel names the role to ask.

<!-- reasons:start -->

### Asset import

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_import` | No import has been recorded in this workspace. | Import assets |
| Needs attention | `import_partial` | The last import finished with errors. | Review the import |
| Needs attention | `import_cancelled` | The last import was cancelled before it finished. | Import the remaining rows |
| Not verified | `import_evidence_expired` | The last completed import is more than 30 days old. | Import again |
| Ready | `import_verified` | The last import completed. | None |

### Auto-sync

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_auto_sync` | No auto-sync is set up. | Set up auto-sync |
| Needs attention | `sync_failed` | The last sync failed. | Review the connection |
| Needs attention | `sync_partial` | The last sync finished with errors. | Review the last sync |
| Needs attention | `sync_interrupted` | The last sync stopped before it finished. | Review the last sync |
| Not verified | `sync_never_ran` | This auto-sync has never run. | Run a sync |
| Not verified | `sync_overdue` | The next sync is more than one hour late. | Check the schedule |
| Not verified | `sync_paused` | Auto-sync is paused. | Review auto-sync |
| Ready | `sync_verified` | The last sync succeeded and the next one is on schedule. | None |

### Agents

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_agent` | No agent is registered. | Add an agent |
| Needs attention | `agent_job_uncertain` | A job ended without a confirmed result. | Verify the job result |
| Needs attention | `agent_offline` | The agent has stopped reporting. | Check the agent |
| Needs attention | `agent_job_failed` | The agent's last job failed. | Open the job |
| Not verified | `agent_job_missing` | The agent is connected but has never completed a job. | Review the agent |
| Not verified | `agent_evidence_expired` | The agent has not completed a job for 90 days. | Review the agent |
| Ready | `agent_verified` | The agent is connected and has completed a job. | None |

### Issuers

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_issuer` | No certificate issuer is set up. | Set up an issuer |
| Needs attention | `issuance_uncertain` | A certificate request ended without a confirmed result. | Verify with the issuer |
| Needs attention | `issuer_revalidation_required` | The issuer changed and must be validated again. | Validate the issuer |
| Needs attention | `issuer_preflight_failed` | The last issuer check failed. | Open the check |
| Needs attention | `issuance_failed` | The last certificate request failed. | Open the job |
| Not verified | `issuance_missing` | The issuer has not issued a certificate yet. | Review the issuer |
| Not verified | `issuer_evidence_expired` | The issuer has not issued a certificate for 90 days. | Review the issuer |
| Ready | `issuer_verified` | The issuer has issued a certificate recently. | None |

### Renewals

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_renewal` | No certificate is set to renew automatically. | Set up renewal |
| Needs attention | `renewals_paused` | Certificate operations are paused for this workspace. | Review the pause |
| Needs attention | `renewal_uncertain` | A renewal ended without a confirmed result. | Verify the renewal result |
| Needs attention | `renewal_failed` | The last renewal failed. | Open the job |
| Needs attention | `renewal_path_unavailable` | No agent can renew the certificate right now. | Review the certificate |
| Needs attention | `renewal_path_degraded` | Some renewal paths are unavailable. | Review the certificate |
| Not verified | `renewal_path_unknown` | The renewal path cannot be determined. | Review the certificate |
| Not verified | `renewal_missing` | Renewal is set up but has never succeeded. | Review renewals |
| Not verified | `renewal_evidence_expired` | No renewal has succeeded for 90 days. | Review renewals |
| Ready | `renewal_verified` | A renewal succeeded recently and every renewal path is available. | None |

### Alert channels

| State | Code | Shown as | Next step |
|---|---|---|---|
| Not configured | `no_alert_channel` | No contact group has an alert channel. | Set up alerts |
| Needs attention | `channel_uncertain` | The last test ended without a confirmed result. | Check the destination first |
| Needs attention | `channel_provider_missing` | The delivery provider is not configured. | Configure the provider |
| Needs attention | `channel_failed` | The provider did not accept the last message. | Review the channel |
| Needs attention | `email_test_failed` | The last test email was not accepted. | Review the mail server |
| Needs attention | `channel_blocked` | The last alert was blocked before it was sent. | Review recipients |
| Needs attention | `channel_over_limit` | The monthly alert limit is reached. Alerts are not sent through this channel. | Review the channel |
| Needs attention | `channel_not_in_plan` | The current plan does not send alerts through this channel. | Review the channel |
| Not verified | `channel_untested` | No message has been accepted in the last 30 days. | Send a test |
| Not verified | `whatsapp_dry_run` | WhatsApp messages are not sent because WHATSAPP_DRY_RUN is on. | Review the provider |
| Not verified | `email_untested` | No email has been accepted in the last 30 days. | Send a test email |
| Ready | `channel_verified` | The provider accepted a recent message. This does not prove that someone received it. | None |

<!-- reasons:end -->

If a check itself cannot be completed, the capability shows **Not verified** with the code `check_unavailable`. The other capabilities stay visible.

## Limits

- An integration import that stops with a server error leaves no import record. The panel keeps showing the previous import.
- File imports made before this feature was installed are not recorded.
- When `WHATSAPP_DRY_RUN` is on, WhatsApp stays **Not verified** because no message leaves the server.
- A webhook test counts only when it is sent for a workspace, as the dashboard does.
- A successful email delivery stays valid for 30 days, even if the mail server settings change in the meantime. Send a test email after you change them.

## API

`GET /api/v1/workspaces/{id}/control-center/readiness` returns the same information. It needs the workspace manager or admin role. The response follows [`capability-readiness.schema.json`](../packages/contracts/api/capability-readiness.schema.json), also described in the [OpenAPI document](../packages/contracts/openapi/openapi.yaml).

- `state` is one of `ready`, `needs_attention`, `not_verified` or `not_configured`. It is `null` when `availability.available` is `false`.
- `evidence` keeps three facts apart: `configured`, `executed` and `verified`.
- `evidence.lastVerifiedAt` is the last success of the capability in this workspace. It can belong to another item than the one in `reason.subject`.
- `lastCheckedAt` is the date of the last result. `expiresAt` is when it stops being proof.
- `reference` identifies the job or sync run behind a problem. Quote it when you ask for help.
- `action.kind` is `set_up`, `fix`, `review` or `verify`. `verify` means that a result is not confirmed or that recent proof is missing. When a reason says that a result is not confirmed, look at it before you act again.
- `isComplete` is `false` when at least one source could not be read.

New capability ids and reason codes can appear in any release. Show `title` and `summary` when you do not recognize one.

## Add a capability

Contributors register a capability instead of editing the panel or the route. [ADR-0019](adr/0019-capability-readiness-contract.md) records why.

1. Register each reason with `registerReadinessReason(code, { summary, action })`.
2. Register the capability with `registerReadinessCapability({ id, title, requires }, load)`. `requires` lists the onboarding capabilities it depends on. The capability is unavailable only when all of them are.
3. In `load`, read stored facts and return `checks`. Report `executedAt`, `verifiedAt`, `expiresAt`, `problem` and `uncertain`. The contract works out the state, so a source cannot declare itself ready.
4. If the next step opens a page the dashboard does not know yet, add it to `readinessLinks.js`.
5. Add a PostgreSQL test for each state, including a failure that is then fixed.

For example, a check of the OCSP and CRL endpoints that agents use could look like this:

```js
registerReadinessReason("revocation_endpoint_unreachable", {
  summary: "An agent could not reach a revocation endpoint.",
  action: { kind: "fix", label: "Review the agent", page: "agents" },
});
registerReadinessCapability(
  { id: "revocation_checks", title: "Revocation checks", requires: ["certops.core"] },
  async ({ db, workspaceId }) => ({ checks: await readRevocationChecks(db, workspaceId) }),
);
```

`load` must not contact anything outside the database. An action that needs the network belongs in a job or worker that stores its result.

Never rename a reason code. Add a new one, and keep the old one for as long as stored links or scripts can use it. An edition can change the wording or the next step of an existing code with `{ replace: true }`.
