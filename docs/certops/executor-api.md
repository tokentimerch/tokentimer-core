<a id="certops-machine-apis-executor-and-cert-manager-controller"></a>

# Certificate Lifecycle Management (CLM) machine APIs (executor and cert-manager controller)

Certificate Lifecycle Management (CLM) uses the existing CertOps machine API. In code and API references, `certops` paths, `certops:*` token scopes, and `CERTOPS_*` configuration names refer to this same certificate lifecycle capability; use those technical identifiers as documented.

Reference for external systems that report certificate lifecycle events and
for the in-cluster cert-manager controller. These machine transports are separate from the native
agent protocol. See
`.github/maintainers/certops/CONTEXT.md` for domain language and ADR-0006 for where the
executor jobs/evidence UI lives in the dashboard.

Every request/response example in this document is exercised verbatim in
`tests/integration/certops-docs-fixtures.test.js` (fixtures in
`tests/fixtures/certops-docs-examples.js`) against the real executor routes.
If validation or response shape changes, that test fails before this doc
goes stale.

To request a renewal from CI, see the [CI examples](../../examples/ci/README.md).
They use a workspace automation token with the `renew` scope. A request may require human
Job approval. Check the final job and its installation evidence separately.

## 1. Create an executor token

Machine tokens are scoped API keys for non-human callers (scripts, CI jobs,
certbot/ACME hooks). Create one from the dashboard: workspace manager or
admin role, `/certops/settings` page (Settings tab), "Machine API tokens" panel.
The same Settings tab holds the [workspace Job approval setting](../CONFIGURATION.md#job-approval)
(`certOpsRequireApprovalAlways`).

- Format: `ttx_<id>_<secret>` (`apps/api/services/certops/apiTokens.js`).
- The plaintext token is shown exactly once, in the create-token response.
  TokenTimer stores only a SHA-256 hash of the token; it cannot be retrieved
  or re-displayed later, including by TokenTimer staff. Store it in a secret
  manager immediately, or you will need to revoke it and create a new one.
- Allowed scopes (`ALLOWED_SCOPES` in `apiTokens.js`), grant the minimum an
  executor needs:
  - `certops:read` - reserved for a future read API.
  - `certops:jobs:read` - reserved for a future read API.
  - `certops:events:write` - report job lifecycle events (section 2 below).
  - `certops:evidence:write` - attach evidence records (separate from
    `certops:events:write`; an events-only token cannot attach evidence,
    and a request that includes evidence with an events-only token is
    rejected).
  - `certops:observations:write` - report normalized public cert-manager
    observations through the controller route.
  - `certops:provision:execute` - fetch the next narrow cert-manager
    provisioning command bound to the token's cluster.
  - No machine-token read route exists yet, so `certops:read` and
    `certops:jobs:read` are accepted and stored but not yet enforced by any
    route. They remain forward-compatible with a later machine-token read API.
- A token containing either controller scope requires an immutable lowercase
  RFC 1123 `controllerClusterId` at creation. A cluster binding is rejected on
  tokens without a controller scope. The authenticated workspace and cluster,
  never body values alone, establish controller provenance.
- Scopes do not inherit from or imply one another. In particular, read,
  event, evidence, and observation scopes do not grant provisioning access.
- Tokens can have an optional expiry and are revocable at any time from the
  same panel. Revoking breaks any executor using that token immediately.
- Machine-token auth has no session dependency and is not subject to CSRF
  checks (the executor route prefixes below are the only CSRF-exempt paths,
  fail-closed by default elsewhere).

## 2. Report events

```
POST /api/v1/certops/executor/events
POST /api/v1/certops/jobs/:jobId/events
```

Requires `certops:events:write`. The per-job route (`/jobs/:jobId/events`)
takes `jobId` from the URL and rejects a body `jobId` that disagrees with it;
the aggregate route (`/executor/events`) requires `jobId` in the body. Both
routes require `workspaceId` in the body and reject it if it does not match
the token's own workspace (403 `CERTOPS_EXECUTOR_WORKSPACE_MISMATCH`).

A job must already exist before an executor can report against it.
**TokenTimer creates jobs, not the executor** (there is no public "create
job" API for executors); jobs come from the workspace's existing
CLM flows. Posting to an unknown `jobId` returns 404
`CERTOPS_JOB_NOT_FOUND`.

Body (verified in `tests/integration/certops-docs-fixtures.test.js`):

```json
{
  "schemaVersion": 1,
  "eventId": "evt-2026-07-12-000001",
  "workspaceId": "0b8f2e2a-6e2a-4c2a-9b1a-1a2b3c4d5e6f",
  "jobId": "5f3a1c9e-7d21-4e11-8b2a-9c7d6e5f4a3b",
  "status": "succeeded",
  "eventType": "job.completed",
  "occurredAt": "2026-07-12T10:00:00.000Z",
  "message": "certificate renewed and reloaded",
  "metadata": [{ "name": "cert.serial", "value": "0a1b2c" }]
}
```

A successful submission returns **HTTP 202** (Accepted), not 200/201:

```json
{
  "ok": true,
  "eventId": "...",
  "logId": "...",
  "jobId": "5f3a1c9e-7d21-4e11-8b2a-9c7d6e5f4a3b",
  "status": "succeeded",
  "evidenceIds": [],
  "duplicate": false,
  "idempotent": false
}
```

- Both `status` and `workspaceId` are required top-level fields, not
  optional. `status` must be one of the job/log statuses accepted by
  `normalizeStatus` (`apps/api/routes/certops-executor.js`); it cannot be
  `queued`. `eventType` is one of `job.accepted`, `job.started`,
  `job.progress`, `job.completed`, `job.failed`, `job.rejected`,
  `evidence.attached`.
- `metadata`, when present, is an array of `{ "name": string, "value":
  string|number|boolean|null }` entries, not a free-form object. Metadata
  entry names must not look like key/credential fields (the contract in
  `packages/contracts/certops/executor-event.schema.json` rejects names
  matching private-key/secret/password patterns outright).
- `eventId` makes ingestion idempotent per `(workspaceId, jobId, eventId)`:
  replaying the same `eventId` with the same payload is a no-op (still
  returns 202, `idempotent: true`); replaying it with a different payload
  returns 409 `CERTOPS_EXECUTOR_EVENT_CONFLICT`.
- Job status transitions are monotonic. Once a job reaches a terminal status
  (`succeeded`, `failed`, `rejected`, `blocked`, `cancelled`,
  `dry_run_complete`, `orphaned_unknown_effect` — the full
  `TERMINAL_JOB_STATUSES` set in `apps/api/services/certops/jobs.js`), later
  events are still accepted (202, logged) but do not reopen or change the
  stored status.
- Unknown top-level fields are rejected, not silently dropped.
- If the body's `workspaceId`/`jobId` conflicts with the per-job route's path
  parameters, the request is rejected with 403
  `CERTOPS_EXECUTOR_WORKSPACE_MISMATCH` (workspace) or a jobId-mismatch 400.
  Evidence-mode requests (section 3) sent with any `eventType` other than
  `evidence.attached` are rejected with 400
  `CERTOPS_EXECUTOR_EVENT_TYPE_INVALID`.

## 3. Attach evidence

```
POST /api/v1/certops/jobs/:jobId/evidence
```

This is the same underlying handler as section 2's per-job events route,
called in evidence mode: it forces `eventType` to `evidence.attached` and
requires `certops:evidence:write` (an events-only token is rejected). You
report evidence either inline as an `evidence` array on a events-route call
that also holds `certops:evidence:write`, or by calling this dedicated route,
whose body is a single event envelope carrying one or more `evidence` items:

```json
{
  "schemaVersion": 1,
  "eventId": "evt-2026-07-12-000002",
  "workspaceId": "0b8f2e2a-6e2a-4c2a-9b1a-1a2b3c4d5e6f",
  "jobId": "5f3a1c9e-7d21-4e11-8b2a-9c7d6e5f4a3b",
  "status": "accepted",
  "eventType": "evidence.attached",
  "occurredAt": "2026-07-12T10:05:00.000Z",
  "evidence": [
    {
      "schemaVersion": 1,
      "evidenceId": "ev-2026-07-12-000001",
      "eventType": "certificate.observed",
      "source": "executor",
      "observedAt": "2026-07-12T10:05:00.000Z",
      "certificateId": "cert-web-01",
      "summary": "Observed public certificate fingerprint after renewal",
      "metadata": [{ "name": "issuer", "value": "Let's Encrypt" }]
    }
  ]
}
```

Evidence `eventType` values (distinct from the event-envelope `eventType`
above): `certificate.observed`, `deployment.checked`, `deployment.updated`,
`validation.passed`, `validation.failed`, `policy.checked`
(`apps/api/services/certops/evidence.js`).

A successful submission is also **HTTP 202**, with `evidenceIds` populated:

```json
{
  "ok": true,
  "jobId": "5f3a1c9e-7d21-4e11-8b2a-9c7d6e5f4a3b",
  "status": "accepted",
  "evidenceIds": ["..."],
  "redactionApplied": false
}
```

Redaction and rejection are two different code paths, do not conflate them:

- **Never send private key material. It is always rejected, never
  redacted.** Any payload matching known private-key patterns (PEM key
  blocks, PKCS#8/PKCS#1 headers, etc., detected by
  `containsPrivateKeyMaterial` in `apps/api/utils/secretMaterial.js`) is
  rejected outright with **HTTP 422** `PRIVATE_KEY_MATERIAL_REJECTED`,
  after applicable authentication and before persistence. This
  applies to the whole request body, not just the `evidence`/`output`
  fields.
- Separately, generic secret-shaped fields (tokens, passwords, API keys,
  matched by `redactGenericSecretsWithReport` in the same file) found in
  evidence `output` are redacted in place to `[REDACTED]` and the evidence
  *is still stored*, with the response reporting `redactionApplied: true`
  (and a redaction count in the audit log). This redaction path is for
  incidental secrets accidentally captured in command output, not an
  alternative to the private-key rejection above.
- Evidence `output` is size-limited (64 KB, `MAX_REDACTED_OUTPUT_BYTES`,
  checked on the raw input before redaction runs); oversized output is
  rejected with `CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE` (HTTP 413) rather than
  truncated silently.

## 4. Rate limiting

Every machine token is limited to a default of 120 requests per 60-second
window (`apps/api/middleware/machine-token-rate-limit.js`). The limiter key is
`certops-machine:<workspaceId>:<tokenPrefix>[:<machineId>]`, with **no route
segment**: a single token shares one bucket across the executor event/evidence,
controller observation, and provisioning-command routes, not a separate budget
per route. Exceeding the limit returns HTTP 429
`CERTOPS_MACHINE_RATE_LIMITED` with a `Retry-After` header (seconds). The
shared bucket is a deliberate design decision: a single token's traffic
budget applies uniformly across the executor route family instead of
resetting per route.

## 5. Error codes

| HTTP | Code | Meaning |
|---|---|---|
| 401 | `CERTOPS_API_TOKEN_UNAUTHORIZED` | Missing, malformed, unknown, revoked, or expired token. |
| 403 | `CERTOPS_API_TOKEN_SCOPE_DENIED` | Token is valid but lacks a required scope for this route. |
| 403 | `CERTOPS_EXECUTOR_WORKSPACE_MISMATCH` | Body `workspaceId`/`jobId` conflicts with the token's bound workspace or the per-job route's path parameter. |
| 400 | `CERTOPS_EXECUTOR_EVENT_INVALID` | Malformed event payload: bad schema, unknown top-level/evidence-item field, invalid `eventType`, malformed IDs. |
| 400 | `CERTOPS_EXECUTOR_EVENT_TYPE_INVALID` | Evidence-mode request (`/jobs/:jobId/evidence`) sent with an `eventType` other than `evidence.attached`. |
| 404 | `CERTOPS_JOB_NOT_FOUND` | `jobId` does not reference a job TokenTimer already knows about. |
| 409 | `CERTOPS_EXECUTOR_EVENT_CONFLICT` | Same `eventId` replayed with a different payload than the one first accepted. |
| 422 | `PRIVATE_KEY_MATERIAL_REJECTED` | Payload matched a known private-key pattern; rejected before persistence, after applicable authentication. |
| 413 | `CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE` | Evidence `output` exceeds the 64 KB pre-redaction size cap. |
| 429 | `CERTOPS_MACHINE_RATE_LIMITED` | Token exceeded its shared rate-limit bucket (see section 4). |
| 404 | `NOT_FOUND` | CLM is disabled for the workspace (`certops.enabled` fail-closed) or the route does not exist; identical response either way. |
| 403 | `CERTOPS_CONTROLLER_OBSERVATION_CLUSTER_MISMATCH` | An observation does not match the token's immutable cluster binding. |
| 403 | `CERTOPS_CONTROLLER_PROVISIONING_CLUSTER_MISMATCH` | A provisioning command does not match the token's immutable cluster binding. |
| 409 | `CERTOPS_WORKSPACE_PAUSED` | New provision intent or provisioning command delivery is paused; passive observation/event/evidence reporting remains available. |

All error bodies use the flat envelope
`{ "error": "<human-readable message>", "code": "<ERROR_CODE>" }` (an optional
`details` field may carry validation specifics), with no sensitive data
(tokens, key material, raw secrets) ever echoed back.

## 6. Minimal external executor example

For a reporting demonstration, create an approved `noop` job from a human session in a workspace without native agents claiming that work. Native `renew` jobs require agent custody and a stored profile. Use one new reporting job per execution attempt; terminal jobs never reopen. The shell examples require Bash, curl, and `uuidgen`.

A plain HTTP loop is enough to be a valid executor; there is no SDK
requirement.

```bash
#!/usr/bin/env bash
# minimal-executor.sh - illustrative only, not a shipped tool
set -euo pipefail

API_BASE="https://<workspace-host>/api/v1"
TOKEN="ttx_<id>_<secret>"          # certops:events:write + certops:evidence:write
WORKSPACE_ID="<your workspace id>"
JOB_ID="$1"                        # must already exist; executors do not create jobs

curl -sS -X POST "$API_BASE/certops/jobs/$JOB_ID/events" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"schemaVersion\":1,\"eventId\":\"$(uuidgen)\",\"workspaceId\":\"$WORKSPACE_ID\",\"jobId\":\"$JOB_ID\",\"status\":\"running\",\"eventType\":\"job.started\",\"occurredAt\":\"$(date -u +%FT%TZ)\"}"

# ... do the certificate work (renew/deploy/reload) out of band ...

curl -sS -X POST "$API_BASE/certops/jobs/$JOB_ID/events" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"schemaVersion\":1,\"eventId\":\"$(uuidgen)\",\"workspaceId\":\"$WORKSPACE_ID\",\"jobId\":\"$JOB_ID\",\"status\":\"succeeded\",\"eventType\":\"job.completed\",\"occurredAt\":\"$(date -u +%FT%TZ)\"}"
```

## 7. certbot / acme.sh renewal hook example

Both certbot's `--deploy-hook` and acme.sh's `--renew-hook` run a shell
command after a successful renewal, with the renewed domain/paths available
as environment variables. Report success from that hook; report failure from
your own error handling around the renewal command (certbot/acme.sh do not
invoke deploy hooks on failure).

```bash
#!/usr/bin/env bash
# certbot-deploy-hook.sh
# certbot renew --deploy-hook /path/to/certbot-deploy-hook.sh
set -euo pipefail

API_BASE="https://<workspace-host>/api/v1"
TOKEN="ttx_<id>_<secret>"
WORKSPACE_ID="<your workspace id>"
JOB_ID="<job id issued for this certificate's renewal>"

curl -sS -X POST "$API_BASE/certops/jobs/$JOB_ID/events" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"schemaVersion\":1,\"eventId\":\"$(uuidgen)\",\"workspaceId\":\"$WORKSPACE_ID\",\"jobId\":\"$JOB_ID\",\"status\":\"succeeded\",\"eventType\":\"job.completed\",\"occurredAt\":\"$(date -u +%FT%TZ)\",\"message\":\"renewed via certbot for $RENEWED_DOMAINS\"}"

curl -sS -X POST "$API_BASE/certops/jobs/$JOB_ID/evidence" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"schemaVersion\":1,\"eventId\":\"$(uuidgen)\",\"workspaceId\":\"$WORKSPACE_ID\",\"jobId\":\"$JOB_ID\",\"status\":\"accepted\",\"eventType\":\"evidence.attached\",\"occurredAt\":\"$(date -u +%FT%TZ)\",\"evidence\":[{\"schemaVersion\":1,\"evidenceId\":\"$(uuidgen)\",\"eventType\":\"deployment.updated\",\"source\":\"executor\",\"observedAt\":\"$(date -u +%FT%TZ)\",\"summary\":\"nginx reloaded after cert renewal\"}]}"
```

Do not include `$RENEWED_LINEAGE` file contents (certbot's live cert/key
directory) in any event or evidence payload; only reference paths or
fingerprints, never key material. `--deploy-hook` and `--renew-hook` scripts
run with access to the private key on disk, but nothing derived from that key
should ever be sent to TokenTimer, and if it is, the request is rejected
(section 3), not silently accepted.

## 8. Timeline in the dashboard

Reported events and evidence show up under `/certops/jobs` (`/certops/operations`
permanently redirects there) - Executor jobs panel + evidence timeline - for
workspace managers/admins, with status badges, redaction markers, and audit
links where available. See
`apps/dashboard/src/components/certops/{JobStatusBadge,EvidenceTimeline,CertificateTimeline}.jsx`.
Use **Timeline order** under Preferences, Appearance, to switch between **Oldest first**
and **Newest first**. The browser remembers the choice. It is not stored on the server.
The jobs list and **Agent output** keep their own order.
For failed renewals, the timeline shows when an alert was requested, queued,
skipped, and any recorded channel delivery attempts. Queueing is not delivery;
review each result, including partial failures. Group names are snapshots of
the eligible groups at queue or delivery time, not proof that every group
received a message. Older alerts may not have group context. The timeline shows
at most the 100 most recent delivery receipts; use Alert History for more.
In **Jobs**, workspace managers and admins can review held jobs. A different
authorized operator chooses **Approve** in independent mode. Eligible jobs
offer **Confirm execution** when [solo confirmation](../CONFIGURATION.md#job-approval)
is enabled. **Reject** is available in either mode.

Workspace managers and admins can choose **Cancel job** for an agent job that
is awaiting approval, assigned to an agent, or already held by an agent. The
action stays available while the workspace is paused. Trust anchor jobs
require an administrator. The session endpoint is
`POST /api/v1/workspaces/{id}/certops/jobs/{jobId}/cancel`. It stops further
control-plane execution for that job and records the actor in the timeline and
audit log. A real job that may already have changed the host returns `orphaned_unknown_effect` with
`needsOperatorReconciliation: true`. The agent may already have made changes,
so verify the affected host before retrying. Other eligible jobs return
`cancelled`. A retained late report is marked **Late report** in the timeline
and the job status stays final. Terminal jobs return HTTP 409. A cancelled
Windows ACME Store renewal releases its enrollment once TokenTimer confirms
the agent could never start. If issuance was recorded, use **Recover on original
agent** in Job Details to continue the same order. If that action is unavailable
and the outcome remains uncertain, preserve the agent journal, order and key and
contact support before requesting a replacement. See the [ACME Store recovery
procedure](agent/operations.md#9-troubleshooting).
Controller, external executor, AD CS enrollment and material distribution jobs
return HTTP 409 here. Use the enrollment and distribution lifecycle controls
to manage those workflows.

## 9. Kubernetes controller routes

The in-cluster controller uses dedicated, additive transports. They do
not register an agent or implement heartbeats, general job claims, attempts,
leases, signatures, or nonces.

### Report a public observation

```text
POST /api/v1/certops/executor/observations
scope: certops:observations:write
```

The strict version-1 body contains normalized cert-manager public identity,
status, conditions, and optional public certificate metadata. The API derives
workspace and cluster provenance from the token binding, synchronizes the
source-stable managed certificate and Kubernetes Secret location, and creates
or refreshes fingerprint-keyed public instance history. An exact semantic
replay returns `200` with `duplicate: true`; first delivery returns `201`. The
bounded response contains only `managedCertificateId`, `targetId`, nullable
`certificateInstanceId`, and `duplicate`. No fake job is created.

The public SHA-256 fingerprint is optional for this controller route. Complete
cert-manager lifecycle status (Ready condition, issuer, revision, validity, and
CertificateRequest identity) is a valid status-only observation: it creates or
updates the managed certificate and target, leaves the fingerprint null, and
does not create fingerprint-keyed instance history. Enabling the explicitly
permissioned `tls.crt` fallback can add a real public fingerprint later. The
dashboard labels the former state as status-only; it never substitutes a fake
fingerprint. This does not relax the separate agent deployment verifier, which
still requires and compares the expected public fingerprint.

Observation remains accepted while the workspace is paused. Private material
is rejected and audited before scope, workspace, and downstream commercial
gates. Generic secret text is redacted only in the approved free-text fields;
identity fields are validated rather than transformed.

### Fetch a cert-manager provisioning command

```text
POST /api/v1/certops/executor/provisioning-commands/next
scope: certops:provision:execute
```

The response is either `204` for no work or one strict public command assigned
to the authenticated workspace/cluster. It describes a server-owned
`controller_provisioning` `deploy` job and the desired Certificate identity; it
contains no Kubernetes manifest, Secret data, CSR, private-key settings, or
arbitrary metadata. Non-terminal ambiguous delivery is intentionally
redeliverable. Reconciliation and deterministic executor event/evidence IDs
make at-least-once delivery safe.

Provision mode normally uses all four independent scopes:

```text
certops:observations:write
certops:provision:execute
certops:events:write
certops:evidence:write
```

Workspace pause blocks command delivery but does not delete or permanently
claim existing work. The controller reports `job.started`, then either the
bounded completed evidence or a safe failure through the executor routes above.
Successful completion means the owned cert-manager `Certificate` was created,
reconciled, or already matched; issuance completion arrives later through the
observation route.

## 10. Not covered here: the agent protocol and job-detail reads

This document is scoped to the two machine transports above: the generic
executor (events/evidence) and the Kubernetes controller (observations/
provisioning). Two related but distinct surfaces live elsewhere:

- **The agent protocol** (`register`/`heartbeat`/`claim`/`result`/`evidence`
  over `/api/v1/certops/agent/*`) is a different, outbound-only transport with
  its own claims, leases, attempts, signatures, and nonces, none of which this
  executor/controller surface implements (see the disclaimer in section 9).
  `declaredCapabilities`, the `normal`/`diagnostic` `agentId` binding,
  `protocol_smoke` diagnostic jobs, and the dual-format v1/v2 signed-dispatch
  envelope (`signed-payload-b64-v1`) are all agent-protocol concepts,
  documented in `docs/certops/agent.md`, not here.
- **Job-detail reads** (`GET /api/v1/workspaces/:id/certops/jobs[/:jobId]`)
  are a session-authenticated, human-operator API for the dashboard, not a
  machine-token executor route. The single-job response surfaces the agent
  protocol's own claim/lease bookkeeping for that job for operator visibility:
  `claimId`, `claimedByAgentId`, `claimedByControllerClusterId`,
  `claimedByAgentSigningKeyId` (best-effort, the claiming agent's *current*
  pinned signing key, not necessarily the key pinned at the moment of that
  specific claim), `leaseExpiresAt`, `leaseRenewedAt`, `attemptCount`, and
  `maxAttempts` (`CertOpsJobDetail` in `openapi.yaml`). These render as chips
  and plain text in the dashboard's `EvidenceTimeline.jsx`. Workspace viewers
  receive a reduced response: see
  [What each role sees](certificate-details.md#what-each-role-sees).
