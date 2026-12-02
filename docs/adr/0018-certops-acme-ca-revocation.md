# ADR-0018: CA-backed revocation for agent-issued ACME certificates

## Status

Proposed (2026-12-02). This record scopes the first implementation of
[issuer connectors and revocation jobs](https://github.com/tokentimerch/tokentimer-core/issues/246).

## Context

Core can inspect an ACME directory through the shared outbound policy and
record verified revocation observations. An advertised endpoint establishes
that the directory supports revocation. CA execution also needs proof that
the selected leaf belongs to the issuing account and authority to change its
status. The existing `revoke` operation is already part of the job contract
and the stock agent refuses to execute it.

## Decision

### Limit eligibility to a proven issuing account

The first path covers active, file-based certificates issued on Linux by a
TokenTimer agent using its existing Certbot ACME account. The issuance receipt
must establish the registration and leaf fingerprint, issuer and directory,
and an opaque reference to the issuing agent's exact account. The account
signer stays on that agent. Select the leaf from the registered public
certificate and verify its fingerprint before submission. Existing
registrations without sufficient issuer or account evidence remain ineligible.

Use a distinct signed action, proposed as `revoke-from-issuer`, with an explicit
qualified agent capability. Preserve the wire meaning and execution behavior
of `revoke` and `revoke-trust`. Keep capability advertisement closed until a
packaged agent passes qualification.

### Approve the exact request

Resolve the workspace, registration, fingerprint, issuer, directory, agent,
and account binding into an immutable job intent. The request and approval use
the existing workspace session permissions. Require a second authorized
session user even when workspace Job approval is off or the installation
offers solo confirmation. Reuse signed dispatch and the claim, replay, and
lease boundaries. Dry runs may check eligibility and send no CA revocation
request.

Use the existing lifecycle locking pattern to fence concurrent changes to
the target and deduplicate requests for the same leaf in the workspace.
Refuse dispatch if the registration or issuer binding changes after
approval. Recheck the exact fingerprint, account, local policy, and holds
before submission. The first path leaves deployments and renewal settings
intact. Show current usage in the approval review because revocation can
interrupt service.

### Enforce egress and retain evidence

Reuse the [shared outbound policy](https://github.com/tokentimerch/tokentimer-core/issues/233)
for control-plane CA requests. At the execution hop, require the agent's CA
allowlist and constrained HTTPS transport for directory, nonce, and
revocation requests. For the first path, send these requests only to the
approved directory origin and refuse redirects. A tool process must enforce
the same boundary for its actual requests to qualify.

Journal intent before submission. Distinguish proved pre-send refusal,
CA acceptance, and an unknown outcome after submission may have started.
A verified ACME acceptance response or `alreadyRevoked` response can start
verification. A timeout, crash, or lost acknowledgment after the durable
intent goes to reconciliation. Resume observation for that intent without
sending another revoke request.

Reuse the existing OCSP/CRL verifier and signed reporting to confirm the
same leaf and issuer. Persist the CA submission evidence and the verified
observation separately, along with the requesting and approving identities.
Only a fresh authenticated leaf-revoked result confirms the job. Stale,
unavailable, or issuer-only observations leave confirmation pending with
a visible reason. Persist a bounded verification deadline with the intent.
At the deadline, stop automatic polling, keep the CA effect visibly
unresolved, and direct the operator to confirm status with the CA. Keep the
original intent for that investigation without resubmitting it. Account and
leaf keys stay local throughout.

## Alternatives considered

- Extending legacy `revoke` would change the meaning that already deployed
  agents and clients assign to the operation.
- A control-plane signer would move issuer authority across the existing
  custody boundary.
- Treating CA acceptance as confirmation would hide delayed or unavailable
  revocation status.

## Consequences

Build and validate a single request, independent approval, and signed claim
against disposable PostgreSQL. Exercise the agent against a local ACME fixture
and reuse the signed OCSP/CRL fixtures for confirmation. Cover changed and
unproven targets, denied egress, self-approval, dry run, CA rejection, and
lost acknowledgment without duplicate submission. Verify that the deadline
stops polling and leaves an actionable unresolved state. Qualify the exact
packaged Linux agent before opening the capability.

Step-ca, webhook issuers, other platforms and account adapters, and the
replace-compromised and decommission workflows remain separate. Any later
control-plane issuer credentials need their own versioned encryption and
fail-closed boot and write checks. Preserve hosted edition admission boundaries
when evaluating adoption.

See [ADR-0003](0003-certops-job-signing-and-replay-protection.md),
[ADR-0009](0009-certops-durable-side-effects-and-alert-policy.md), and
[ACME certificate revocation in RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6).
