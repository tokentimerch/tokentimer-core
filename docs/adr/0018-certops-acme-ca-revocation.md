# ADR-0018: CA-backed revocation for agent-issued ACME certificates

## Status

Proposed (2026-12-02). This record scopes the first implementation of
[issuer connectors and revocation jobs](https://github.com/tokentimerch/tokentimer-core/issues/246).

## Context

Core can inspect an ACME directory through the shared outbound policy and
record verified revocation observations. The directory check reports whether
the CA advertises revocation. Eligibility also requires proof that the issuing
account can change the status of the selected leaf. The existing `revoke`
operation is part of the job contract and the stock agent refuses to execute it.

## Decision

### Limit eligibility to a proven issuing account

The first path covers active, file-based certificates issued on Linux by a
TokenTimer agent using its existing Certbot ACME account. Require an issuance
receipt from the authenticated issuing agent binding the registration, leaf
fingerprint, issuer, directory, and an opaque reference to the actual account.
The existing `eabRef` and `accountRef` fields select External Account Binding
credentials. Store the issuing-account binding separately and keep the account
signer on the agent. Select the leaf from the registered public certificate
and verify its fingerprint before submission. Older registrations remain
ineligible until issuance records this binding.

Use a distinct signed action, proposed as `revoke-from-issuer`, with an explicit
qualified agent capability. Preserve the wire meaning and execution behavior
of `revoke` and `revoke-trust`. Keep capability advertisement closed until a
packaged agent passes qualification.

### Approve the exact request

Offer the request from eligible certificate details. Explain missing issuance
evidence or agent capability there, and apply the same eligibility at the API.
Resolve the workspace, registration, fingerprint, issuer, directory, agent,
and account binding into an immutable job intent. The request and approval use
the existing workspace session permissions. Require a second authorized
session user even when workspace Job approval is off or the installation
offers solo confirmation. Bind approval to the displayed intent and recheck
both users' current workspace authority before dispatch. Reuse signed
dispatch and the claim, replay, cancellation, and lease boundaries. Dry runs
may check eligibility and send no CA revocation request.

Use the existing lifecycle locking pattern to fence concurrent changes to
the target and deduplicate requests for the same leaf in the workspace.
Refuse dispatch if the registration or issuer binding changes after
approval. Recheck the exact fingerprint, account, local policy, and holds
under a freshly confirmed execution lease before submission. The approval
review shows the exact leaf and known deployments and warns that revocation
can interrupt service, including on consumers outside TokenTimer inventory.

### Enforce egress and retain evidence

Reuse the [shared outbound policy](https://github.com/tokentimerch/tokentimer-core/issues/233)
for control-plane CA requests. At the execution hop, require the agent's CA
allowlist and constrained HTTPS transport for directory, nonce, and
revocation requests. For the first path, send these requests only to the
approved directory origin and refuse redirects. A tool process must enforce
the same boundary for its actual requests to qualify. Require noninteractive,
account-key-only operation that leaves files, deployments, and renewal
settings intact. Certbot's delete prompt and private-key fallback are outside
the supported path.

Track verification in a durable revocation record linked to the approval and
submission job. Journal the intent before the CA call. The terminal job
records the submission outcome. The revocation record tracks confirmation
without reopening that job or using AD CS enrollment states. Deduplicate
replayed results.

Distinguish proved pre-send refusal, a definitive CA rejection, CA acceptance,
and an unknown effect. An authenticated CA success or `alreadyRevoked`
response starts verification. An authenticated `badNonce` response permits a
bounded fresh-nonce retry within the same current claim before any ambiguous
send. A timeout, crash, or lost acknowledgment once submission might have
started switches the intent to observation only. Later cancellation or loss
of authority halts new revocation requests for that intent. Observation
requires current authority for the same scoped verifier.

Reuse the existing OCSP/CRL verifier and signed reporting. Verify the original
leaf and issuer from the intent even if a replacement is now active. Keep the
CA response, observation, and requesting and approving identities distinct.
Only fresh authenticated leaf-revoked evidence bound to that intent confirms
it. Stale, unavailable, or issuer-only observations leave confirmation
pending with a visible reason. Persist a bounded verification deadline with
the intent. At the deadline, stop automatic polling and show an unresolved
CA effect on the original request. Direct the operator to confirm status at
the CA. Fresh evidence for that intent may resolve it without another revoke.

### Keep upgrades and recovery safe

Old agents remain ineligible for the new action. On rollback, quiesce new
submissions and preserve the database revocation records and agent journals
before restoring matching software, configuration, and keys. A restored
backup can predate a CA effect. Reconcile any submitted or uncertain intent
with the CA before enabling submissions again.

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
and reuse the signed OCSP/CRL fixtures for confirmation. Cover stale
approvals and unproven targets, denied egress, dry run, duplicate delivery,
CA rejection, lost acknowledgment, and deadline expiry. Walk operator
recovery from the Jobs timeline to the matching CA evidence. Exercise
upgrade with legacy registrations, old-agent claim refusal, and restoration
after an uncertain submission. Qualify the exact packaged Linux agent before
opening the capability.

Step-ca, webhook issuers, other platforms and account adapters, and the
replace-compromised and decommission workflows remain separate. Any later
control-plane issuer credentials need their own versioned encryption and
fail-closed boot and write checks. Keep hosted admission closed in the first
release. Verify Enterprise entitlement, approval, and deployment composition
before exposing the capability in that edition.

See [ADR-0003](0003-certops-job-signing-and-replay-protection.md),
[ADR-0009](0009-certops-durable-side-effects-and-alert-policy.md), and
[ADR-0014](0014-certops-adcs-issuer-and-async-enrollment.md). See also
[RFC 8555 revocation](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6),
[nonce handling](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.5), and
[Certbot account and deletion behavior](https://eff-certbot.readthedocs.io/en/stable/using.html#revoking-certificates).
