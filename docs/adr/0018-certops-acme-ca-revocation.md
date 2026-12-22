# ADR-0018: CA-backed revocation for agent-issued ACME certificates

## Status

Proposed (2026-12-02). First step for
[issuer connectors and revocation jobs](https://github.com/tokentimerch/tokentimer-core/issues/246).

## Context

Core can check whether an ACME certificate authority (CA) supports revocation.
Core also checks certificate status through OCSP or a revocation list (CRL).
To request revocation, Core needs proof of which account issued the certificate.
The stock agent refuses the existing `revoke` action.

## Decision

### Start with certificates we can verify

Start with active, file-based certificates issued by a Linux TokenTimer agent
using its Certbot account. Require a receipt from the authenticated issuing
agent that links the registration, certificate fingerprint, issuer, ACME directory
and a reference to the issuing account. Keep this reference separate from
`eabRef` and `accountRef`, which select External Account Binding credentials.
The signing key stays on the agent. Older registrations become eligible when
a new issuance records the account.

For a renewal, the agent selects the account that its protected local
configuration maps to the registration, uses it for the issuance, then returns
the receipt. Missing or unusable evidence leaves the new certificate ineligible;
it never fails the renewal.

The receipt must come from the authenticated agent under the issuing job's
current claim, and bind the registration and issued leaf fingerprint to the
exact directory, issuer and local account reference used for that issuance.
The API must reject mismatched evidence and receipt identifiers reused with
different contents, accept identical retries idempotently, and persist the
binding with the certificate version. An account found later in a Certbot directory,
or inferred from an EAB reference, is not proof of the issuing account.
Missing or ambiguous evidence leaves the certificate ineligible.

Use a separate signed action, proposed as `revoke-from-issuer`. Keep the
existing behavior of `revoke` and `revoke-trust`. Require a new agent
capability and advertise it only after the packaged agent passes qualification.

### Follow the workspace Job approval setting

Start from certificate details. Explain missing evidence or agent support
there and enforce the same checks in the API. Record the workspace,
registration, certificate fingerprint, issuer, directory, agent and account in a
fixed request. Show the exact certificate and its known deployments. Warn
that revocation can break service, including on deployments outside inventory.

Apply the workspace [Job approval](../CONFIGURATION.md#certops-job-approval)
setting in the UI and API. The requester and any approver use authorized
workspace sessions.

- **On.** A different authorized user approves the exact request before dispatch.
- **Off.** The requester can submit the job after reviewing the warning and
  confirming the exact certificate.

Before dispatch, check the setting and each user's permissions again. A change
while the job is waiting clears the confirmation and any approval, even if the
setting is changed back. The job waits for the requester to review and confirm
it again. Apply the current setting to that confirmation.

Use the existing signed job, claim and cancellation checks. Lock the target
and block duplicate requests for the same certificate. If the registration or
its link to the issuer changes, stop and require a new request. Before sending,
confirm the execution lease again. Check the public certificate's fingerprint,
account, local policy and holds. A dry run only checks eligibility.

### Send once, then confirm the result

Apply the [shared outbound policy](https://github.com/tokentimerch/tokentimer-core/issues/233)
to Core's CA requests. The agent must allowlist the approved directory's HTTPS
origin. Directory, nonce and revocation requests stay on that origin and refuse
redirects, including when a tool sends them. Use the account key without
prompts. Leave certificate files, deployments and renewal settings intact.
Exclude Certbot's delete prompt and the fallback to the certificate's private key.

The executor must use the recorded account and exact original certificate;
it must not discover a replacement target from a mutable registration or let
the client select another account or certificate. A supported client must
enforce the origin and redirect restrictions for every request it performs.
Do not enable this action until that behavior and noninteractive account
selection are demonstrated for the packaged client. If the client cannot
enforce them, refuse the operation rather than weakening these requirements.

Write the request to the agent journal before sending. End the job with the
submission result and save confirmation in a separate database record linked
to the job and any approval. Keep the job closed and ignore duplicate results.

- Record refusals before sending and clear CA rejections separately.
- An authenticated CA success or `alreadyRevoked` starts verification.
- An authenticated `badNonce` allows a limited retry with a fresh nonce under
  the same current claim, while the result of every previous send is known.
- After a timeout, crash or missing reply where the request may have reached
  the CA, only check status. Cancellation or loss of permission stops new sends.

Use the existing OCSP/CRL verifier and signed reports, through a read-only
signed action, `verify-issuer-revocation`. The verifier needs
current permission for the request. Check the original certificate and issuer
even after replacement. Only fresh, authentic evidence that the certificate
is revoked confirms the request. Keep the CA reply, observations and the
identity of each user separate. Explain when status evidence is missing, out of
date or only about the issuer. Save a deadline of 7 days after the submission,
or the certificate's expiry if earlier. At that deadline, stop automatic checks
and tell the operator to confirm status with the CA. Fresh evidence can still
resolve the request without sending it again.

### Recover before sending again

Old agents cannot claim the new action. Before rollback, stop new submissions
and keep the database records and agent journals. Restore matching
software, configuration and keys. A backup can predate the effect at the CA,
so check submitted or uncertain requests with the CA before resuming.

The database and the agent journal each prevent a second request. Restoring
both from before the first request removes that memory, and the restored request
is sent again. It cannot undo the revocation.

### Known limits of status evidence

The shared OCSP/CRL verifier reports these answers as unknown, so the request
stays unconfirmed until its deadline:

- A CRL with an Issuing Distribution Point, as public CAs publish for
  partitioned CRLs.
- An OCSP answer signed by the issuing CA that embeds the CA's own certificate.
- An answer dated after the check started. A later check can accept it.

Support partitioned CRLs in the verifier before offering this action for a CA
that publishes no other status.

## Alternatives considered

- Reuse `revoke`. This would change the contract for existing agents and clients.
- Sign at the control plane. This would move the issuing key off the agent.
- Confirm revocation from the CA response alone. Status updates can arrive later
  or be unavailable.

## Consequences

Test both approval settings, a solo requester and a setting change before
dispatch. Use disposable PostgreSQL, an installed Linux agent, a local ACME CA
and signed OCSP/CRL fixtures. Cover invalid targets, stale permissions,
blocked network requests, dry runs, duplicate delivery, CA rejection, lost
replies and verification deadlines.
Check old agents, upgrades and recovery from the Jobs timeline and backups.

Keep hosted access disabled for the first release. Check Enterprise
entitlement, the approval setting and deployment before enabling it there.
Step-ca, webhooks, other platforms and account adapters, replacement of
compromised certificates and decommissioning are follow-ups.
Any later issuer credentials held by Core need versioned encryption and
startup and write checks that reject missing keys.

See [ADR-0003](0003-certops-job-signing-and-replay-protection.md),
[ADR-0009](0009-certops-durable-side-effects-and-alert-policy.md) and
[ADR-0014](0014-certops-adcs-issuer-and-async-enrollment.md).
See also RFC 8555 on [revocation](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6)
and [nonces](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.5), and
[Certbot revocation](https://eff-certbot.readthedocs.io/en/stable/using.html#revoking-certificates).
