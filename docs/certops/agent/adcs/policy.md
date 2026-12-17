# AD CS enrollment policy and validation

## Per-enrollment timing and certificate policy

The public `POST /api/v1/workspaces/:workspaceId/certops/enrollments` request accepts four optional policy fields. Values are frozen with the selected issuer, agent, target and key; retries and continuations retain that snapshot.

- `pollInterval`: integer seconds from 60 to 86400, default 900.
- `pendingTimeout`: integer seconds from 3600 to 7776000, default 1209600 (14 days).
- `minimumRemainingValidity`: integer seconds from 0 to 31536000, default 0. An issued certificate must remain valid beyond this interval when the agent validates it.
- `requireLaterNotAfter`: boolean, default `false`. When enabled, the incoming certificate must expire later than the certificate currently installed on the target.

Omitting these fields retains the existing defaults. Explicit nulls, strings, fractional numbers and values outside these bounds are rejected before an enrollment or job is created. These options do not bypass issuer confirmation, local enrollment rules, native certificate validation or approval policy. A certificate that fails the frozen validity policy is refused before acceptance; its unaccepted key is removed and the outgoing IIS binding remains in place.

## Validation-deferral deadline

When native revocation status cannot be obtained, the issued certificate stays uninstalled and its key remains protected in `validation_deferred`. The agent retries validation until a host-local deadline, then reports `validation_expired` and removes only that unaccepted key.

Set `adcs.validationTimeoutSeconds` in the agent's protected `config.json` to an integer from `300` through `86400`. The default is `86400` (24 hours); the option permits shortening the window, not disabling or extending it. Nulls, strings, fractions and out-of-range values prevent agent startup. Restart `TokenTimerAgent` after editing it. This setting belongs to the host operator; an API enrollment or signed snapshot cannot override it.

**Operator guidance:** a short window can discard an otherwise valid issued certificate during a prolonged CRL outage. The deadline is recorded when validation first defers. Restarting the agent or restoring a longer timeout does not extend that enrollment's existing deadline. New enrollments use the new setting; installed or already accepted keys are preserved by installation-recovery custody checks.

## Revocation

The agent checks the issued certificate before it installs anything. That check runs as the agent service account, which is the computer account. The member must be able to reach the CA's CRL or OCSP as that account. An interactive sign-in on the same host can fail to read an LDAP CRL even when the agent can. If revocation is unreachable from the agent, validation waits and the certificate stays uninstalled. The enrollment shows **Validation deferred**. If revocation is still unreachable at the [validation deadline](#validation-deferral-deadline) (24 hours by default), validation expires, the certificate is not installed, and the key is removed.

## Signed response validation

The CMC helper verifies the CA signature and pinned public key before trusting
response facts. The helper decodes nonzero unsigned 32-bit Pending RequestIds, and the agent
then accepts only 1 through 2147483647, the signed range certreq -retrieve
accepts. Status fields require a nonempty list of
valid body identifiers, valid UTF-8 description text, exactly one optional
choice, and a valid GeneralizedTime pending timestamp. Malformed fields and
trailing data fail closed. The field layout follows the existing
[RFC5272 CMC status and pending structures](https://www.rfc-editor.org/rfc/rfc5272#section-6.1.2).

Thirty-three focused native Go checks on Windows passed the genuine signed issued, pending,
and denied fixture controls, tampering and truncation refusals, malformed field
checks, and English/French/German description parsing. Localized descriptions
are synthetic structured-content cases; they do not replace responses from
qualified localized AD CS hosts. The mandatory Windows Go suite includes these
tests. This helper decodes responses and does not implement signed CMC renewal
requests.

[AD CS setup](../adcs.md) · [Recovery](recovery.md)
