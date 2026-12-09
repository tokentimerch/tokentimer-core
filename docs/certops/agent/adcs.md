# Microsoft AD CS

The Windows agent can enroll and renew certificates from an enterprise Active Directory Certificate Services CA. The service runs as `LocalSystem` and authenticates as the computer account. The private key stays on the host. TokenTimer does not store CA credentials.

A job with issuer kind `adcs` enrolls only when a local enrollment rule names that exact CA and template, a confirmed pin and fresh preflight exist on the enrolling agent, and that agent has declared `adcs-enroll-v1`. Creating an issuer, or selecting it on a profile, does not issue a certificate by itself. See [ADR-0014](../../adr/0014-certops-adcs-issuer-and-async-enrollment.md).

Use a released agent that declares this qualified capability. If it is absent, AD CS enrollment is unavailable on that package; do not edit its capability manifest to enable it. Qualification-lab capability overrides are not an operator installation step.

Cloud Pro and Team, and the Enterprise dashboard, include this issuer under **Renewals**. The CA stays on your network. Neither product stores CA credentials.

Linux hosts, and Windows hosts that are not domain-joined, do not enroll over DCOM. Put AD CS enrollment on a domain-joined Windows agent, or keep an [ACME gateway in front of AD CS](dns-and-acme.md#acme-gateway-in-front-of-ad-cs).

## Operator sequence

For domain-client trust, see [Distribute AD CS trust with Group Policy](../adcs-gpo-trust.md).

Workspace managers and owners can configure AD CS issuers, confirm CA keys and create renewal profiles. Viewers see a disabled setup choice that explains the required role on hover or keyboard focus; system administrator status alone does not replace workspace membership. Start the dashboard's **Preferences → Setup guide** or **Certificate Management → Settings → CertOps quickstart**, choose the Microsoft CA goal and Windows Server, and select your existing agent when appropriate.

1. Prepare a domain-joined Windows member and a published server-authentication template. Give its computer account, or a dedicated group, **Read and Enroll** on that template. For IIS deployment, also prepare the site and HTTPS binding.
2. Merge one complete [enrollment rule](#enrollment-rules) into the existing config; preserve `agentId`, credentials, pins and custody state. Declare the target DNS name and enable store discovery. For IIS renewal, confirm the actual IIS registration appears in **Certificates**.
3. Complete the [signed no-op smoke check](install-windows.md#verify). Keep local `execution.enabled: true` and `execution.dryRun: true` through the CA checks. The no-op proves signed dispatch/reporting; it does not validate later enrollment permissions.
4. Add the issuer and run its real **read-only** CA/template check on the agent that will enroll. Compare the returned certificate/key with one obtained independently through your trusted CA administration channel, then pin the selected CA key. Do not choose solely because a certificate is newest.
5. Choose **Run post-pin check** in the setup guide and wait for **Post-pin CA and template checks passed**. Outside the guide, open the issuer in **Renewals → AD CS issuers**, choose **Check again**, select the agent that will enroll, and choose **Run check**. After the safe result, set local `execution.dryRun: false` and restart before enrollment. A signed preflight in `mode: dry_run` is blocked; the real read-only check is allowed with local protection on.

For a package that declares the separately qualified `windows-store-only-adcs-v1` capability, choose **Issue from Microsoft CA**, the confirmed issuer, the owning agent and the DNS names. The certificate is installed with its protected key in `LocalMachine\My`; IIS is not required. Installation does not configure or verify a live service. Renewal is off until explicitly enabled and uses the same agent. When renewal is due, TokenTimer requests a fresh CA check automatically if needed; check the agent and CA if it remains pending. The previous certificate is retained; configure and verify any service separately. If this capability is absent, the store-only action is unavailable.

For Store renewal, open the issued Windows Store registration's **Renewal settings** and choose its Store profile. If **Advanced registrations and history** shows a duplicate Store observation, keep the issued registration and review the duplicate's jobs or profile before selecting **Stop managing**. Before enabling IIS updates, choose **Detach renewal profile** or **Stop managing** on the IIS registration. Cancel queued AD CS IIS requests with **Cancel enrollment** in **Renewals → AD CS issuers → Enrollments**. Let running IIS renewals finish and check **Jobs** after the next agent check-in for the status of other queued IIS renewals. With an owning agent that declares `windows-store-iis-consumers-v1`, enable **Update after renewal** for each intended binding. Enable it again after replacing the Store management period. Each Store registration supports 32 enabled bindings. Disable an existing update before adding another. An older set above 32 pauses IIS updates until you reduce it, while Store renewal continues. [Verify the certificate IIS serves](../verify-live-service.md).

For an existing IIS binding, continue as follows:
6. Create **New AD CS profile** with the confirmed issuer, DNS name, existing IIS site/port/SNI, store, approved key and lead time. The form does not select an agent; an eligible online agent must declare the name and have passed that issuer's check.
7. Attach and enable automation on the **IIS binding** only; do not assign the same IIS profile to its Windows store copy. TokenTimer prevents overlapping AD CS enrollments for the same configured IIS target. Before removing or changing that binding, stop its automation: renewal does not automatically transfer to the store. When eligible and due, follow the enrollment/job evidence and read-only **Agent output**, then verify Personal, **IIS rebinding** and the [certificate actually served](../verify-live-service.md). Creating the profile alone does not enroll a certificate.

**Renewal profiles** is the shared list on that page, and it is listed first. ACME profiles appear there after an issuance. **AD CS issuers**, further down, only prepares a private CA. Confirm an issuer there before **New AD CS profile** can select it.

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

## Where the agent runs

Install the agent on a domain-joined Windows member. The service runs as `LocalSystem` and authenticates to the CA with Kerberos as `DOMAIN\HOST$`. Grant Read and Enroll on the template to that computer account, or to a group that contains it.

Do not install the agent on a domain controller. That placement is not qualified.

The transport is DCOM, the `certreq` default. The agent never passes `-rpc` to `certreq`. Enrollment web services (CES and CEP) are not part of this release.

## Qualification scope

Only the Windows Server versions and display languages named as qualified in the release notes are supported. These are not part of the 0.18.0 qualification:

- Agents on a domain controller.
- Windows Server 2016 and earlier.
- Two-tier hierarchies with an offline root.
- Real elapsed 24-hour retention and 14-day pending timers. They are not waited out in qualification.
- Native crash and lost-response experiments. Recovery is covered by journal, API and PostgreSQL tests.

## Firewall

The member needs outbound TCP 135 (the RPC endpoint mapper) and the CA's dynamic RPC range, to the CA. Blocking TCP 135 makes the submit fail before the CA records a request. The agent then retries the same request. It does not create a second request for a submit that never arrived. The error is `ADCS_CA_UNREACHABLE`, and the 14-day approval limit has not started.

## Certificate template

<a id="certificate-template"></a>

The template name in the issuer wizard is not created by TokenTimer. It is the template common name already published on the enterprise CA.

In Certificate Templates (`certtmpl.msc`), copy the **Template name**. A display name such as "Web Server" can hide a template name such as `WebServer`. Publish that template on the issuing CA, and grant Read and Enroll to the agent computer account (`DOMAIN\HOST$`) or to a group that contains it.

Type that same template name in the wizard. The dashboard does not list the CA catalog. The name must also appear, with the same CA, in the agent [enrollment rule](#enrollment-rules). A pair that is not in that rule is rejected before the CA is contacted.

<a id="template"></a>

Use a template the CA publishes, schema version 2 or later. The extended key usage must be exactly Server Authentication (`1.3.6.1.5.5.7.3.1`). The application policy must be Server Authentication only. Client Authentication, Any Purpose, Smart Card Logon, Certificate Request Agent, or a missing extended key usage all fail the check. A CA will sometimes issue a certificate that also carries Client Authentication. The check does not treat that as safe.

EC keys need schema version 3 or later. The profile offers P-256 and P-384. On schema version 2, an EC key is refused. On schema version 3 or later, a key algorithm other than the template's algorithm is refused. A requested key smaller than the template minimum is refused. Schema version 1 is refused.

The error is `ADCS_TEMPLATE_UNSAFE`.

## CA flags

The check reads two CA settings and refuses with `ADCS_CA_CONFIG_UNSAFE` when either check fails:

- `policy\EditFlags` must not include `EDITF_ATTRIBUTESUBJECTALTNAME2`. The agent never sends a `SAN:` request attribute.
- `CA\InterfaceFlags` must include `IF_ENFORCEENCRYPTICERTREQUEST` (`0x200`), so certificate requests stay encrypted.

If the computer account cannot read either value, the check refuses. An enrollment rule can set `operatorAttested` to `true` for that CA after you have verified the flags yourself. Leave it unset otherwise. Attestation applies only to unreadable flags. A known unsafe value always refuses enrollment, including when the other flag is unreadable and `operatorAttested` is true.

Before generating a key for a new enrollment, and before resuming an enrollment that has not yet submitted its CSR, the agent reads the current template and CA settings again. It checks the template identity, server-auth-only policies, schema, minimum key size, and requested key algorithm against the frozen enrollment. Schema 2 supports RSA; newer schemas must explicitly match the requested RSA or ECDSA algorithm. Missing or ambiguous required attributes refuse enrollment with `ADCS_TEMPLATE_UNSAFE`. Unsafe CA settings refuse with `ADCS_CA_CONFIG_UNSAFE`; an unmatched CA key refuses with `ADCS_CA_KEY_UNPINNED`.

A successful check can be reused for up to five minutes between key generation and the first submit within the same execution. Each new execution reads the settings again. A safety refusal while recovering an unused key records the refusal and removes only that enrollment's unused container. A refusal before the CSR exists records no CSR or issued-certificate evidence. Already submitted requests keep their frozen issuer and follow retrieval and certificate validation; later template edits do not turn a pending request into a new submission. Signed terminal cleanup also remains independent of CA availability.

## CA config

<a id="ca-config"></a>

CA config is `DNS host\CA name`. The host is the CA computer's DNS name. The CA name is the name in the Certification Authority console, which can differ from the Windows computer name. Use that exact string in the issuer wizard and in the agent enrollment rule.

Example: `ca01.corp.example.com\Corp Issuing CA`.

The CA name may use letters, digits, spaces and `. _ ( ) -`, up to 64 characters. It is the part after the backslash, so it carries neither the server name nor a backslash. The template is the template common name, not its display name: letters, digits and `. _ -`, up to 64 characters, no spaces. The agent rejects a `config.json` rule that breaks these patterns at start.

## Enrollment rules

<a id="enrollment-rules"></a>

Merge this rule into the enrolled agent's `config.json`; do not replace the file. `TokenTimerWebServer` is an example of a custom, published schema-2-or-later server-authentication template that permits RSA. Match its actual name, DNS scope and key policy:

```json
{
  "adcs": {
    "enrollmentRules": [
      {
        "caConfig": "ca01.corp.example.com\\Corp Issuing CA",
        "template": "TokenTimerWebServer",
        "dnsScopes": ["corp.example.com"],
        "keyAlgorithms": ["rsa"]
      }
    ]
  }
}
```

`caConfig` is `host\CA name`. `template` is the template common name. The pair must match the issuer exactly. A preflight or enrollment whose pair is not in this list is rejected with `issuer_not_allowlisted` (the check shows this reason, for example when the rule does not name this exact CA and template) and does not contact the CA. Separate CA and template allowlists are not used, because the cross product would allow pairs nobody chose.

Enrollment additionally requires `dnsScopes` and `keyAlgorithms` on one matching rule. Every requested SAN, the target name and any SNI name must equal a DNS scope or be beneath it at a dot boundary: `corp.example.com` covers `web.corp.example.com`, but not `evilcorp.example.com`. Use DNS zones without `*.` prefixes. `dnsScopes` accepts 1–32 unique ASCII zones; names are matched case-insensitively. `keyAlgorithms` accepts one or both of `rsa` and `ecdsa`; template key-size and curve constraints still apply separately. DNS permission on one rule cannot combine with key permission on another. Empty or malformed explicit lists prevent agent startup. A CA/template-only rule can perform read-only issuer preflight but cannot authorize enrollment.

**Operator action:** add explicit DNS and key constraints before enabling enrollment, then restart the service. Public issuer confirmation, profile changes and immutable signed snapshots cannot broaden these host-local permissions. Tightening a rule refuses later continuations and deletes only their exact unaccepted key; an accepted or installing key requires installation reconciliation and is preserved. Terminal cancellation/expiry cleanup remains available even after local rules change.

When the agent confirms that an automatic renewal was refused before creating a key or submitting a request, TokenTimer retries after 15 minutes, then 30 minutes, then hourly. Correct the rule and restart the agent. Older agents and other refusals may not provide this confirmation and are not retried automatically; investigate their enrollment history before taking further action.

Restart `TokenTimerAgent` after you save the rule. The certificate DNS name on the renewal profile must be in `declaredTargetSelectors`. Add the name there and restart the agent. The next heartbeat publishes it. An empty list does not remove the last name. If the issuer wizard stays on "Waiting for the agent to report the preflight verdict", confirm the agent is online, that this rule names the same CA and template, and that the agent build advertises AD CS preflight.

## Create the issuer

In **Renewals**, open **AD CS issuers**, then **New issuer**.

1. **Name.** A name you will recognize later. This is not the CA name.
2. **Check the CA.** Choose the Windows agent that will enroll the certificate. Enter the CA config and the template common name, then **Run check**. The check reads the template and the CA certificates, and it stores the CA certificate and the template OID on that agent. It does not issue a certificate. A different agent cannot enroll until it has run the same check.
3. **Choose a certificate.** When both checks are safe, independently compare the returned certificate/key with your trusted CA administration source, then choose **Use this certificate**. Enrollment is pinned to that CA public key; newest alone is not a trust decision. Closing the wizard before the check finishes, or closing a safe check without pinning, discards the draft.

CA public-key approval persists until an operator changes it. It does not expire every day. A later CA certificate renewal that keeps the same key needs no new approval. Renewal readiness separately requires a safe check taken after the pin and within the last 24 hours. A due automatic renewal requests that check itself. To verify readiness before renewal is due, follow the [manual check in the operator sequence](#operator-sequence). Refreshing the guide summary only reads evidence; it never dispatches a native check. An unsafe result never approves a key. That issuer stays hidden until **Show N unsafe issuers** is checked.

## Automatic preflight refresh

The existing renewal worker owns refresh. When a managed certificate enters its profile's configured lead time, with automation enabled, it selects an eligible Windows enrollment agent under the normal target, ownership and capability rules. If that agent lacks current safe evidence for the confirmed issuer, the worker requests a native read-only `adcs-preflight`. It creates no enrollment until a later sweep finds a successful, safe, matching result. Keep the worker running and the agent reachable. Workspace pause and approval requirements still apply; a required approval is never bypassed.

One check can prepare several due certificates for the same workspace, issuer version, CA/template and agent. PostgreSQL serializes dispatch across API and worker instances. Server-owned issuer-version context survives result ingestion. Reconfirming the issuer invalidates earlier-version evidence, including a check that finishes after confirmation. The 24-hour limit is checked again inside enrollment admission; agent caches keep the same TTL. Before creating a key or submitting a request, the agent still performs its current native safety checks and enforces its whole local enrollment rule.

Transient failures, including unreadable CA/template facts, receive up to five checks in an episode: the initial check and four retries after 15, 30, 60 and 120 minutes. Retry times are measured from completion and run on the next due-renewal sweep. Job history preserves the budget and backoff across worker restarts. An unclaimed automatic check waiting over an hour fails and enters this policy; claimed/running jobs retain the normal lease reaper and signed-result fences. A terminal interrupted read-only check can be retried without creating a private key or submitting a CA request. The existing workspace limit of 20 preflights per hour also applies to manual checks; automatic work waits for capacity.

An observed unsafe template or CA configuration, changed CA key, local-policy rejection, or cancelled check stops automatic retries. Five consecutive unsuccessful checks also stop retries. Restore agent/CA connectivity and permissions, fix unsafe settings, then run the [manual check](#operator-sequence) to start a new episode. A safe result resets the failure budget. Independently verify and explicitly approve a changed CA key before renewal can proceed; automatic refresh never approves it.

The issuer page separates **CA approved** from **Preflight required**, **queued**, **running**, **waiting for approval**, **Fresh preflight available**, **Retrying after temporary failure**, **Agent unavailable**, and **Agent incompatible or missing required capability**. Security blockers name unsafe CA/template settings, local enrollment policy, changed keys and exhausted retries. It shows check time, retry time, the recorded job error and the required action. Current due-renewal paths use the scheduler's agent and ownership rules, even when no check could be dispatched. Readiness expires while the page or setup guide remains open. Historical safe verdicts alone do not establish current renewal eligibility, and another agent's check does not prepare the selected agent. A generic execution failure or unreadable result does not prove the CA is unreachable.

Security refusals, exhausted retries and unavailable or ineligible execution paths create an in-app CertOps incident, deduplicated per workspace and issuer. The incident records the affected count, earliest expiration and most urgent certificate. A blocked due certificate within seven days of expiration escalates it to critical. The existing renewal sweep recomputes the remaining risk after admissions; one recovered certificate does not resolve another certificate's blocker. Severity can decrease, and the incident resolves when the affected scope recovers or is no longer eligible for automation.

The delivery worker retries unsent critical preflight incidents independently of the CertOps scheduling transaction. It selects current workspace administrators and the implicit owner with verified current email addresses, and honors workspace email enablement, delivery windows, recipient verification, suppression and opt-out policies. Other CertOps incident routing is unchanged. The existing daily incident cap and retry pacing apply. Recording an incident does not mean an email was delivered: `email_sent_at` is recorded only after delivery to all currently eligible recipients. SMTP failure leaves the in-app incident intact and retryable; accepted recipient receipts survive restarts and partial failures. Concurrent workers serialize delivery per workspace. Admission is rechecked after SMTP connection verification, immediately before submission. There is still an unavoidable interval between that check and the external send. SMTP acceptance without a durable receipt can cause a duplicate on retry, including a lost SMTP acknowledgement or a crash before receipt persistence; SMTP and PostgreSQL cannot commit atomically.

Native qualification remains required: qualify the exact packaged Windows candidate through real domain-joined AD CS preflight, enrollment, installation and independent certificate verification before release.

## Renewal profile

<a id="renewal-profile"></a>

**Renewal profiles** lists every profile, including ACME profiles created by an issuance. In that same list, choose **New AD CS profile**. The wizard offers only issuers with a pinned CA certificate. The template stays on the issuer. The profile does not choose a new one.

1. **Issuer.** Profile name, then the confirmed AD CS issuer.
2. **Deployment.** Enter the certificate name and any additional DNS names. Choose **Windows Store · LocalMachine\My** for Store renewal. For **IIS binding**, enter the existing site and port, optional SNI hostname, and certificate store (default `My`). The default key is RSA 2048. RSA also supports 3072 and 4096, and ECDSA supports 256 and 384. Leave **Lead time** blank to inherit the configured deployment threshold or the lifetime-based default.
3. **Review.** Confirm the summary, then **Create profile**.
4. **Attach.** Select the Windows Store registration on its owning agent. For independent IIS renewal, confirm the binding’s agent, site, IP, port and hostname. Choose **Attach and enable automation**. Attaching to an already managed registration starts a new period and keeps the earlier period in history. Use **Certificates** if you cannot identify or change the registration in the wizard.

The [owning agent renews the Store registration](#operator-sequence). An independent IIS renewal can use an eligible agent for that binding. The renewing agent must declare the certificate name in `declaredTargetSelectors`. Restart the agent after changing its selectors and wait for its next heartbeat. Run the manual CA check on that agent. Open the profile details to see the certificates that use it.

**Certificates** is the fallback. In **Certificate management**, the registration must show this profile. **No automatic renewal** means no profile is assigned. If the registration is stopped, select this profile and choose **Start managing again**. Selecting the profile turns automation on. **Track without automatic renewal** leaves the certificate unrenewed. If the registration is already managing and shows **No automatic renewal**, stop managing, then start it again with this profile selected. Leave the profile's **Auto-renew** on. Switching it off stops renewal for every certificate that uses the profile.

The renewal sweep enrolls when an attached certificate is inside the lead time, automation is on, and the renewing agent is eligible. Pausing certificate operations stops new renewals in that workspace.

## Operator states

| State | Meaning | Operator action |
|---|---|---|
| Issuer configuration | An AD CS issuer exists with CA config and template under **Renewals → AD CS issuers**. | Complete CA/template preflight and pin a CA certificate before **New AD CS profile** can select it. This alone does not enroll. |
| CA/template preflight | The chosen agent ran **Run check** for that CA config and template. Verdicts and CA certificates are stored for that agent. | Fix unsafe template or CA flags, or add the matching enrollment rule, then run the check again on the agent that will enroll. |
| Confirmed CA public-key pin | You chose **Use this certificate** on a safe check. Enrollment accepts only that pin. | After a CA key change, run the check again and pin the new certificate. Same-key CA renewals need no action. |
| Agent readiness | A domain-joined Windows agent is online, has the enrollment rule, declares the certificate DNS name, and can reach the CA. | Join the domain, install the agent, grant template Read and Enroll, add the rule and target selector, restart `TokenTimerAgent`. |
| Preflight freshness (24h) | A safe preflight older than 24 hours is not usable for renewal start or cached pin reuse. | A due automatic renewal requests a fresh check when an eligible agent is available; the dashboard may show **Waiting for CA check** meanwhile. If it does not complete, check agent availability, policy and the CA, then retry the check. |
| Enrollment eligibility | Renewal can create an enrollment when the profile is attached, automation is on, lead time applies, preflight is fresh and pinned, and an agent declares a fresh `adcs-enroll-v1`. | Confirm the agent is online, heartbeating, and declares `adcs-enroll-v1`. Issuer or profile setup alone does not start enrollment. |
| Pending CA approval | Dashboard **Awaiting CA approval**: the CA accepted the request and holds it. Polled about every 15 minutes; not resubmitted. | Approve or deny on the CA. The 14-day limit starts when the CA accepts the request. |
| Submission uncertainty | Dashboard **Submission uncertain** (`ADCS_DISPOSITION_UNKNOWN`): submit started without a trustworthy result. | Reconcile with the CA RequestId, or **Abandon** then **Free the key**. Do not resubmit. |
| Validation deferral | Dashboard **Validation deferred**: certificate issued but CRL/OCSP was unreachable to the agent service account. Nothing installed yet. | Restore revocation reachability for the computer account. After 24 hours the enrollment expires and the key is removed. |
| Capacity deferral | Certificate row shows **At CA capacity**: this CA already has as many renewals in flight as it allows. | Wait; it continues when an earlier renewal for that CA finishes. A job waiting on approval may still need attention. |
| Deployment completion | Enrollment reached **Installed**: the certificate was validated and accepted into the store. An IIS destination also updates and verifies its binding; a store-only destination does not activate a service. | Verify any service that uses the certificate separately. No further enrollment action unless a later renewal is due. |
| **Waiting for CA check** | Renewal-path badge: a fresh CA check is required (`waiting_for_fresh_preflight`). | A due automatic renewal requests the check on an eligible agent. If it does not complete, inspect the agent and issuer check; run it manually if needed. Confirm the CA key independently before pinning a changed key. |
| **No AD CS support** | Pending-job label: no candidate agent has a fresh `adcs-enroll-v1` declaration (`adcs_enroll_capability_unavailable`). | Upgrade to a Windows agent build that declares `adcs-enroll-v1`, keep it online, and confirm a recent heartbeat. |

## Pending approval

A request the CA accepts and holds shows **Awaiting CA approval**, with the RequestId. The enrollment is checked again about every 15 minutes. Nothing is resubmitted while it is pending. Approve or deny it on the CA.

The 14-day limit starts when the CA accepts the request. While the enrollment is still **Requested** or **Prepared**, that limit has not started. **Cancel enrollment** removes it, and the CA was not contacted. After 14 days in **Awaiting CA approval**, the enrollment expires and the key on the host is removed.

Cancellation, expiry, and abandonment dispatch a signed cleanup continuation
to the original agent. The agent deletes only that enrollment's uninstalled
CNG key and reports completion after recording the terminal outcome. It
does not retrieve the pending CA request during cleanup, so cleanup can
finish while the CA is unavailable. If deletion fails, the control plane
keeps scheduling cleanup. A repeated continuation checks absence safely.

Cleanup refuses a key whose journal or ownership receipt shows issuance,
acceptance, or installation may have begun. If the journal is missing, an
absent key can be acknowledged, while a present key requires operator
reconciliation. Cleanup never deletes an unproven key to clear a failed job.

## Uncertain submission

If the agent restarts after it has started submit and before it has a trustworthy result, the enrollment is **Submission uncertain**. The error is `ADCS_DISPOSITION_UNKNOWN`. It is not resubmitted.

On that enrollment, enter the RequestId from the CA and choose **Reconcile**. A supplied RequestId is accepted only when a retrieve returns a certificate for the key already on the host. Or choose **Abandon**, then **Free the key**. Abandon deletes the key on the host. A certificate the CA issues later for that request has no key on the agent.

The RequestId is a candidate. The signed continuation retrieves that exact
request and checks its public key, pinned CA, template, and certificate names
before installing it. A wrong or inaccessible RequestId leaves the enrollment
uncertain and retains the key; the agent does not submit another request or
attach a different candidate automatically. A pending candidate can be checked
again after the CA approves it. Change the proposed RequestId or abandon the
enrollment when the CA cannot produce a valid certificate for it.

The CA database is not readable by the computer account unless you grant CA Read. Leave that right unset. It exposes every request, not only this computer's. Without it, reconciliation is the RequestId you supply, or a retrieve of this computer's own requests. A request the CA issues immediately has no recorded RequestId, because the signed CMC response carries only a pend token for pending requests and the agent does not read localized console text. Find it on the CA by the certificate's serial number or thumbprint. Only pending and uncertain enrollments need a RequestId.

## Installation recovery

For proof-only recovery of an uncertain Store installation, preserve the original agent, journal and key. With a human session, CSRF token and `certops.issuer.manage`, send `POST /api/v1/workspaces/:id/certops/enrollments/:enrollmentId/recover-installation-proof` with `orphanedJobId` and a printable `reason` of up to 500 characters. The qualified original agent inspects the Store using a receipt witnessed after commit and before the original claim deadline. Check the returned job status. Repeated requests reuse an active inspection. After a failed inspection, retry on the same agent. `completed` returns the earlier terminal inspection. `expected_identity_unavailable` requires audited reconciliation. For `transport_unavailable`, retry when the qualified agent is available. Verify any dependent IIS listener separately.

If an automatic renewal is blocked because `execution.dryRun` is enabled on the agent, enable real execution in the agent configuration and restart the service. TokenTimer retries the same unsubmitted enrollment after at least 15 minutes, subject to the usual CA checks and approval policy. Other blocked or uncertain requests are not automatically resubmitted; investigate their job and enrollment details first.

Before investigating a stalled approval or recovery, verify the API and the production CertOps worker are both running. With the Core Compose deployment, use the same Compose files and environment as the installation: `docker compose ps api worker-certops` and `docker compose logs --since 15m worker-certops`. Start the complete stack with `docker compose up -d`; do not launch a second scheduler with a manual Node command. The default sweep runs once a minute, while CA polling follows the enrollment's frozen `pollInterval`. Kubernetes deployments use the CertOps CronJob instead; see [maintenance sweeps](../../CONFIGURATION.md#certops-maintenance-sweeps-worker).

An interrupted enrollment reported as `installing` remains eligible for a signed continuation after its active job ends. The original agent inspects the certificate and key, and the IIS binding when applicable, then resumes the first incomplete installation step; it does not generate another key or submit another CA request.

A service crash after lease renewal can leave the current job `orphaned_unknown_effect`, with no final enrollment result. That status requires a human decision. Send `POST /api/v1/workspaces/:id/certops/enrollments/:enrollmentId/recover` with the exact `orphanedJobId`, `acknowledgeUnknownEffect: true`, and a printable `reason` of up to 500 characters after inspecting the CA and host. An authenticated operator with `certops.issuer.manage` receives a new continuation, or the existing active recovery. The endpoint refuses a different job, a job without its reconciliation flag, a live unrelated attempt, terminal enrollment revival and changes to the frozen issuer, agent, key, names or target. Workspace pause and approval policy apply; internal worker identities cannot make this decision.

The agent's authoritative local journal determines which step can resume. A prepared CSR can make its first submit after current safety checks; a submitted or uncertain request cannot be submitted again. A missing journal refuses recovery without deleting or generating a key. The original orphaned job keeps its historical unknown-effect flag; recovery is audited as `certops.enrollment.recovery_requested`, and the new continuation must prove the actual outcome. A legitimately reclaimed original renew job can also resume its own durable journal only while its job, attempt, snapshot and container identity still match. A different job must use a signed continuation, and failed installations require the explicit retry below.

Keep the agent configuration, credential and enrollment journal intact during this investigation. Record the enrollment ID, orphaned job ID and CA RequestId if available; inspect the CA request and the original agent's store, then use the recovery endpoint only for that exact flagged job. For an immediately issued certificate without a recorded RequestId, find the CA request by serial number or thumbprint. Check the continuation's result; if a service uses the certificate, verify it independently. Restarting the service alone does not acknowledge an unknown side effect. Never delete the journal or key to force a fresh submit.

An explicit `install_failed` result waits for an operator decision. After correcting the IIS or certificate-store problem, an operator with `certops.issuer.manage` can send an empty JSON object to `POST /api/v1/workspaces/:id/certops/enrollments/:enrollmentId/retry-installation`. The endpoint returns `201` with the new `jobId`, or `200` with the existing active retry. It accepts only failed installations and cannot change the enrollment's agent, CA, template, key, DNS names or target. The retry is audited as `certops.enrollment.installation_retry_requested`, respects workspace pause and approval policy, and reuses the issued certificate and protected key. It does not acknowledge an unsafe key deletion or recreate a missing issued key. The dashboard offers the same three actions in the Enrollments list of the CertOps Renewals page: `Retry installation` on an `Install failed` row, and `Verify installation` (proof only, no reinstall) and `Recover enrollment` (installs on the original agent, then proves the outcome) on a row whose current job needs reconciliation.

## CA key change

Enrollment accepts only the CA certificate you pinned. A CA renewal that keeps the same key needs no action. A renewal that uses a new key fails the enrollment with `ADCS_CA_KEY_CHANGED`. The issuer shows that the CA key changed.

Open that issuer under **AD CS issuers**, pick the enrolling agent that can reach the CA and choose **Run check**. Independently verify the new CA certificate/key through your trusted administration channel before **Use this certificate**, then run a fresh check after the pin. The CA config and template stay the same. A different pair is a new issuer. New profiles cannot select the issuer until the new certificate is pinned.

## Revocation

The agent checks the issued certificate before it installs anything. That check runs as the agent service account, which is the computer account. The member must be able to reach the CA's CRL or OCSP as that account. An interactive sign-in on the same host can fail to read an LDAP CRL even when the agent can. If revocation is unreachable from the agent, validation waits and the certificate stays uninstalled. The enrollment shows **Validation deferred**. If revocation is still unreachable after 24 hours, validation expires, the certificate is not installed, and the key is removed.

## Troubleshooting

These are the error codes the product returns. Each one names the operator action.

| Code | What to do |
|---|---|
| `issuer_not_allowlisted` | Check the local enrollment rule for this CA, template, DNS names and key algorithm; restart `TokenTimerAgent` after a change. If the rule matches, inspect CA safety and connectivity. A failed safety check does not submit a certificate request. |
| `ADCS_TEMPLATE_UNSAFE` | Use the template common name. The template must be schema version 2 or later, schema version 3 or later for EC, and Server Authentication only. Publish it on that CA. |
| `ADCS_CA_CONFIG_UNSAFE` | Clear `EDITF_ATTRIBUTESUBJECTALTNAME2` and set `IF_ENFORCEENCRYPTICERTREQUEST` (`0x200`). Run the check again. |
| `ADCS_CA_KEY_UNPINNED` | Run the CA check on the agent that will enroll, then pin a CA certificate. The check stores that certificate and the template OID on the agent. A check on a different agent does not prepare this one. |
| `ADCS_CA_UNREACHABLE` | Open TCP 135 and the CA's dynamic RPC range from the agent to the CA. The same request is retried. The 14-day limit has not started. |
| `ADCS_DISPOSITION_UNKNOWN` | The enrollment is **Submission uncertain**. Reconcile with the CA's RequestId, or abandon it and free the key. Do not submit it again. |
| `ADCS_CERTIFICATE_INVALID` | The CA returned a certificate that failed the name, Server Authentication, template, or chain check. Nothing was installed. Correct the template or the profile names, then start a new enrollment. |
| `ADCS_CA_KEY_CHANGED` | Run the check on the issuer and pin the new CA certificate. A renewal that keeps the same key needs no action. |

A denied request can also carry a CA result. Console text is localized and is not used.

| HRESULT | When | What to do |
|---|---|---|
| `0x80094014` `CERTSRV_E_ADMIN_DENIED_REQUEST` | submit or retrieve | A CA manager denied the request. |
| `0x80094012` `CERTSRV_E_TEMPLATE_DENIED` | submit | Grant Read and Enroll on the template to the computer account, or to a group that contains it. |
| `0x80094800` `CERTSRV_E_UNSUPPORTED_CERT_TYPE` | submit | Publish the template on that CA, and use the template common name. |
| `0x80094811` `CERTSRV_E_KEY_LENGTH` | submit | Choose a key the template allows. |
| `0x80094003` `CERTSRV_E_BAD_REQUESTSTATUS` | submit | Choose the key algorithm the template allows. |
| `0x80070005` `E_ACCESSDENIED` | retrieve | That RequestId belongs to another requester. |
| `0x80094004` `CERTSRV_E_PROPERTY_EMPTY` | retrieve | Retrieval did not establish a certificate for this RequestId. This code alone does not prove deletion or denial; verify the request on the configured CA and preserve the key. |
| `0x800706BA` `RPC_S_SERVER_UNAVAILABLE` | submit, no response file | The CA never received the request. The same request is retried. |
| `0x800706BF` `RPC_S_CALL_FAILED_DNE` | submit, no response file | Same as unreachable: nothing was submitted. |

Any other result after submit has started is uncertain. Do not resubmit it.

For a request already recorded as pending, the frozen `pendingTimeout` bounds polling from its original acceptance time; the default is 14 days. If retrieval remains uncertain at that deadline, the enrollment becomes **Submission uncertain**, with `ADCS_RETRIEVAL_RECONCILIATION_REQUIRED`. Automatic polling stops and the RequestId, journal, CSR and key are preserved. Inspect the CA, then reconcile the existing RequestId or explicitly abandon the enrollment. Ordinary pending expiry still uses signed cleanup of the exact unaccepted key; investigate any unacknowledged cleanup job rather than assuming that a displayed expiry proves key removal.

A lost or ambiguous submit response has no proven acceptance time and does not start the pending timer: use the reconciliation or abandonment procedure above. Do not infer a safe key deletion from a missing CA row or an HRESULT alone.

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

## Related

[Current state index](../CURRENT_STATE.md) · [Install on Windows](install-windows.md) · [DNS and ACME](dns-and-acme.md) · [Windows runtime](windows-runtime.md) · [Certificate details](../certificate-details.md) · [ADR-0014](../../adr/0014-certops-adcs-issuer-and-async-enrollment.md)
