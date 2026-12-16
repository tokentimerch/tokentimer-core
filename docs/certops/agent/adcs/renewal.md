# AD CS issuers and renewal

[Prepare the host](prerequisites.md) and [test signed dispatch](../../agent.md#test-a-signed-job) before starting. Workspace managers and owners can set up issuers. Viewers can hover over the disabled choice or focus it to see the required role. Cloud Pro, Team and Enterprise also list this issuer under **Renewals**.

## Create the issuer

In **Renewals**, open **AD CS issuers**, then **New issuer**.

1. **Name.** A name you will recognize later. This is not the CA name.
2. **Check the CA.** Choose the Windows agent that will enroll the certificate. Enter the CA config and the template common name, then **Run check**. The check reads the template and the CA certificates, and it stores the CA certificate and the template OID on that agent. It does not issue a certificate. A different agent cannot enroll until it has run the same check.
3. **Choose a certificate.** When both checks are safe, independently compare the returned certificate/key with your trusted CA administration source, then choose **Use this certificate**. Enrollment is pinned to that CA public key; newest alone is not a trust decision. Closing the wizard before the check finishes, or closing a safe check without pinning, discards the draft.

CA public-key approval persists until an operator changes it. It does not expire every day. A later CA certificate renewal that keeps the same key needs no new approval. Renewal readiness separately requires a safe check taken after the pin and within the last 24 hours. A due automatic renewal requests that check itself. To verify readiness before renewal is due, follow the [manual check in the operator sequence](../adcs.md#operator-sequence). Refreshing the guide summary only reads evidence; it never dispatches a native check. An unsafe result never approves a key. That issuer stays hidden until **Show N unsafe issuers** is checked.

## Store renewal

The owning agent renews certificates issued with `windows-store-only-adcs-v1`. Enable renewal explicitly. The previous certificate stays in the store. Configure and verify each service separately.

1. Open **Renewal settings** on the issued Store registration. Choose its Store profile. If **Advanced registrations and history** shows a second Store observation, review its jobs and profile before selecting **Stop managing** on the duplicate. Keep the issued registration.
2. To update IIS from this Store certificate, first select **Detach renewal profile** or **Stop managing** on the IIS registration. Cancel queued AD CS IIS requests with **Cancel enrollment** under **Renewals → AD CS issuers → Enrollments**. Wait for running renewals to finish. After the next heartbeat, check **Jobs** for other queued IIS renewals.
3. The owning agent must declare `windows-store-iis-consumers-v1`. Enable **Update after renewal** on each intended binding. Repeat after replacing the Store management period. [Verify what IIS serves](../../verify-live-service.md#windows-and-iis).

A Store registration allows 32 enabled bindings. Disable one before adding another. If an older set exceeds 32, IIS updates pause until you reduce it. Store renewal continues.

## Independent IIS renewal

Confirm the binding appears in **Certificates**. The profile does not choose the agent. An eligible online agent must declare the DNS name and pass the issuer check. Attach the profile to the IIS binding only. TokenTimer prevents overlapping AD CS enrollments for that target.

Stop automation before changing or removing a binding. Renewal does not transfer to the Store. When the job runs, check **Agent output**, the Personal store, **IIS rebinding** and [the live certificate](../../verify-live-service.md#windows-and-iis).

## Renewal profile

**Renewal profiles** lists every profile, including ACME profiles created by an issuance. In that same list, choose **New AD CS profile**. The wizard offers only issuers with a pinned CA certificate. The template stays on the issuer. The profile does not choose a new one.

1. **Issuer.** Profile name, then the confirmed AD CS issuer.
2. **Deployment.** Enter the certificate name and any additional DNS names. Choose **Windows Store · LocalMachine\My** for Store renewal. For **IIS binding**, enter the existing site and port, optional SNI hostname, and certificate store (default `My`). The default key is RSA 2048. RSA also supports 3072 and 4096, and ECDSA supports 256 and 384. Leave **Lead time** blank to inherit the configured deployment threshold or the lifetime-based default.
3. **Review.** Confirm the summary, then **Create profile**.
4. **Attach.** Select the Windows Store registration on its owning agent. For independent IIS renewal, confirm the binding’s agent, site, IP, port and hostname. Choose **Attach and enable automation**. Attaching to an already managed registration starts a new period and keeps the earlier period in history. Use **Certificates** if you cannot identify or change the registration in the wizard.

The [owning agent renews the Store registration](#store-renewal). An independent IIS renewal can use an eligible agent for that binding. The renewing agent must declare the certificate name in `declaredTargetSelectors`. Restart the agent after changing its selectors and wait for its next heartbeat. Run the manual CA check on that agent. Open the profile details to see the certificates that use it.

**Certificates** is the fallback. In **Certificate management**, the registration must show this profile. **No automatic renewal** means no profile is assigned. If the registration is stopped, select this profile and choose **Start managing again**. Selecting the profile turns automation on. **Track without automatic renewal** leaves the certificate unrenewed. If the registration is already managing and shows **No automatic renewal**, stop managing, then start it again with this profile selected. Leave the profile's **Auto-renew** on. Switching it off stops renewal for every certificate that uses the profile.

The renewal sweep enrolls when an attached certificate is inside the lead time, automation is on, and the renewing agent is eligible. Pausing certificate operations stops new renewals in that workspace.

## Automatic preflight refresh

The existing renewal worker owns refresh. When a managed certificate enters its profile's configured lead time, with automation enabled, it selects an eligible Windows enrollment agent under the normal target, ownership and capability rules. If that agent lacks current safe evidence for the confirmed issuer, the worker requests a native read-only `adcs-preflight`. It creates no enrollment until a later sweep finds a successful, safe, matching result. Keep the worker running and the agent reachable. Workspace pause and approval requirements still apply; a required approval is never bypassed.

One check can prepare several due certificates for the same workspace, issuer version, CA/template and agent. PostgreSQL serializes dispatch across API and worker instances. Server-owned issuer-version context survives result ingestion. Reconfirming the issuer invalidates earlier-version evidence, including a check that finishes after confirmation. The 24-hour limit is checked again inside enrollment admission; agent caches keep the same TTL. Before creating a key or submitting a request, the agent still performs its current native safety checks and enforces its whole local enrollment rule.

Transient failures, including unreadable CA/template facts, receive up to five checks in an episode: the initial check and four retries after 15, 30, 60 and 120 minutes. Retry times are measured from completion and run on the next due-renewal sweep. Job history preserves the budget and backoff across worker restarts. An unclaimed automatic check waiting over an hour fails and enters this policy; claimed/running jobs retain the normal lease reaper and signed-result fences. A terminal interrupted read-only check can be retried without creating a private key or submitting a CA request. The existing workspace limit of 20 preflights per hour also applies to manual checks; automatic work waits for capacity.

An observed unsafe template or CA configuration, changed CA key, local-policy rejection, or cancelled check stops automatic retries. Five consecutive unsuccessful checks also stop retries. Restore agent/CA connectivity and permissions, fix unsafe settings, then run the [manual check](../adcs.md#operator-sequence) to start a new episode. A safe result resets the failure budget. Independently verify and explicitly approve a changed CA key before renewal can proceed; automatic refresh never approves it.

The issuer page separates **CA approved** from **Preflight required**, **queued**, **running**, **waiting for approval**, **Fresh preflight available**, **Retrying after temporary failure**, **Agent unavailable**, and **Agent incompatible or missing required capability**. Security blockers name unsafe CA/template settings, local enrollment policy, changed keys and exhausted retries. It shows check time, retry time, the recorded job error and the required action. Current due-renewal paths use the scheduler's agent and ownership rules, even when no check could be dispatched. Readiness expires while the page or setup guide remains open. Historical safe verdicts alone do not establish current renewal eligibility, and another agent's check does not prepare the selected agent. A generic execution failure or unreadable result does not prove the CA is unreachable.

Security refusals, exhausted retries and unavailable or ineligible execution paths create an in-app CertOps incident, deduplicated per workspace and issuer. The incident records the affected count, earliest expiration and most urgent certificate. A blocked due certificate within seven days of expiration escalates it to critical. The existing renewal sweep recomputes the remaining risk after admissions; one recovered certificate does not resolve another certificate's blocker. Severity can decrease, and the incident resolves when the affected scope recovers or is no longer eligible for automation.

The delivery worker retries unsent critical preflight incidents independently of the CertOps scheduling transaction. It selects current workspace administrators and the implicit owner with verified current email addresses, and honors workspace email enablement, delivery windows, recipient verification, suppression and opt-out policies. Other CertOps incident routing is unchanged. The existing daily incident cap and retry pacing apply. Recording an incident does not mean an email was delivered: `email_sent_at` is recorded only after delivery to all currently eligible recipients. SMTP failure leaves the in-app incident intact and retryable; accepted recipient receipts survive restarts and partial failures. Concurrent workers serialize delivery per workspace. Admission is rechecked after SMTP connection verification, immediately before submission. There is still an unavoidable interval between that check and the external send. SMTP acceptance without a durable receipt can cause a duplicate on retry, including a lost SMTP acknowledgement or a crash before receipt persistence; SMTP and PostgreSQL cannot commit atomically.

Native qualification remains required: qualify the exact packaged Windows candidate through real domain-joined AD CS preflight, enrollment, installation and independent certificate verification before release.

[Return to AD CS setup](../adcs.md) · [Job states and errors](troubleshooting.md)
