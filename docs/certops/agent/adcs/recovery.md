# Recover an AD CS enrollment

[Identify the enrollment state](troubleshooting.md#operator-states) before taking action. Preserve the original agent, journal and private key while the outcome is uncertain.

## Pending approval

A request the CA accepts and holds shows **Awaiting CA approval**, with the RequestId. The enrollment is checked again about every 15 minutes. Nothing is resubmitted while it is pending. Approve or deny it on the CA.

The 14-day limit starts when the CA accepts the request. While the enrollment is still **Requested** or **Prepared**, that limit has not started. **Cancel enrollment** removes it, and the CA was not contacted. If the row also offers **Recover enrollment**, the agent stopped during the attempt and the CA may have the request: check there before you cancel. After 14 days in **Awaiting CA approval**, the enrollment expires and the key on the host is removed.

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

Before investigating a stalled approval or recovery, verify the API and the production CertOps worker are both running. With the Core Compose deployment, use the same Compose files and environment as the installation: `docker compose ps api worker-certops` and `docker compose logs --since 15m worker-certops`. Start the complete stack with `docker compose up -d`; do not launch a second scheduler with a manual Node command. The default sweep runs once a minute, while CA polling follows the enrollment's frozen `pollInterval`. Kubernetes deployments use the CertOps CronJob instead; see [maintenance sweeps](../../../CONFIGURATION.md#certops-maintenance-sweeps-worker).

An interrupted enrollment reported as `installing` remains eligible for a signed continuation after its active job ends. The original agent inspects the certificate and key, and the IIS binding when applicable, then resumes the first incomplete installation step; it does not generate another key or submit another CA request.

A service crash after lease renewal can leave the current job `orphaned_unknown_effect`, with no final enrollment result. That status requires a human decision. Send `POST /api/v1/workspaces/:id/certops/enrollments/:enrollmentId/recover` with the exact `orphanedJobId`, `acknowledgeUnknownEffect: true`, and a printable `reason` of up to 500 characters after inspecting the CA and host. An authenticated operator with `certops.issuer.manage` receives a new continuation, or the existing active recovery. The endpoint refuses a different job, a job without its reconciliation flag, a live unrelated attempt, terminal enrollment revival and changes to the frozen issuer, agent, key, names or target. Workspace pause and approval policy apply; internal worker identities cannot make this decision.

The agent's authoritative local journal determines which step can resume. A prepared CSR can make its first submit after current safety checks; a submitted or uncertain request cannot be submitted again. A missing journal refuses recovery without deleting or generating a key. The original orphaned job keeps its historical unknown-effect flag; recovery is audited as `certops.enrollment.recovery_requested`, and the new continuation must prove the actual outcome. A legitimately reclaimed original renew job can also resume its own durable journal only while its job, attempt, snapshot and container identity still match. A different job must use a signed continuation, and failed installations require the explicit retry below.

Keep the agent configuration, credential and enrollment journal intact during this investigation. Record the enrollment ID, orphaned job ID and CA RequestId if available; inspect the CA request and the original agent's store, then use the recovery endpoint only for that exact flagged job. For an immediately issued certificate without a recorded RequestId, find the CA request by serial number or thumbprint. Check the continuation's result; if a service uses the certificate, verify it independently. Restarting the service alone does not acknowledge an unknown side effect. Never delete the journal or key to force a fresh submit.

An explicit `install_failed` result waits for an operator decision. After correcting the IIS or certificate-store problem, an operator with `certops.issuer.manage` can send an empty JSON object to `POST /api/v1/workspaces/:id/certops/enrollments/:enrollmentId/retry-installation`. The endpoint returns `201` with the new `jobId`, or `200` with the existing active retry. It accepts only failed installations and cannot change the enrollment's agent, CA, template, key, DNS names or target. The retry is audited as `certops.enrollment.installation_retry_requested`, respects workspace pause and approval policy, and reuses the issued certificate and protected key. It does not acknowledge an unsafe key deletion or recreate a missing issued key. The dashboard offers the same three actions in the Enrollments list of the CertOps Renewals page: `Retry installation` on an `Install failed` row, and `Verify installation` (proof only, no reinstall) and `Recover enrollment` (installs on the original agent, then proves the outcome) on a row whose current job needs reconciliation.

## CA key change

Enrollment accepts only the CA certificate you pinned. A CA renewal that keeps the same key needs no action. A renewal that uses a new key fails the enrollment with `ADCS_CA_KEY_CHANGED`. The issuer shows that the CA key changed.

Open that issuer under **AD CS issuers**, pick the enrolling agent that can reach the CA and choose **Run check**. Independently verify the new CA certificate/key through your trusted administration channel before **Use this certificate**, then run a fresh check after the pin. The CA config and template stay the same. A different pair is a new issuer. New profiles cannot select the issuer until the new certificate is pinned.

[Revocation checks](policy.md#revocation) · [Error codes](troubleshooting.md#troubleshooting) · [AD CS setup](../adcs.md)
