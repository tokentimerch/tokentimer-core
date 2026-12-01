# AD CS testing

Run local framework checks with `pnpm run test:certops:qualification` and collector checks with `pnpm run test:certops:release-collector`. These use fixtures; they do not qualify a Windows host.

## Store offline pilot

With Node.js 24 and the Core dependencies cached by pnpm, run `pwsh -NoProfile -File scripts/certops-adcs-store-offline-pilot/run.ps1`. The pilot uses a Git archive of the signed #873 commit. It checks recovery after synthetic acceptance, retries against a simulated controller and the pinned controller's terminal replay behavior. Fetch `refs/pull/873/head` from `origin` if the pinned Git object is missing. The report records the native guard's refusal and `nativeQualification: not-run`.

## Collector submission review

For the exact #882 media, use **CertOps / Verify prepared Store qualification inputs** from reviewed `main`. Use `scripts/verify-windows-store-collector.ps1` and `scripts/certops-store-collector-submission.js` to bind the signed collector, reviewed procedure, live four-hour lease and unexpired GitHub artifact. Keep the procedure and raw observations in private custody.

Independently verify the custodian's Ed25519 SPKI SHA-256 before setting `CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY` in `certops-adcs-lab`. The custodian signs the bounded receipt using `scripts/sign-store-collector-review.ps1` with the approved digests or external signing with `package` mode. Submit the envelope as `collector_review`. The preflight is read-only. Service startup and trial reviews require protected admission and separate native evidence. [Submission fixture](../../../../../scripts/certops-store-noiis-qualification-inputs.test.js)

## Dispatch

Normal CI runs the three AD CS API suites on its existing integration stack and uploads verified reports. From trusted main, dispatch `certops-qualification.yml`: choose `tooling` for local checks or `stack`/`all` for the separate PostgreSQL qualification. No PR dispatch is enabled.

For native enrollment, pending approval/denial, renewal, recovery, IIS/CNG custody and browser authorization, dispatch `certops-enterprise-adcs-qualification.yml`. Choose an Azure region and VM size available to the subscription, Server version and language explicitly. The lab checks SKU restrictions and six-vCPU regional/family quota before creating resources. This creates a temporary domain-backed lab; it requires repository variable `CERTOPS_ADCS_LAB_ENABLED=true` and protected environment `certops-adcs-lab` with Azure OIDC variables `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`. Non-English images also require `CERTOPS_WINDOWS_LANGUAGE_ASSETS`. Azure is used only for the domain lab.

Set `CERTOPS_WINDOWS_LANGUAGE_ASSETS` to a JSON object keyed by OS/language, for example `2022/de-DE`, with `uri` and `sha256` for each official Server display-language CAB. Use a private HTTPS Azure Blob and a read-only SAS that remains valid through installation on both CA and member; refresh expired URLs before another dispatch. The checksum, installed resources and actual SYSTEM language are verified. A Basic language capability alone does not qualify a display-language slot.

In the protected no-IIS preparation workflow, enable **prepare_recovery_infrastructure** to publish the isolated CA templates and start the private test API before the temporary domain credential is discarded. The receipt includes the controller TLS certificate SHA-256 and a fresh check that the member still has neither IIS nor the agent. This mode prepares infrastructure for the separately reviewed installed tests.

Use **Prepare private Store media receiver** on a successful, unexpired preparation to create the private Blob endpoint and verify the original Windows member’s system identity. The workflow receipt gives the endpoint and principal fingerprint for the separate container-scoped access review. Assign the reader and authorize the exact custody handoff before transferring the sealed media.

For the Core #873 no-IIS candidate, the Store input review accepts the completed native observation summary and detached Ed25519 signature during the original lab lease. The lab approver independently verifies the custodian and sets `CERTOPS_ADCS_NATIVE_REVIEW_PUBLIC_KEY` only on the protected environment. Dispatch inputs may be public. Use only the bounded summary of hashes and verdicts from the [review fixture](../../../../../scripts/certops-store-native-proof-review.test.js). Keep original observations in private custody. The check verifies the signature and consistency of the custodian's exact installation and observation attestations. Native execution, revocation and cleanup have separate evidence.

For the Store checkpoint candidate in [#882](https://github.com/tokentimerch/tokentimer-core/pull/882), dispatch **CertOps / Review Store controller source** from the reviewed main commit and supply that workflow's exact SHA. The protected job checks the signed candidate, its controller source trees and the completed API image build and scan. Qualify the measured controller separately through the preparation and native evidence gates.

For the exact #882 source, protected no-IIS preparation requires an approved custody digest for the sealed package and launcher. If either hosted artifact expires, renew the pair for the same source and verify the replacement bytes and receipt before requesting a lease. The measurement records the running API container, image and source trees under that lease. The member stays clean, and the input review accepts this receipt for measurement only.

## Windows service observation trial

Pass `--prepare-for-observation <run>` to the signed bundled installer through the official launcher with a bare API origin. It leaves the LocalSystem service disabled and records a fresh 32-character lowercase hexadecimal run ID. Verify the installed package and the approved observer’s off-host readiness before enabling the service. Bind CA/CNG evidence to the actual SCM process ID, LocalSystem SID, UTC creation time and run ID. The host checks the observer before starting the worker and applies the Job limit on loss. Use a fresh run ID on restart. A committed workspace pause fences later API claims. Reconcile claims already in flight against independent evidence.

## Store qualification builds

For a reviewed Windows AMD64 lab source, pass `--windows-store-qualification adcs-proof-only` to `packages/agent/scripts/pack-release.js` with the pinned Windows runtime directory. It compiles AD CS Store and proof-only into an archive suffixed `-qualification-adcs-proof-only`. Use `acme-store` for the separate ACME Store trial. Check the generated capabilities in the archive and arrange independently verified signing for the exact lab media before installing it. The standard build uses the release manifest.

## Results and cleanup

**Shards.** The `shard` input defaults to `all`: one serial lab, the only mode that produces release evidence. `parallel` provisions five labs at once (`issuance`, `renewals`, `pending-and-ca`, `templates-and-uncertain`, `uncertain-recovery`; 30 vCPUs, so check regional quota) and a failure in one shard cannot hide the scenarios of another. Shards are diagnostic: their reports are `not-qualified`/`experimental`, each is checked only for completing every scenario it owns, and none can fill a native release slot. Shards apply to the plain comprehensive scope only; `issuance` also carries the production worker and package acceptance. The scenario-to-shard map is `tests/e2e/helpers/certops-adcs-shards.js`, and a unit test fails if a mandatory scenario has no owner.

The serial comprehensive campaign uses Azure Managed Run Command with a 190-minute guest limit and a 180-minute Node test limit; the workflow allows 300 minutes for provisioning, execution, package acceptance and cleanup. Managed provisioning alone cannot pass the stage: the collector polls execution state and requires a zero exit code, then verifies the usual scenario report. The default resource lifetime is eight hours. Diagnostic shards retain their 55-minute test window and never become release evidence. See [Azure Managed Run Command](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/run-command-managed).

Read the run summary and sanitized JSON artifacts. Missing prerequisites or mandatory scenarios fail the run. Fixture results never substitute for native evidence. Collect completed core native runs using `certops-release-qualification.yml` with the exact main candidate SHA and run IDs. Its verdict lists omitted environments and cannot claim full coverage.

During a campaign, monitor workflow status or the managed command's ARM execution-state GET. Do not submit separate guest Run Command diagnostics while the workflow owns the lab: they can occupy the channel needed for final report collection. For guest investigation, use a diagnostic run and wait until its report collection finishes; clean up the retained owned lab when investigation ends. Read-only report transfer retries a rejected busy-channel HTTP `409` at most twelve times with five-second waits. Native actions and uncertain server/network failures are never replayed by that retry.

Lab teardown runs with `always()`. Keep scheduled `certops-adcs-lab-janitor.yml` enabled and its separate `certops-adcs-cleanup` environment able to authenticate without human approval. It deletes only expired, owned labs; verify both normal teardown and cancellation cleanup before relying on this infrastructure.

Hierarchy, issuer reassignment, standalone CA feasibility, response-loss/journal crash experiments and elapsed 24-hour campaigns are deferred to the extended follow-up branch. No native qualification is claimed until actual runs pass.

## Signed Windows Store recovery

Use one four-hour disposable domain lab with a fresh Server 2022 AMD64 member without IIS. Bind the installed stock package, matching launcher and certificates to the approved custody receipts. The Store runner checks post-accept interruption first and then restarts a separate pending enrollment before approving and retrieving its original RequestId.

Dispatch remains gated on independent CA and service evidence, loss-triggered shutdown with complete process drainage, and off-host readback. The named Store recovery scope binds the exact signed package and launcher digests, the named key and CA request, and each native install attempt and exit. Its result leaves exhaustive ephemeral CNG qualification open. Record the exact Core commit, signed artifact identities and owned resource cleanup. Existing pending and operator-acceptance selectors cover IIS cases. The experimental journal workflow rejects unsupported installation phases before requesting protected lab access.

For named Store recovery, arm the original process trace before the service starts. Build the x64 query-only helper with `scripts/build-store-process-witness.ps1 -Output <directory>/store-process-witness.exe`. Retain the compiler, source and executable digests from its build record. The protected adapter binds the original host and worker over redirected streams and then joins both exit lifetimes to the complete ETW descendant window for independently signed readback. The local stock-process test exercises the helper and readback join. Native admission still requires live calibration.

Build the separate Windows AMD64 SCM helper from the verified extraction with `go build -trimpath -buildvcs=false -tags reviewedrecoveryexperiment,storequalificationcontrol ./cmd/store-scm-controller`. The protected runner pins this helper, the signed media, and the original Windows Security reader. Bind Security cuts only after the verified startup cursor is confirmed on its original handle. The relay independently reopens each retained probe. Use the live four-source calibration to verify the complete 320 ms relay deadline.

Before Azure access, run `node scripts/certops-adcs-store-media-preflight.js <custody-receipt> <approved-receipt-sha256> <signed-source-sha> <reviewed-package-workflow-sha> [<reviewed-launcher-workflow-sha>]`. When omitting the launcher SHA, both attempts must use the reviewed package SHA. The receipt can use a shared `workflowCommit` or both `packageWorkflowCommit` and `launcherWorkflowCommit`. The read-only check verifies GitHub metadata for both signing attempts and artifacts. Use `--staged` with the approved receipt and its digest, the two official outer receipts, the package staging directory and the launcher path to verify the staged bytes before running the official launcher. On the prepared member, pass `-PreparedObservationRunId <run>` to `infra/certops-adcs/store-member-readiness.ps1` to check the stopped, disabled service and its run binding before enabling it. Live collector canary and protected lab admission still apply.
