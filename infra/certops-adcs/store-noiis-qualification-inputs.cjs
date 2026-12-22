"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const artifactZip = require("../../scripts/certops-artifact-zip.cjs");
const { controllerPin, requireCalibrationMediaPin, HISTORICAL_COLLECTOR_SOURCE } = require("./store-noiis-controller-source.cjs");
const { admittedMainBatchReferences, admittedMainCandidate, isAdmittedMainCandidate, requireAdmittedMainMedia,
  verifyAdmittedMainEvidence } = require("./store-admitted-main-candidate.cjs");
const { LEGACY_STORE_LEASE_MS, STORE_CALIBRATION_LEASE_MS } = require("./store-lease.cjs");
const { verifyNativeReview } = require("./store-native-proof-review.cjs");
const { verifyCollectorSubmission, verifyCalibrationCollectorSubmission, verifyCollectorArtifact, verifyCollectorArchive } =
  require("./store-collector-review.cjs");
const { verifyCollectorCalibration, verifyCollectorTrialReview } = require("./store-collector-native-review.cjs");
const { verifyStoreCalibrationAdmission, verifyStoreCalibrationMedia, readCalibrationTransfer,
  verifyProtectedCalibrationApproval, verifyCompletedCalibrationTransfer, verifyControlledCalibrationRequest } = require("./store-calibration-admission.cjs");
const { readGitHubMetadata, publicCalibrationCustodyBase64, verifyMediaPreflight } = require("../../scripts/certops-adcs-store-media-preflight.js");

const REPOSITORY = "tokentimerch/tokentimer-core";
const REF = "refs/heads/main";
const WORKFLOW = ".github/workflows/certops-adcs-store-qualification-preflight.yml";
const RECEIVER_WORKFLOW = ".github/workflows/certops-adcs-store-private-receiver.yml";
const CONTINUATION_WORKFLOW = ".github/workflows/certops-adcs-store-calibration.yml";
const storePlatforms = require("./store-noiis-platforms.json");
const PREPARE = ".github/workflows/certops-adcs-store-noiis-prepare.yml";
const REQUIRED_JOBS = ["register", "verify", "prepare"];
const ID = /^[1-9][0-9]{0,15}$/;
const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const VM_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const REPORT_LIMIT = 64 * 1024;
const utf8 = new TextDecoder("utf-8", { fatal: true });

function readContext(env, workflow = WORKFLOW, mode = "standard") {
  assert.ok([WORKFLOW, RECEIVER_WORKFLOW, CONTINUATION_WORKFLOW].includes(workflow));
  assert.ok(["standard", "calibration-transfer", "calibration-continuation"].includes(mode));
  const continuation = mode === "calibration-continuation";
  const calibration = mode !== "standard";
  const manifestDigest = env.STORE_CALIBRATION_MANIFEST_SHA256 || undefined;
  if (manifestDigest !== undefined) {
    assert.ok(calibration, "A controlled manifest belongs only to the protected calibration receiver");
    assert.match(manifestDigest, DIGEST);
  }
  assert.equal(Boolean(env.STORE_CALIBRATION_TRANSFER_BUNDLE), calibration,
    "A calibration transfer bundle belongs only to the explicit calibration receiver mode");
  if (calibration) {
    assert.equal(workflow, continuation ? CONTINUATION_WORKFLOW : RECEIVER_WORKFLOW,
      continuation ? "Calibration continuation requires the protected continuation workflow"
        : "Calibration transfer requires the protected receiver workflow");
    assert.ok(!env.STORE_COLLECTOR_REVIEW && !env.STORE_NATIVE_REVIEW_RECEIPT && !env.STORE_NATIVE_REVIEW_SIGNATURE,
      "Read-only review inputs cannot authorize calibration transfer");
  }
  assert.equal(env.GITHUB_ACTIONS, "true");
  assert.equal(env.GITHUB_REPOSITORY, REPOSITORY);
  assert.equal(env.GITHUB_EVENT_NAME, "workflow_dispatch");
  assert.equal(env.GITHUB_REF, REF);
  assert.equal(env.GITHUB_WORKFLOW_REF, REPOSITORY + "/" + workflow + "@" + REF);
  assert.equal(env.GITHUB_SHA, env.STORE_REVIEWED_WORKFLOW_SHA);
  assert.equal(env.GITHUB_WORKFLOW_SHA, env.GITHUB_SHA);
  assert.ok(env.GH_TOKEN, "GitHub read token required");
  if (continuation) {
    assert.equal(env.GITHUB_RUN_ATTEMPT, "1", "Dispatch a fresh continuation after a completed receiver");
    assert.match(manifestDigest, DIGEST);
  }
  const context = {
    repoId: env.GITHUB_REPOSITORY_ID,
    workflowSha: env.GITHUB_SHA,
    prepareSha: env.STORE_PREPARE_WORKFLOW_SHA,
    runId: env.STORE_PREPARE_RUN_ID,
    attempt: env.STORE_PREPARE_ATTEMPT,
    registrationId: env.STORE_REGISTRATION_ARTIFACT_ID,
    preparationId: env.STORE_PREPARATION_ARTIFACT_ID,
    mediaSource: env.STORE_MEDIA_SOURCE,
    custodyDigest: env.STORE_MEDIA_RECEIPT_SHA,
    ...(manifestDigest && { manifestDigest }),
  };
  for (const key of ["repoId", "runId", "attempt", "registrationId", "preparationId"])
    assert.match(context[key], ID);
  for (const key of ["workflowSha", "prepareSha", "mediaSource"])
    assert.match(context[key], SHA);
  assert.match(context.custodyDigest, DIGEST);
  assert.notEqual(context.runId, env.GITHUB_RUN_ID);
  assert.notEqual(context.registrationId, context.preparationId);
  const pin = controllerPin(context.mediaSource);
  if (pin?.acmeMeasurement) {
    assert.ok(workflow === WORKFLOW && !calibration && !continuation && !env.STORE_COLLECTOR_REVIEW &&
      !env.STORE_NATIVE_REVIEW_RECEIPT && !env.STORE_NATIVE_REVIEW_SIGNATURE,
    "ACME controller measurement is only available for read-only preparation verification");
    assert.equal(context.custodyDigest, pin.acmeMeasurement.receiptSha256, "ACME preparation custody digest changed");
  }
  if (isAdmittedMainCandidate(context.mediaSource)) {
    const record = requireAdmittedMainMedia(context.mediaSource, context.custodyDigest);
    const batch = admittedMainBatchReferences(record);
    assert.equal(context.mediaSource, batch.candidateCommit);
    assert.notEqual(context.workflowSha, batch.productSource, "Workflow commit cannot stand in for the product source");
    assert.notEqual(context.workflowSha, batch.calibrationSource, "Workflow commit cannot stand in for the calibration source");
    assert.notEqual(context.workflowSha, batch.helperSource, "Workflow commit cannot stand in for the helper source");
    assert.notEqual(context.workflowSha, batch.collectorSource, "Workflow commit cannot stand in for the collector source");
    assert.notEqual(context.prepareSha, batch.productSource, "Prepare commit cannot stand in for the product source");
    assert.notEqual(context.prepareSha, batch.calibrationSource, "Prepare commit cannot stand in for the calibration source");
    assert.notEqual(context.prepareSha, batch.helperSource, "Prepare commit cannot stand in for the helper source");
    assert.notEqual(context.prepareSha, batch.collectorSource, "Prepare commit cannot stand in for the collector source");
    assert.ok(!env.STORE_NATIVE_REVIEW_RECEIPT && !env.STORE_NATIVE_REVIEW_SIGNATURE,
      "A skipped native job is not success");
    if (!calibration) {
      assert.ok(workflow === WORKFLOW && env.STORE_COLLECTOR_REVIEW,
        "Admitted main media requires the protected calibration receiver or a read-only collector review");
    }
  } else {
    const pinnedCalibration = pin?.calibrationMediaReceiptSha256 !== undefined;
    if (continuation || pinnedCalibration || (calibration && context.mediaSource !== HISTORICAL_COLLECTOR_SOURCE)) {
      requireCalibrationMediaPin(context.mediaSource, context.custodyDigest);
    }
    if (pinnedCalibration && !calibration) {
      assert.ok(workflow === WORKFLOW && env.STORE_COLLECTOR_REVIEW,
        "Pinned calibration media requires the protected calibration receiver or a read-only collector review");
      context.calibrationReadback = true;
    }
    if (pin?.preparationOnly) {
      assert.ok(workflow === WORKFLOW || calibration, "Controller measurement-only media cannot prepare a receiver");
      assert.ok(!env.STORE_NATIVE_REVIEW_RECEIPT && !env.STORE_NATIVE_REVIEW_SIGNATURE,
        "Controller measurement-only media cannot verify native evidence");
    }
  }
  if (env.STORE_COLLECTOR_REVIEW) {
    assert.equal(workflow, WORKFLOW, "Collector submission review cannot prepare a receiver");
    assert.ok(!env.STORE_NATIVE_REVIEW_RECEIPT && !env.STORE_NATIVE_REVIEW_SIGNATURE,
      "Collector submission and native results require separate reviews");
  }
  return context;
}

function assertVerifiedCommit(commit, sha) {
  assert.equal(commit.sha, sha);
  assert.equal(commit.commit.verification.verified, true);
}

function verifyRun(run, jobs, context) {
  assert.equal(String(run.id), context.runId);
  assert.equal(run.path, PREPARE);
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.head_branch, "main");
  assert.equal(run.head_sha, context.prepareSha);
  assert.equal(String(run.run_attempt), context.attempt);
  assert.equal(String(run.head_repository.id), context.repoId);
  assert.equal(String(run.repository.id), context.repoId);
  assert.equal(run.status, "completed");
  assert.equal(run.conclusion, "success");
  assert.ok(Array.isArray(jobs.jobs) && jobs.total_count === jobs.jobs.length && jobs.jobs.length <= 4);
  for (const name of REQUIRED_JOBS) {
    const matches = jobs.jobs.filter(job => job.name === name);
    assert.equal(matches.length, 1);
    const [job] = matches;
    assert.equal(String(job.run_id), context.runId);
    assert.equal(String(job.run_attempt), context.attempt);
    assert.equal(job.head_sha, context.prepareSha);
    assert.equal(job.status, "completed");
    assert.equal(job.conclusion, "success");
  }
}

function utc(value) {
  assert.match(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/);
  const ms = Date.parse(value);
  assert.ok(Number.isFinite(ms));
  return ms;
}

function verifyArtifact(artifact, id, name, context, now) {
  assert.equal(String(artifact.id), id);
  assert.equal(artifact.name, name);
  assert.equal(artifact.expired, false);
  assert.ok(utc(artifact.expires_at) > now);
  assert.equal(String(artifact.workflow_run.id), context.runId);
  assert.equal(String(artifact.workflow_run.repository_id), context.repoId);
  assert.equal(String(artifact.workflow_run.head_repository_id), context.repoId);
  assert.equal(artifact.workflow_run.head_branch, "main");
  assert.equal(artifact.workflow_run.head_sha, context.prepareSha);
  assert.match(artifact.digest, /^sha256:[a-f0-9]{64}$/);
  assert.ok(Number.isSafeInteger(artifact.size_in_bytes) && artifact.size_in_bytes > 0 &&
    artifact.size_in_bytes <= REPORT_LIMIT);
}

const hash = value => createHash("sha256").update(value).digest("hex");
const parse = value => JSON.parse(utf8.decode(value));

function verifyReceipts(registration, readiness, context, now) {
  // Read the original pin when checking retained preparation receipts.
  const pin = controllerPin(context.mediaSource, { historicalReceipt: true });
  assert.deepEqual([...registration.keys()].sort(), ["store-noiis-registration.json", "store-noiis-registration.sha256"]);
  assert.deepEqual([...readiness.keys()].sort(), ["store-noiis-infrastructure.json", "store-noiis-member.json"]);
  const registrationBytes = registration.get("store-noiis-registration.json");
  const registrationDigest = hash(registrationBytes);
  const memberBytes = readiness.get("store-noiis-member.json");
  assert.equal(utf8.decode(registration.get("store-noiis-registration.sha256")).trimEnd(), registrationDigest);
  const registered = parse(registrationBytes);
  const resourceGroup = "tt-certops-" + context.runId + "-" + context.attempt;
  const versionedPlatform = registered.schema === "certops-adcs-store-registration-v2";
  if (versionedPlatform) {
    assert.ok(typeof registered.windowsVersion === "string" && Object.hasOwn(storePlatforms.builds, registered.windowsVersion),
      "Unsupported registered Windows Store member");
    assert.equal(registered.language, storePlatforms.language);
    if (pin || isAdmittedMainCandidate(context.mediaSource)) {
      assert.equal(registered.windowsVersion, "2022", "Pinned diagnostic Store preparation requires the original Windows Server 2022 member");
    }
  } else {
    assert.equal(registered.schema, "certops-adcs-store-registration-v1");
    assert.equal(registered.windowsVersion, undefined);
    assert.equal(registered.language, undefined);
  }
  assert.equal(registered.resourceGroup, resourceGroup);
  assert.equal(registered.runId, context.runId);
  assert.equal(registered.runAttempt, context.attempt);
  assert.equal(registered.workflowCommit, context.prepareSha);
  assert.equal(registered.mediaSourceCommit, context.mediaSource);
  assert.equal(registered.mediaReceiptSha256, context.custodyDigest);
  assert.equal(registered.workflowOwnedGroupVerified, true);
  assert.equal(registered.independentExpiryVerified, true);
  for (const key of ["registrationNonce", "subscriptionSha256", "provisionClientSha256", "cleanupClientSha256"])
    assert.match(registered[key], DIGEST);
  assert.notEqual(registered.cleanupClientSha256, registered.provisionClientSha256);
  assert.match(registered.janitorRunId, ID);
  assert.match(registered.janitorCommit, SHA);
  const created = utc(registered.createdAt);
  const observed = utc(registered.observedAt);
  const expires = utc(registered.expiresAt);
  if (isAdmittedMainCandidate(context.mediaSource)) requireAdmittedMainMedia(context.mediaSource, context.custodyDigest);
  const admittedReceipt = isAdmittedMainCandidate(context.mediaSource)
    ? admittedMainCandidate().calibrationMediaReceiptSha256 : undefined;
  const calibrationLease = expires - created === STORE_CALIBRATION_LEASE_MS &&
    ((pin?.calibrationMediaReceiptSha256 !== undefined && pin.calibrationMediaReceiptSha256 === context.custodyDigest) ||
      (admittedReceipt !== undefined && admittedReceipt === context.custodyDigest));
  assert.ok(expires - created === LEGACY_STORE_LEASE_MS || calibrationLease, "Unapproved Store registration duration");
  assert.ok(created <= observed && observed <= now && now < expires, "Original lab lease is unavailable");
  const prepared = parse(readiness.get("store-noiis-infrastructure.json"));
  assert.equal(prepared.scope, "store-noiis-infrastructure-preparation");
  const build = storePlatforms.builds[versionedPlatform ? registered.windowsVersion : "2022"];
  assert.equal(prepared.windowsVersion, registered.windowsVersion);
  assert.equal(prepared.windowsBuild, versionedPlatform ? build : undefined);
  assert.equal(prepared.language, registered.language);
  const recoveryInfra = prepared.status === "store-noiis-recovery-infrastructure-prepared";
  if (recoveryInfra) {
    assert.match(prepared.controllerTlsCertificateSha256, DIGEST);
    assert.deepEqual(prepared.stages, [
      "CERTOPS_STAGE=protected-store-registration-and-expiry-read-back",
      "CERTOPS_STAGE=forest-created-reboot-required",
      "CERTOPS_STAGE=enterprise-ca-service-running",
      "CERTOPS_STAGE=member-joined-reboot-required",
      "CERTOPS_STAGE=store-noiis-clean-member-ready",
      "CERTOPS_STAGE=isolated-template-matrix-published",
      "CERTOPS_STAGE=private-https-control-plane-running",
      "CERTOPS_STAGE=store-noiis-clean-member-ready",
    ]);
  } else {
    assert.equal(prepared.status, "store-noiis-infrastructure-prepared");
    assert.equal(prepared.controllerTlsCertificateSha256, undefined);
  }
  let controller;
  if (isAdmittedMainCandidate(context.mediaSource)) {
    const record = admittedMainCandidate();
    assert.equal(pin, undefined, "Admitted main candidate cannot replace a historical controller pin");
    assert.ok(recoveryInfra, "Exact candidate requires recovery infrastructure");
    controller = prepared.controller;
    assert.ok(controller && typeof controller === "object" && !Array.isArray(controller));
    assert.deepEqual(Object.keys(controller).sort(),
      ["apiContainerId", "apiImageId", "apiTree", "packagesTree", "schema", "sourceCommit"]);
    assert.equal(controller.schema, record.controllerSchema);
    assert.equal(controller.sourceCommit, context.mediaSource);
    assert.equal(controller.apiTree, record.apiTree);
    assert.equal(controller.packagesTree, record.packagesTree);
    assert.match(controller.apiImageId, /^sha256:[a-f0-9]{64}$/);
    assert.match(controller.apiContainerId, DIGEST);
  } else if (pin) {
    assert.ok(recoveryInfra, "Exact candidate requires recovery infrastructure");
    controller = prepared.controller;
    assert.ok(controller && typeof controller === "object" && !Array.isArray(controller));
    const fields = ["apiImageId", "apiTree", "packagesTree", "schema", "sourceCommit"];
    if (pin.preparationOnly) fields.unshift("apiContainerId");
    assert.deepEqual(Object.keys(controller).sort(), fields);
    assert.equal(controller.schema, pin.schema);
    assert.equal(controller.sourceCommit, context.mediaSource);
    assert.equal(controller.apiTree, pin.apiTree);
    assert.equal(controller.packagesTree, pin.packagesTree);
    assert.match(controller.apiImageId, /^sha256:[a-f0-9]{64}$/);
    if (pin.preparationOnly) assert.match(controller.apiContainerId, DIGEST);
  } else {
    assert.equal(prepared.controller, undefined, "Controller proof is unsupported for this media");
  }
  assert.equal(prepared.resourceGroup, resourceGroup);
  assert.equal(prepared.registrationSha256, registrationDigest);
  assert.equal(prepared.memberReadinessSha256, hash(memberBytes));
  assert.equal(prepared.workflowCommit, context.prepareSha);
  assert.equal(prepared.sourceCommit, context.mediaSource);
  assert.equal(prepared.mediaReceiptSha256, context.custodyDigest);
  assert.equal(prepared.expiresAt, registered.expiresAt);
  assert.equal(prepared.memberName, "windows-agent");
  assert.match(prepared.memberVmId, VM_ID);
  assert.equal(prepared.qualificationPassed, false);
  assert.equal(prepared.agentInstalledByPreparation, false);
  assert.deepEqual(parse(memberBytes), {
    scope: "store-noiis-clean-member-readiness",
    windowsBuild: build,
    ...(versionedPlatform && { language: storePlatforms.language }),
    architecture: "x64",
    localSystem: true,
    ownedDomain: true,
    iisAbsent: true,
    agentServiceAbsent: true,
    caRpcPing: true,
  });
  return {
    scope: "store-preparation-inputs-only",
    ...(versionedPlatform && { windowsVersion: registered.windowsVersion, windowsBuild: build, language: registered.language }),
    resourceGroup,
    memberVmId: prepared.memberVmId,
    registrationDigest,
    preparationDigest: hash(readiness.get("store-noiis-infrastructure.json")),
    expiresAt: registered.expiresAt,
    ...((calibrationLease || pin?.acmeMeasurement) && { leaseCreatedAt: registered.createdAt }),
    prepareRunId: context.runId,
    prepareAttempt: context.attempt,
    prepareWorkflowSha: context.prepareSha,
    mediaSource: context.mediaSource,
    custodyDigest: context.custodyDigest,
    ...(recoveryInfra && { controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256 }),
    ...(controller && { controller }),
  };
}

function readCollectorReview(env, transfer, calibrationReadback) {
  if (!transfer && !env.STORE_COLLECTOR_REVIEW) return null;
  assert.ok(transfer || env.STORE_COLLECTOR_REVIEW.length <= 36000, "Collector review exceeds input limit");
  const { calibration, trials, ...submission } = transfer
    ? transfer.collectorSubmission : JSON.parse(env.STORE_COLLECTOR_REVIEW);
  assert.deepEqual(Object.keys(submission).sort(), ["receiptBase64", "signatureBase64"]);
  if (calibrationReadback) {
    assert.equal(trials, undefined, "Trial receipts require a separately authorized campaign");
  }
  assert.ok(trials === undefined || calibration !== undefined, "Trial review requires a collector calibration");
  return { calibration, trials, submission };
}

function verifyCompletedReceiverReceipt(raw, digest, prepared, approval, workflowCommit, now = Date.now(), profile = "calibration") {
  assert.ok(profile === "calibration" || profile === "acme-store");
  assert.match(digest, DIGEST);
  assert.equal(hash(raw), digest, "Original receiver receipt bytes changed");
  const receipt = parse(raw);
  assert.equal(receipt.scope, "store-private-media-receiver-infrastructure");
  assert.equal(receipt.workflowCommit, workflowCommit);
  const approvalField = profile === "calibration" ? "calibrationApproval" : "acmeApproval";
  if (profile === "acme-store") assert.equal(receipt.calibrationApproval, undefined, "Calibration approval cannot admit ACME");
  assert.deepEqual(receipt[approvalField], approval, "Receiver approval differs from the exact completed run");
  for (const [key, expected] of Object.entries({
    prepareRunId: prepared.prepareRunId, prepareAttempt: prepared.prepareAttempt, registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest, mediaReceiptSha256: prepared.custodyDigest,
    resourceGroup: prepared.resourceGroup, memberVmId: prepared.memberVmId,
    expiresAt: prepared.expiresAt, receiverReaderGranted: false, mediaTransferred: false, qualificationPassed: false,
  })) assert.equal(receipt[key], expected, "Original receiver receipt mismatch for " + key);
  assert.ok(utc(receipt.expiresAt) > now, "Original receiver lease expired");
  assert.match(receipt.blobHostname, /^ttstore[a-z0-9]{13}\.blob\.core\.windows\.net$/);
  assert.match(receipt.endpointPrivateAddress, /^10\.64\.0\.(?:[7-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/);
  assert.match(receipt.memberPrincipalSha256, DIGEST);
  return receipt;
}

async function verifyInputs(env = process.env, workflow = WORKFLOW, mode = "standard") {
  const continuation = mode === "calibration-continuation";
  const read = async route => {
    const response = await fetch("https://api.github.com/repos/" + REPOSITORY + route, {
      redirect: "error", signal: AbortSignal.timeout(30000),
      headers: {
        Authorization: "Bearer " + env.GH_TOKEN,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    assert.ok(response.ok);
    return response.json();
  };
  let completed;
  let receiverRaw;
  if (continuation) {
    assert.equal(env.GITHUB_ACTIONS, "true");
    assert.equal(env.GITHUB_REPOSITORY, REPOSITORY);
    assert.equal(env.GITHUB_EVENT_NAME, "workflow_dispatch");
    assert.equal(env.GITHUB_REF, REF);
    assert.equal(env.GITHUB_SHA, env.STORE_REVIEWED_WORKFLOW_SHA);
    assert.equal(env.GITHUB_RUN_ATTEMPT, "1");
    assert.equal(env.GITHUB_WORKFLOW_REF, REPOSITORY + "/" + CONTINUATION_WORKFLOW + "@" + REF);
    assert.match(env.STORE_RECEIVER_RUN_ID, ID);
    assert.match(env.STORE_RECEIVER_ARTIFACT_ID, ID);
    assert.match(env.STORE_RECEIVER_RECEIPT_SHA256, DIGEST);
    assert.notEqual(env.STORE_RECEIVER_RUN_ID, env.GITHUB_RUN_ID);
    completed = await verifyCompletedCalibrationTransfer({
      manifest: env.STORE_CALIBRATION_TRANSFER_BUNDLE, digest: env.STORE_CALIBRATION_MANIFEST_SHA256,
      runId: env.STORE_RECEIVER_RUN_ID, workflowCommit: env.GITHUB_SHA, signal: AbortSignal.timeout(30000),
    }, read);
    const artifactId = env.STORE_RECEIVER_ARTIFACT_ID;
    const artifact = await read("/actions/artifacts/" + artifactId);
    verifyArtifact(artifact, artifactId, `disposable-store-private-receiver-${completed.approval.runId}-1`, {
      runId: completed.approval.runId, repoId: env.GITHUB_REPOSITORY_ID, prepareSha: env.GITHUB_SHA,
    }, Date.now());
    const files = artifactZip.read(await artifactZip.download(REPOSITORY, artifactId, artifact, env.GH_TOKEN, REPORT_LIMIT));
    assert.deepEqual([...files.keys()], ["store-private-media-receiver.json"]);
    receiverRaw = files.get("store-private-media-receiver.json");
    assert.equal(hash(receiverRaw), env.STORE_RECEIVER_RECEIPT_SHA256);
    const receipt = parse(receiverRaw);
    env = { ...env, STORE_PREPARE_RUN_ID: receipt.prepareRunId, STORE_PREPARE_ATTEMPT: receipt.prepareAttempt,
      STORE_MEDIA_RECEIPT_SHA: receipt.mediaReceiptSha256, STORE_MEDIA_SOURCE: completed.admission.preparation.sourceCommit };
  }
  const context = readContext(env, workflow, mode);
  if (isAdmittedMainCandidate(context.mediaSource)) await verifyAdmittedMainEvidence(admittedMainCandidate(), read);
  const transfer = completed ?? (mode === "calibration-transfer"
    ? readCalibrationTransfer(env.STORE_CALIBRATION_TRANSFER_BUNDLE, context.manifestDigest) : null);
  if (transfer) publicCalibrationCustodyBase64(transfer.custodyReceipt, context.custodyDigest);
  const collectorReview = readCollectorReview(env, transfer, context.calibrationReadback);
  const approval = completed?.approval ?? (context.manifestDigest && await verifyProtectedCalibrationApproval({
    manifest: env.STORE_CALIBRATION_TRANSFER_BUNDLE, digest: context.manifestDigest,
    runId: env.GITHUB_RUN_ID, attempt: env.GITHUB_RUN_ATTEMPT, repoId: context.repoId, workflowCommit: context.workflowSha,
  }, read));
  const runRoute = "/actions/runs/" + context.runId;
  const signedCommits = new Set([context.workflowSha, context.prepareSha, context.mediaSource]);
  const readCommit = async sha => assertVerifiedCommit(await read("/commits/" + sha), sha);
  const [run, jobs, registration, readiness] = await Promise.all([
    read(runRoute),
    read(runRoute + "/attempts/" + context.attempt + "/jobs?per_page=100"),
    read("/actions/artifacts/" + context.registrationId),
    read("/actions/artifacts/" + context.preparationId),
    ...Array.from(signedCommits, readCommit),
  ]);
  verifyRun(run, jobs, context);
  const now = Date.now();
  verifyArtifact(registration, context.registrationId,
    "disposable-store-registration-" + context.runId + "-" + context.attempt, context, now);
  verifyArtifact(readiness, context.preparationId,
    "disposable-store-noiis-preparation-" + context.attempt, context, now);
  const [registrationZip, readinessZip] = await Promise.all([
    artifactZip.download(REPOSITORY, context.registrationId, registration, env.GH_TOKEN, REPORT_LIMIT),
    artifactZip.download(REPOSITORY, context.preparationId, readiness, env.GH_TOKEN, REPORT_LIMIT),
  ]);
  const registered = artifactZip.read(registrationZip);
  const prepared = verifyReceipts(registered, artifactZip.read(readinessZip), context, Date.now());
  if (collectorReview) {
    const { calibration, trials, submission } = collectorReview;
    const collectorPublicKey = env.STORE_COLLECTOR_REVIEW_PUBLIC_KEY;
    const nativePublicKey = env.STORE_NATIVE_REVIEW_PUBLIC_KEY;
    const verifySubmission = transfer || context.calibrationReadback
      ? verifyCalibrationCollectorSubmission : verifyCollectorSubmission;
    const collector = verifySubmission({ ...submission, prepared, publicKey: collectorPublicKey });
    const [artifact, run] = await Promise.all([
      read("/actions/artifacts/" + collector.artifactId),
      read(`/actions/runs/${collector.runId}/attempts/${collector.runAttempt}`),
      readCommit(collector.signingWorkflowCommit),
    ]);
    verifyCollectorArtifact(artifact, run, collector, context.repoId);
    const zip = await artifactZip.download(REPOSITORY, collector.artifactId, artifact, env.GH_TOKEN);
    verifyCollectorArchive(artifactZip.read(zip), collector);
    assert.ok(Date.now() < Date.parse(prepared.expiresAt), "Collector review lease elapsed");
    if (transfer) {
      const binding = { prepared, collector, collectorSubmission: submission, workflowCommit: context.workflowSha };
      const admission = approval ? verifyControlledCalibrationRequest(transfer.admission, binding)
        : verifyStoreCalibrationAdmission({ signed: transfer.admission, publicKey: env.STORE_CALIBRATION_ADMISSION_PUBLIC_KEY,
          otherReviewKeys: [collectorPublicKey, nativePublicKey], ...binding });
      const media = verifyMediaPreflight(transfer.custodyReceipt, {
        receiptSha256: context.custodyDigest, expectedSource: context.mediaSource,
        expectedWorkflow: admission.media.packageWorkflowCommit,
        expectedLauncherWorkflow: admission.media.launcherWorkflowCommit, read: readGitHubMetadata,
      });
      verifyStoreCalibrationMedia(admission, media);
      await Promise.all(Object.values(admission.helpers).map(helper => readCommit(helper.sourceCommit)));
      assert.ok(Date.now() < Date.parse(prepared.expiresAt), "Calibration transfer lease elapsed");
      return { prepared, registration: parse(registered.get("store-noiis-registration.json")),
        ...(continuation && { receiver: verifyCompletedReceiverReceipt(receiverRaw, env.STORE_RECEIVER_RECEIPT_SHA256,
          prepared, approval, context.workflowSha), admission, collector, media }),
        ...(approval ? { calibrationApproval: approval }
          : { calibrationAdmissionSha256: hash(Buffer.from(transfer.admission.receiptBase64, "base64")) }) };
    }
    if (calibration === undefined) return { ...prepared, collectorVerification: "submission" };

    const verifiedCalibration = verifyCollectorCalibration({ envelope: calibration, submission, collector,
      collectorPublicKey, nativePublicKey, workflowCommit: context.workflowSha, expiresAt: prepared.expiresAt });
    if (trials === undefined) return { ...prepared, collectorVerification: "calibration" };

    verifyCollectorTrialReview({ envelope: trials, calibration: verifiedCalibration, prepared,
      collectorSha256: collector.binarySha256, nativePublicKey });
    return { ...prepared, collectorVerification: "trials" };
  }
  return workflow === RECEIVER_WORKFLOW
    ? { prepared, registration: parse(registered.get("store-noiis-registration.json")) }
    : prepared;
}

module.exports = { readContext, assertVerifiedCommit, verifyRun, verifyArtifact, verifyReceipts, verifyInputs,
  verifyCompletedReceiverReceipt };
if (require.main === module) {
  const args = process.argv.slice(2);
  const calibration = args.length === 1 && args[0] === "--calibration-receiver";
  const continuation = args.length === 1 && args[0] === "--calibration-continuation";
  const receiver = calibration || (args.length === 1 && args[0] === "--receiver");
  assert.ok(args.length === 0 || receiver || continuation, "Unexpected Store preparation command");
  verifyInputs(process.env, continuation ? CONTINUATION_WORKFLOW : receiver ? RECEIVER_WORKFLOW : WORKFLOW,
    continuation ? "calibration-continuation" : calibration ? "calibration-transfer" : "standard").then(proof => {
    const { STORE_NATIVE_REVIEW_RECEIPT: receiptBase64, STORE_NATIVE_REVIEW_SIGNATURE: signatureBase64,
      STORE_NATIVE_REVIEW_PUBLIC_KEY: publicKey } = process.env;
    if (!receiver && (receiptBase64 || signatureBase64)) {
      try {
        verifyNativeReview({ receiptBase64, signatureBase64, publicKey, prepared: proof });
        console.log("Verified the custodian-signed post-acceptance and replay evidence summary.");
      } catch {
        console.error("CERTOPS_STORE_NATIVE_EVIDENCE_REJECTED");
        process.exitCode = 1;
        return;
      }
    }
    if (proof.collectorVerification) {
      console.log("Verified the signed collector submission and exact archived bytes for read-only review.");
    }
    if (proof.collectorVerification === "calibration" || proof.collectorVerification === "trials") {
      console.log("Verified signed independent observation-loss calibration for the exact collector and lease.");
    }
    if (proof.collectorVerification === "trials") {
      console.log("Verified the separately retained post-acceptance recovery evidence summary.");
      console.log("Verified the separately retained post-commit replay evidence summary.");
    }
    console.log(receiver || continuation ? JSON.stringify(proof) :
      "Verified the signed workflow inputs and exact protected no-IIS preparation artifacts.");
  }).catch(() => {
    console.error("CERTOPS_STORE_PREPARATION_INPUTS_REJECTED");
    process.exitCode = 1;
  });
}
