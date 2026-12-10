"use strict";

const assert = require("node:assert/strict");
const { X509Certificate, createHash } = require("node:crypto");
const { once } = require("node:events");
const { get } = require("node:http");
const { isIP } = require("node:net");
const path = require("node:path");
const { connect } = require("node:tls");
const { readGitHubMetadata, verifyMediaPreflight, verifyStagedMedia, PROTECTED_PACKAGE } =
  require("../../scripts/certops-adcs-store-media-preflight.js");
const { beforeAbort, normalizeBinding, prepareStoreCollectorCheckpointRelay } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { verifyCalibrationCollectorSubmission } = require("./store-collector-review.cjs");
const { verifyStoreCalibrationAdmission, verifyStoreCalibrationControllerBinding,
  verifyStoreCalibrationMedia, verifyCompletedCalibrationTransfer, verifyControlledCalibrationRequest } =
  require("./store-calibration-admission.cjs");
const { createStoreCalibrationIssuanceCheck } = require("./store-calibration-issuance-check.cjs");
const { openStoreCalibrationCaReader } = require("./store-ca-audit-cut-process.cjs");
const { holdStoreCalibrationPrograms } = require("./store-calibration-program-custody.cjs");
const { calibrateProtectedInstalledStoreService } = require("./store-scm-controller.cjs");
const { bindOriginalStoreReadback } = require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");

const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function readMemberVmId(signal) {
  return new Promise((resolve, reject) => {
    const request = get({
      host: "169.254.169.254", path: "/metadata/instance/compute/vmId?api-version=2021-02-01&format=text",
      headers: { Metadata: "true" }, agent: false, signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
    }, response => {
      if (response.statusCode !== 200) {
        response.resume();
        reject(new Error("Original calibration member metadata unavailable"));
        return;
      }
      let value = "";
      response.setEncoding("ascii");
      response.on("data", data => {
        value += data;
        if (value.length > 40) request.destroy(new Error("Calibration member metadata exceeds its bound"));
      });
      response.on("error", reject);
      response.on("end", () => resolve(value.trim().toLowerCase()));
    });
    request.on("error", reject);
  });
}

async function verifyController(apiOrigin, expected, certificatePem, signal) {
  assert.equal(sha256(new X509Certificate(certificatePem).raw), expected, "Wrong calibration controller certificate");
  const { hostname, port } = new URL(apiOrigin);
  const socket = connect({ host: hostname, port: port || 443, ca: certificatePem,
    ...(isIP(hostname) ? {} : { servername: hostname }), rejectUnauthorized: true });
  try {
    await once(socket, "secureConnect", { signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]) });
    assert.equal(sha256(socket.getPeerCertificate().raw), expected, "Original private calibration controller changed");
  } finally {
    socket.destroy();
  }
}

// The protected supervisor owns the transaction and verifies rollback before
// returning on expiry or cancellation. A transport timeout cannot kill or
// silently abandon the original installer.
async function prepareStoreCalibrationInstallation(supervisor, { command, args, binding, signal }) {
  assert.equal(typeof supervisor?.prepareWithinLease, "function", "An admitted bounded installation supervisor is required");
  assert.equal(typeof supervisor.cancelAndVerifyRollback, "function", "A verified installation rollback path is required");
  signal.throwIfAborted();
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0, "The installation lease elapsed");
  const leaseSignal = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
  const request = Object.freeze({ command, args: Object.freeze([...args]), binding });
  try {
    await beforeAbort(leaseSignal, () => supervisor.prepareWithinLease(request, { signal: leaseSignal }));
    leaseSignal.throwIfAborted();
    assert.ok(Date.now() < binding.expiresUnixMs, "The installation lease elapsed");
  } catch {
    try {
      await supervisor.cancelAndVerifyRollback(request);
    } catch {
      throw new Error("Protected installation failed and original member rollback could not be verified");
    }
    throw new Error("The protected Store preparation failed and the supervisor verified rollback");
  }
}

// Validate native inputs before the first installer action. During preparation
// a source exit cancels the original installer through its rollback supervisor.
async function prepareStoreCalibrationWithOriginalSources(runtime, { command, args, binding, signal, reportPhase = () => {} }) {
  reportPhase("checkpoint-relay");
  const { selection, relayOptions, scmSignal, processTrace, retention, installationSupervisor } = runtime;
  assert.ok(signal instanceof AbortSignal && scmSignal instanceof AbortSignal && processTrace?.signal instanceof AbortSignal,
    "Original calibration, SCM and process trace lifetimes required");
  assert.deepEqual(relayOptions.binding, binding);
  assert.ok(relayOptions.custody?.signal instanceof AbortSignal, "Original off-host cut custody lifetime required");
  assert.equal(typeof processTrace.readFinalCut, "function", "Original native final process cut required");
  assert.equal(typeof retention?.writeAndFlush, "function", "Original off-host drainage retention required");
  assert.equal(typeof retention.readBack, "function", "Original off-host drainage readback required");
  const { relay } = prepareStoreCollectorCheckpointRelay({ selection, relayOptions });
  const active = AbortSignal.any([signal, relay.signal, scmSignal, processTrace.signal]);
  reportPhase("etw", null, "process-trace-ready");
  const trace = await beforeAbort(active, () => processTrace.ready);
  reportPhase("etw", null, "process-trace-binding");
  const { key } = bindOriginalStoreReadback({ trace, observationRunId: binding.observationRunId, publicKey: retention.publicKey });
  for (const pem of [relayOptions.reviewerPublicKey, ...Object.values(relayOptions.readers).map(reader => reader.key)]) {
    assert.ok(!key.equals(readReviewKey(pem)), "Drainage readback uses a separate custody authority");
  }
  reportPhase("installation");
  await prepareStoreCalibrationInstallation(installationSupervisor, { command, args, binding, signal: active });
}

// The member holds staged media and helpers. The reviewed native runtime
// provides the original roles, independently admitted readers and installer supervisor.
async function runAdmittedStoreCalibration({ prepared, workflowCommit, admission, controlledApproval, collectorSubmission, keys,
  custodyReceipt, mediaPaths, programPaths, helperBuildReceiptPaths, controllerBinding, controllerCertificatePem,
  readIssuanceEvidence, issuancePublicKey, openNative, signal,
  readMediaMetadata = readGitHubMetadata, reportPhase = () => {} }) {
  reportPhase("pre-admission");
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  const collector = verifyCalibrationCollectorSubmission({ ...collectorSubmission, prepared, publicKey: keys.collector });
  assert.ok(Boolean(admission) !== Boolean(controlledApproval), "Choose exactly one calibration admission path");
  if (controlledApproval) reportPhase("github-receiver");
  const transfer = controlledApproval && await verifyCompletedCalibrationTransfer({
    ...controlledApproval, workflowCommit, signal,
  });
  if (transfer) {
    assert.deepEqual(transfer.collectorSubmission, collectorSubmission, "Collector submission differs from the approved bundle");
    assert.ok(transfer.custodyReceipt.equals(Buffer.from(custodyReceipt)), "Media receipt differs from the approved bundle");
  }
  reportPhase("pre-admission");
  const requestBinding = { prepared, collector, collectorSubmission, workflowCommit };
  const permit = transfer ? verifyControlledCalibrationRequest(transfer.admission, requestBinding)
    : verifyStoreCalibrationAdmission({ signed: admission, publicKey: keys.admission,
      otherReviewKeys: [keys.collector, keys.nativeResults], ...requestBinding });
  const controller = verifyStoreCalibrationControllerBinding(permit, controllerBinding);
  const { apiOrigin, workspaceId } = controller;
  const expiresUnixMs = Date.parse(permit.expiresAt);
  const lease = AbortSignal.any([signal, AbortSignal.timeout(Math.max(1, expiresUnixMs - Date.now()))]);
  const binding = normalizeBinding({ archiveSha256: permit.media.archiveSha256,
    collectorSha256: collector.binarySha256, preparationSha256: prepared.preparationDigest,
    observationRunId: permit.observationRunId, captureId: permit.captureId, expiresUnixMs });
  assert.equal(await readMemberVmId(lease), prepared.memberVmId, "Calibration requires the original prepared VM");
  reportPhase("controller-tls");
  await verifyController(apiOrigin, permit.preparation.controllerTlsCertificateSha256, controllerCertificatePem, lease);
  reportPhase("media");
  const media = verifyMediaPreflight(custodyReceipt, {
    receiptSha256: prepared.custodyDigest, expectedSource: prepared.mediaSource,
    expectedWorkflow: permit.media.packageWorkflowCommit, expectedLauncherWorkflow: permit.media.launcherWorkflowCommit,
    read: readMediaMetadata,
  });
  verifyStoreCalibrationMedia(permit, media);
  const staged = verifyStagedMedia(custodyReceipt, { ...mediaPaths, receiptSha256: prepared.custodyDigest,
    requireCalibrationPublication: Boolean(transfer) });
  assert.equal(staged.packageSha256, binding.archiveSha256);
  assert.equal(staged.launcherSha256, permit.media.launcherSha256);
  reportPhase("issuance");
  const issuanceAuthority = readReviewKey(issuancePublicKey);
  const evidenceKeys = transfer ? [keys.collector, keys.nativeResults] : [keys.admission, keys.collector, keys.nativeResults];
  assert.ok(evidenceKeys.every(key => !issuanceAuthority.equals(readReviewKey(key))),
    "The controller issuance proof requires a separate signing role");
  const issuance = createStoreCalibrationIssuanceCheck({ workspaceId, binding,
    databaseSha256: controller.databaseSha256, issuanceSignerSpkiSha256: controller.issuanceSignerSpkiSha256,
    issuancePublicKey, readEvidence: readIssuanceEvidence });
  const programs = Object.freeze({
    collector: Object.freeze({ binarySha256: collector.binarySha256,
      publisherLeafSha256: collector.publisherLeafSha256, sourceCommit: collector.sourceCommit }),
    processWitness: Object.freeze(permit.helpers.processWitness),
    scmController: Object.freeze(permit.helpers.scmController),
  });
  assert.equal(typeof openNative, "function", "Original protected native runtime is required before installation");
  await issuance.beforeInstall({ signal: lease });
  reportPhase("media");
  await using programCustody = await holdStoreCalibrationPrograms({
    programs, programPaths, helperBuildReceiptPaths, signal: lease,
  });
  const lifetime = AbortSignal.any([lease, programCustody.signal]);
  lifetime.throwIfAborted();
  const runtime = await openNative({ binding, programs, programPaths: programCustody.programPaths,
    verifiedMedia: staged, mediaSourceCommit: media.sourceCommit, assertProgramsHeld: programCustody.assertHeld,
    lossSource: permit.lossSource, signal: lifetime });
  reportPhase("installation");
  assert.equal(typeof runtime.release, "function", "Native role lifetimes need an owned release operation");
  await using ownedRuntime = { [Symbol.asyncDispose]: () => runtime.release() };
  lifetime.throwIfAborted();
  assert.deepEqual(runtime.verifiedPrograms, programs, "Native roles must use the admitted programs");
  assert.deepEqual(runtime.programPaths, programCustody.programPaths, "Native roles must use the held staged paths");
  const { installationPort } = runtime;
  assert.equal(typeof installationPort?.readPublishedTree, "function", "Original native installation publication is required");
  assert.equal(typeof installationPort.cleanupPublished, "function", "Verified original installed tree cleanup is required");
  assert.equal(runtime.installationSupervisor, installationPort.installationSupervisor);
  const { launchCollector, launchWitness, launchScmController, interruptOriginalReader } = runtime;
  for (const launch of [launchCollector, launchWitness, launchScmController, interruptOriginalReader]) {
    assert.equal(typeof launch, "function", "Original native launch and loss operations are required");
  }
  const whileHeld = launch => () => {
    lifetime.throwIfAborted();
    programCustody.assertHeld();
    return launch();
  };
  const { selection } = runtime;
  let { relayOptions } = runtime;
  assert.deepEqual(relayOptions.binding, binding);
  assert.equal(selection.preparedOrigin, apiOrigin);
  if (transfer) assert.ok(Boolean(runtime.caReader) !== Boolean(runtime.caAudit), "One original CA observation source is required");
  const localCaReader = transfer && runtime.caAudit && openStoreCalibrationCaReader({ ...runtime.caAudit, binding, signal: lifetime });
  using ownedCaReader = localCaReader ? { [Symbol.dispose]: localCaReader.close } : undefined;
  const caReader = transfer && (runtime.caReader ?? localCaReader);
  if (caReader) {
    reportPhase("ca-reader");
    await beforeAbort(lifetime, () => caReader.ready);
    relayOptions = { ...relayOptions, readers: { ...relayOptions.readers, ca: caReader } };
  }
  reportPhase("issuance");
  await issuance.beforeInstall({ signal: lifetime });
  lifetime.throwIfAborted();
  reportPhase("installation");
  const artifact = name => path.join(mediaPaths.packageStage, (staged.archiveStem ?? PROTECTED_PACKAGE) + name);
  const args = ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "install-store-calibration-agent.ps1"),
    "-Launcher", mediaPaths.launcherPath, "-Archive", artifact(".tgz"), "-Manifest", artifact(".inventory.json.p7"),
    "-Sbom", artifact(".cdx.json"), "-MediaSha256", binding.archiveSha256, "-LauncherSha256", permit.media.launcherSha256,
    "-ManifestSha256", staged.cmsSha256, "-SbomSha256", staged.sbomSha256, "-PublisherLeafSha256", media.publisherLeafSha256,
    "-ApiOrigin", apiOrigin, "-WorkspaceId", workspaceId, "-ObservationRunId", binding.observationRunId,
    "-ExpiresAt", permit.expiresAt];
  await prepareStoreCalibrationWithOriginalSources({ ...runtime, relayOptions },
    { command: "pwsh.exe", args, binding, signal: lifetime, reportPhase });
  lifetime.throwIfAborted();
  const published = installationPort.readPublishedTree();
  let calibration;
  reportPhase("drainage");
  try {
    calibration = await calibrateProtectedInstalledStoreService({
      ...runtime, launchCollector: whileHeld(launchCollector), launchWitness: whileHeld(launchWitness),
      launchScmController: whileHeld(launchScmController),
      installedApp: path.join(published.activePath, "app"), expectedServiceCommand: published.serviceCommand,
      relayOptions: { ...relayOptions, signal: AbortSignal.any([relayOptions.signal, lifetime]) },
      scmSignal: AbortSignal.any([runtime.scmSignal, lifetime]), lossSource: permit.lossSource,
      verifyIssuanceDisabled: issuance.verifyIssuanceDisabled,
    });
  } catch (failure) {
    if (failure.originalStoreRegistrationRemoved === true) {
      try { await installationPort.cleanupPublished({ signal: lifetime }); }
      catch (cleanup) { throw new AggregateError([failure, cleanup], "Failed calibration did not restore the original Store tree"); }
    }
    throw failure;
  }
  // The successful calibration has already reopened retained drainage and
  // the original SCM actor has retired its stopped service.
  reportPhase("cleanup");
  await installationPort.cleanupPublished({ signal: lifetime });
  lifetime.throwIfAborted();
  return transfer ? { calibration, calibrationApproval: transfer.approval }
    : { calibration, admissionSha256: sha256(Buffer.from(admission.receiptBase64, "base64")) };
}

module.exports = { readMemberVmId, prepareStoreCalibrationInstallation, prepareStoreCalibrationWithOriginalSources, runAdmittedStoreCalibration };
