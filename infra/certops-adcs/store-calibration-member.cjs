"use strict";

const assert = require("node:assert/strict");
const { X509Certificate, createHash } = require("node:crypto");
const { once } = require("node:events");
const { get } = require("node:http");
const { isIP } = require("node:net");
const path = require("node:path");
const { connect } = require("node:tls");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { readGitHubMetadata, verifyMediaPreflight, verifyStagedMedia, PROTECTED_PACKAGE } =
  require("../../scripts/certops-adcs-store-media-preflight.js");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { verifyCollectorSubmission } = require("./store-collector-review.cjs");
const { verifyStoreCalibrationAdmission, verifyStoreCalibrationControllerBinding,
  verifyStoreCalibrationMedia } = require("./store-calibration-admission.cjs");
const { createStoreCalibrationIssuanceCheck } = require("./store-calibration-issuance-check.cjs");
const { holdStoreCalibrationPrograms } = require("./store-calibration-program-custody.cjs");
const { calibrateProtectedInstalledStoreService } = require("./store-scm-controller.cjs");

const runFile = promisify(execFile);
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

// Called by the reviewed Windows member runner. The member holds the staged
// files while openNative owns the original roles and independently admitted readers.
async function runAdmittedStoreCalibration({ prepared, workflowCommit, admission, collectorSubmission, keys,
  custodyReceipt, mediaPaths, programPaths, helperBuildReceiptPaths, controllerBinding, controllerCertificatePem,
  readOnlyPool, openNative, signal,
  readMediaMetadata = readGitHubMetadata }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  const collector = verifyCollectorSubmission({ ...collectorSubmission, prepared, publicKey: keys.collector });
  const permit = verifyStoreCalibrationAdmission({ signed: admission, publicKey: keys.admission,
    otherReviewKeys: [keys.collector, keys.nativeResults], prepared, collector, collectorSubmission, workflowCommit });
  const { apiOrigin, workspaceId } = verifyStoreCalibrationControllerBinding(permit, controllerBinding);
  const expiresUnixMs = Date.parse(permit.expiresAt);
  const lease = AbortSignal.any([signal, AbortSignal.timeout(Math.max(1, expiresUnixMs - Date.now()))]);
  const binding = normalizeBinding({ archiveSha256: permit.media.archiveSha256,
    collectorSha256: collector.binarySha256, preparationSha256: prepared.preparationDigest,
    observationRunId: permit.observationRunId, captureId: permit.captureId, expiresUnixMs });
  assert.equal(await readMemberVmId(lease), prepared.memberVmId, "Calibration requires the original prepared VM");
  await verifyController(apiOrigin, permit.preparation.controllerTlsCertificateSha256, controllerCertificatePem, lease);
  const media = verifyMediaPreflight(custodyReceipt, {
    receiptSha256: prepared.custodyDigest, expectedSource: prepared.mediaSource,
    expectedWorkflow: permit.media.packageWorkflowCommit, expectedLauncherWorkflow: permit.media.launcherWorkflowCommit,
    read: readMediaMetadata,
  });
  verifyStoreCalibrationMedia(permit, media);
  const staged = verifyStagedMedia(custodyReceipt, { ...mediaPaths, receiptSha256: prepared.custodyDigest });
  assert.equal(staged.packageSha256, binding.archiveSha256);
  assert.equal(staged.launcherSha256, permit.media.launcherSha256);
  const issuance = createStoreCalibrationIssuanceCheck({ workspaceId, readOnlyPool, binding });
  const programs = Object.freeze({
    collector: Object.freeze({ binarySha256: collector.binarySha256,
      publisherLeafSha256: collector.publisherLeafSha256, sourceCommit: collector.sourceCommit }),
    processWitness: Object.freeze(permit.helpers.processWitness),
    scmController: Object.freeze(permit.helpers.scmController),
  });
  assert.equal(typeof openNative, "function", "Original protected native runtime is required before installation");
  await issuance.beforeInstall({ signal: lease });
  await using programCustody = await holdStoreCalibrationPrograms({
    programs, programPaths, helperBuildReceiptPaths, signal: lease,
  });
  const lifetime = AbortSignal.any([lease, programCustody.signal]);
  lifetime.throwIfAborted();
  const runtime = await openNative({ binding, programs, programPaths: programCustody.programPaths,
    lossSource: permit.lossSource, signal: lifetime });
  assert.equal(typeof runtime.release, "function", "Native role lifetimes need an owned release operation");
  await using ownedRuntime = { [Symbol.asyncDispose]: () => runtime.release() };
  lifetime.throwIfAborted();
  assert.deepEqual(runtime.verifiedPrograms, programs, "Native roles must use the admitted programs");
  assert.deepEqual(runtime.programPaths, programCustody.programPaths, "Native roles must use the held staged paths");
  const { launchCollector, launchWitness, launchScmController, interruptOriginalReader } = runtime;
  for (const launch of [launchCollector, launchWitness, launchScmController, interruptOriginalReader]) {
    assert.equal(typeof launch, "function", "Original native launch and loss operations are required");
  }
  const whileHeld = launch => () => {
    lifetime.throwIfAborted();
    programCustody.assertHeld();
    return launch();
  };
  const { selection, relayOptions } = runtime;
  assert.deepEqual(relayOptions.binding, binding);
  assert.ok(relayOptions.signal instanceof AbortSignal && runtime.scmSignal instanceof AbortSignal);
  relayOptions.signal.throwIfAborted();
  runtime.scmSignal.throwIfAborted();
  assert.ok(runtime.processTrace?.signal instanceof AbortSignal);
  runtime.processTrace.signal.throwIfAborted();
  assert.equal(selection.archiveSha256, binding.archiveSha256);
  assert.equal(selection.preparedOrigin, apiOrigin);
  assert.equal(selection.observationRunId, binding.observationRunId);
  assert.deepEqual(Object.keys(relayOptions.readers).sort(), ["ca", "cng", "etw", "security"]);
  for (const reader of Object.values(relayOptions.readers)) {
    assert.ok(reader.signal instanceof AbortSignal && typeof reader.read === "function" && typeof reader.verifyEvidence === "function");
    reader.signal.throwIfAborted();
  }
  await issuance.beforeInstall({ signal: lifetime });
  lifetime.throwIfAborted();
  const artifact = name => path.join(mediaPaths.packageStage, PROTECTED_PACKAGE + name);
  const args = ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "install-store-calibration-agent.ps1"),
    "-Launcher", mediaPaths.launcherPath, "-Archive", artifact(".tgz"), "-Manifest", artifact(".inventory.json.p7"),
    "-Sbom", artifact(".cdx.json"), "-MediaSha256", binding.archiveSha256, "-LauncherSha256", permit.media.launcherSha256,
    "-ManifestSha256", staged.cmsSha256, "-SbomSha256", staged.sbomSha256, "-PublisherLeafSha256", media.publisherLeafSha256,
    "-ApiOrigin", apiOrigin, "-WorkspaceId", workspaceId, "-ObservationRunId", binding.observationRunId,
    "-ExpiresAt", permit.expiresAt];
  // The stock launcher owns its installation transaction. The prepared
  // service stays disabled if the original observation lease is lost.
  await runFile("pwsh.exe", args, { windowsHide: true, maxBuffer: 256 * 1024 });
  lifetime.throwIfAborted();
  const calibration = await calibrateProtectedInstalledStoreService({
    ...runtime, launchCollector: whileHeld(launchCollector), launchWitness: whileHeld(launchWitness),
    launchScmController: whileHeld(launchScmController),
    relayOptions: { ...relayOptions, signal: AbortSignal.any([relayOptions.signal, lifetime]) },
    scmSignal: AbortSignal.any([runtime.scmSignal, lifetime]), lossSource: permit.lossSource,
    verifyIssuanceDisabled: issuance.verifyIssuanceDisabled,
  });
  lifetime.throwIfAborted();
  return { calibration, admissionSha256: sha256(Buffer.from(admission.receiptBase64, "base64")) };
}

module.exports = { runAdmittedStoreCalibration };
