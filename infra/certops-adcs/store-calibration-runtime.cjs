"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, createPublicKey, sign, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { normalizeBinding, beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { openStoreCalibrationLaunchers } = require("./store-calibration-launchers.cjs");
const { openStoreCalibrationInstallationPort } = require("./store-calibration-installation-port.cjs");
const { openStoreCalibrationCngProbe } = require("./store-calibration-cng-probe.cjs");
const { openStoreCalibrationAuditSource } = require("./store-calibration-audit-runtime.cjs");
const { openStoreCalibrationEtwActor } = require("./store-calibration-etw-actor.cjs");
const { openStoreCutCustodyHttpsClient } = require("./store-cut-custody-https.cjs");
const { createStoreCollectorRuntime } = require("./store-calibration-collector-runtime.cjs");

const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration";
const SOURCES = ["ca", "cng", "etw", "security"];
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = key => hash(key.export({ format: "der", type: "spki" }));
const EPOCH_TICKS = 116444736000000000n;

function readRoleFile(root, name, limit) {
  const file = path.join(root, name);
  const stat = fs.lstatSync(file);
  assert.ok(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= limit);
  assert.equal(fs.realpathSync(file).toLowerCase(), file.toLowerCase());
  const bytes = fs.readFileSync(file);
  assert.ok(bytes.length === stat.size);
  return bytes;
}

function roleSigner(root, filename, publicKey) {
  const material = readRoleFile(root, filename, 4096);
  try {
    const key = createPrivateKey(material);
    assert.equal(key.asymmetricKeyType, "ed25519");
    assert.ok(createPublicKey(key).equals(readReviewKey(publicKey)), "Original Store role signer differs from its reviewed public key");
    return key;
  } finally { material.fill(0); }
}

function createSelection(role, binding, verifiedPrograms, readers, packageStage, sourceCommit, verifiedMedia, origin) {
  const { version, publisherPin, runtimePublisherPin, installerSha256 } = role.media;
  assert.match(sourceCommit, /^[a-f0-9]{40}$/);
  assert.equal(version, verifiedMedia.packageVersion);
  assert.match(verifiedMedia.archiveStem, /^tokentimer-agent-0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?-windows-amd64(?:-qualification-adcs-proof-only)?$/);
  for (const value of [publisherPin, runtimePublisherPin, installerSha256]) assert.match(value, SHA);
  const item = suffix => path.join(packageStage, verifiedMedia.archiveStem + suffix);
  return Object.freeze({
    archive: item(".tgz"), archiveSha256: binding.archiveSha256, cms: item(".inventory.json.p7"), sbom: item(".cdx.json"),
    sourceCommit, version, publisherPin, runtimePublisherPin, installerSha256,
    preparedOrigin: origin, observationRunId: binding.observationRunId,
    collector: {
      binding,
      sourceBaselines: Object.fromEntries(SOURCES.map(source => [source, readers[source].baselineSha256])),
      reviewerPublicKey: role.reviewerPublicKey, reviewerSpkiSha256: spki(readReviewKey(role.reviewerPublicKey)),
      publisherLeafSha256: verifiedPrograms.collector.publisherLeafSha256,
    },
  });
}

async function openStoreCalibrationRuntime({ binding, programs: verifiedPrograms, programPaths, verifiedMedia, assertProgramsHeld,
  lossSource, signal, roleRoot, controllerBinding, controllerCertificatePem, memberVmId, packageStage, sourceCommit, caReader,
  custodyPort = 3444, diagnostic, registerDiagnosticRetention = () => {}, reportPhase = () => {} }) {
  reportPhase("media");
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.equal(roleRoot, ROLE_ROOT);
  binding = normalizeBinding(binding);
  signal.throwIfAborted();
  assert.ok(Number.isInteger(custodyPort) && custodyPort >= 1024 && custodyPort <= 65535);
  assert.ok(lossSource === "cng" || lossSource === "security");
  assert.match(controllerBinding.nativeRoleSha256, SHA);
  const raw = readRoleFile(packageStage, "native-role.json", 65536);
  assert.equal(hash(raw), controllerBinding.nativeRoleSha256, "Original Store role configuration differs from the approved manifest");
  const role = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  assert.equal(role.schema, "certops-adcs-store-native-role-v1");
  assert.deepEqual(role.binding, binding);
  assert.equal(role.memberVmId, memberVmId);
  assert.equal(role.lossSource, lossSource);
  assert.deepEqual(Object.keys(role.readerPublicKeys).sort(), SOURCES);
  assert.ok(readReviewKey(role.readerPublicKeys.ca).equals(readReviewKey(caReader.key)));
  assert.ok(new Set([role.reviewerPublicKey, role.custody.publicKey, role.etw.nativePublicKey,
    ...Object.values(role.readerPublicKeys)].map(pem => spki(readReviewKey(pem)))).size === 7,
  "Original Windows sources, reviewer and custody require distinct signing keys");
  for (const scope of ["cng", "security"]) {
    assert.match(role.audit[scope].protectedBinding.nonce, ID);
    assert.match(role.audit[scope].calibrationSha256, SHA);
    assert.equal(role.audit[scope].protectedBinding.computer, role.etw.computer.toLowerCase());
  }
  assert.notEqual(role.audit.cng.protectedBinding.nonce, role.audit.security.protectedBinding.nonce);
  assert.match(role.auditProgram.sha256, SHA);
  assert.match(role.auditProgram.publisherLeafSha256, SHA);

  const own = new AbortController();
  const memberLifetime = AbortSignal.any([signal, own.signal]);
  const resources = [];
  const launchers = openStoreCalibrationLaunchers({ binding, programPaths, assertProgramsHeld, signal: memberLifetime });
  const installationPort = openStoreCalibrationInstallationPort({
    binding, launchInstallation: launchers.launchInstallation, signal: memberLifetime,
    reportStep: (step, source = null) => reportPhase("installation", source, step),
  });
  let closing, selectedReaderDiagnostic, readerEndedDuringBind = false;
  const reportEtwStep = step => {
    if (step === "bind-loss-reader-ended") readerEndedDuringBind = true;
    reportPhase("etw", null, step);
  };
  function release() {
    return closing ??= (async () => {
      const failures = [];
      try { await installationPort.release(); }
      catch (error) { failures.push(error); }
      for (const cleanup of resources.reverse()) {
        try { await cleanup(); }
        catch (error) { failures.push(error); }
      }
      own.abort();
      try { await launchers.release(); }
      catch (error) { failures.push(error); }
      if (failures.length) throw new AggregateError(failures, "Original Store runtime cleanup is unproven");
    })();
  }

  try {
    reportPhase("controller-tls");
    const runtimeReviewer = roleSigner(roleRoot, "reviewer-ed25519.pem", role.reviewerPublicKey);
    const custodyOrigin = new URL(controllerBinding.apiOrigin);
    custodyOrigin.port = String(custodyPort);
    const cert = readRoleFile(roleRoot, "custody-relay.pem", 16384);
    assert.equal(hash(new X509Certificate(cert).raw), role.custody.relayLeafSha256);
    assert.equal(hash(new X509Certificate(controllerCertificatePem).raw), role.custody.serverLeafSha256);
    const custodyOptions = { binding, origin: custodyOrigin.origin,
      tlsIdentity: { ca: controllerCertificatePem, cert, key: readRoleFile(roleRoot, "custody-relay-key.pem", 16384) },
      approvedCustodyLeafSha256: role.custody.serverLeafSha256, publicKey: role.custody.publicKey,
      approvedSignerSha256: role.custody.signerSpkiSha256, reviewerPublicKey: role.reviewerPublicKey,
      readerPublicKeys: SOURCES.map(source => role.readerPublicKeys[source]), calibration: true };
    const custody = openStoreCutCustodyHttpsClient({ ...custodyOptions, signal: memberLifetime, diagnostic });
    resources.push(custody.close);
    const namedStorePhaseRetention = Object.freeze({ native: custody.native,
      storeId: role.custody.signerSpkiSha256, signal: memberLifetime });
    registerDiagnosticRetention(async snapshot => {
      // The original runtime is already released when its caller reports failure.
      const deadline = AbortSignal.timeout(1500);
      const reporter = openStoreCutCustodyHttpsClient({ ...custodyOptions, signal: deadline });
      try { await reporter.retainCngFailure(snapshot, deadline); }
      finally { reporter.close(); }
    });

    reportPhase("audit-readers");
    const audit = {};
    for (const source of ["cng", "security"]) {
      const reportStep = step => reportPhase("audit-readers", source, step);
      const config = role.audit[source];
      reportStep("role-key");
      const signer = roleSigner(roleRoot, source + "-ed25519.pem", role.readerPublicKeys[source]);
      reportStep("probe-ready");
      const probe = await openStoreCalibrationCngProbe({ binding, startupNonce: config.protectedBinding.nonce,
        signal: memberLifetime, launchCngProbe: () => launchers.launchCngProbe(source) });
      resources.push(probe.release);
      audit[source] = await openStoreCalibrationAuditSource({ source, config, roleRoot, mediaStage: packageStage,
        roleSha256: controllerBinding.nativeRoleSha256,
        binding, program: { certreqImage: path.win32.join(process.env.SystemRoot, "System32", "certreq.exe") }, probe,
        store: custody.audit[source], approvedStoreKeySha256: role.custody.signerSpkiSha256, reviewerPublicKey: role.reviewerPublicKey,
        readerPublicKey: role.readerPublicKeys[source], signCut: bytes => sign(null, bytes, signer), signal: memberLifetime,
        trace: source === "cng" && diagnostic ? ({ event, deliverySha256, sequence, recordId, step }) => {
          const phase = ({
            "delivery-validated": "delivery-validated", "delivery-flushed": "write-verified",
            "readback-verified": "reopen-verified", "ack-written": "ack-pipe-written",
            "reader-next-delivery": "reader-next-delivery", "reader-startup-reply": "reader-startup-reply",
            "delivery-failed": step === "receipt-readback" ? "readback-failed" : "flush-failed",
          })[event];
          if (phase) diagnostic.track("write", deliverySha256, sequence, recordId)?.(phase);
        } : undefined,
        reportStep });
      resources.push(audit[source].release);
    }

    reportEtwStep("role-config");
    const etw = role.etw;
    assert.match(etw.lifetimeId, ID);
    assert.match(etw.controllerIdentitySha256, SHA);
    assert.match(etw.launchIntentSha256, SHA);
    assert.match(etw.serviceImageSha256, SHA);
    const cutSigner = roleSigner(roleRoot, "etw-cut-ed25519.pem", role.readerPublicKeys.etw);
    const nativeSigner = roleSigner(roleRoot, "etw-native-ed25519.pem", etw.nativePublicKey);
    const seed = Buffer.from(nativeSigner.export({ format: "jwk" }).d, "base64url");
    const images = Object.fromEntries(Object.keys(etw.images).sort().map(name => [name, etw.images[name]]));
    const armedFiletime = (BigInt(Date.now()) * 10000n + EPOCH_TICKS).toString();
    const finalStartupFiletime = (BigInt(binding.expiresUnixMs) * 10000n + EPOCH_TICKS).toString();
    const etwActor = await openStoreCalibrationEtwActor({
      config: { binding, etwBinding: { VMID: memberVmId, RunID: binding.observationRunId, CaptureID: binding.captureId,
        LifetimeID: etw.lifetimeId, CandidateSHA256: binding.archiveSha256, ControllerIdentitySHA256: etw.controllerIdentitySha256 },
      computer: etw.computer, images,
      serviceImage: etw.serviceImage, expectedEtwImage: etw.expectedEtwImage,
      launchIntentSha256: etw.launchIntentSha256, armedFiletime, finalStartupFiletime, etwSpkiSha256: spki(readReviewKey(etw.nativePublicKey)),
      startupStoreId: role.custody.signerSpkiSha256, recordStoreId: role.custody.signerSpkiSha256, lossSource,
      lossLifetimeId: audit[lossSource].reader.lifetimeId, lossReaderImage: path.join(packageStage, "security-observer-reader.exe"),
      lossReaderSid: role.audit[lossSource].roleSid },
      program: { path: path.join(packageStage, "protected-etw-store-reader.exe"), sha256: etw.program.sha256,
        publisherLeafSha256: etw.program.publisherLeafSha256, maximumBytes: 64 * 1024 * 1024 },
      signerSeed: seed, nativePublicKey: etw.nativePublicKey, readerPublicKey: role.readerPublicKeys.etw,
      reviewerPublicKey: role.reviewerPublicKey, signCut: bytes => sign(null, bytes, cutSigner),
      approvedImageSha256: etw.serviceImageSha256, store: custody.native, signal: memberLifetime, reportStep: reportEtwStep,
    });
    resources.push(etwActor.release);
    reportPhase("ca-reader");
    await beforeAbort(memberLifetime, () => caReader.ready);
    const selectedReader = audit[lossSource];
    selectedReaderDiagnostic = selectedReader.bindFailureDiagnostic;
    reportEtwStep("process-trace-ready");
    await beforeAbort(memberLifetime, () => etwActor.processTrace.ready);
    reportEtwStep("bind-loss");
    await etwActor.bindLossReader(selectedReader.identity, {
      signal: AbortSignal.any([memberLifetime, AbortSignal.timeout(8000)]), readerSignal: selectedReader.reader.signal,
    });
    const readers = Object.freeze({ ca: caReader, cng: audit.cng.reader, etw: etwActor.reader, security: audit.security.reader });
    reportPhase("controller-tls");
    await custody.armReaders(readers, { signal: memberLifetime });
    return Object.freeze({
      verifiedPrograms, programPaths, caReader, installationPort, installationSupervisor: installationPort.installationSupervisor,
      selection: createSelection(role, binding, verifiedPrograms, readers, packageStage, sourceCommit, verifiedMedia, controllerBinding.apiOrigin),
      relayOptions: { binding, readers, custody, reviewerPublicKey: role.reviewerPublicKey,
        signCheckpoint: bytes => sign(null, bytes, runtimeReviewer), signal: memberLifetime },
      launchCollector: launchers.launchCollector, launchWitness: launchers.launchWitness,
      launchScmController: launchers.launchScmController, scmSignal: memberLifetime,
      processTrace: etwActor.processTrace, retention: custody.retention, namedStorePhaseRetention,
      collectorRuntime: createStoreCollectorRuntime({ binding, image: programPaths.collector,
        collectorSha256: verifiedPrograms.collector.binarySha256, publisherLeafSha256: verifiedPrograms.collector.publisherLeafSha256,
        assertProgramsHeld, store: namedStorePhaseRetention.native }),
      interruptOriginalReader: command => etwActor.interruptOriginalReader(command, audit[lossSource].interrupt),
      release,
    });
  } catch (error) {
    try { await release(); }
    catch (releaseError) { throw new AggregateError([error, releaseError], "Original Store runtime setup and cleanup failed"); }
    finally {
      if (readerEndedDuringBind) {
        const step = selectedReaderDiagnostic?.();
        if (step) reportEtwStep("bind-loss-reader-" + step);
      }
    }
    throw error;
  }
}

module.exports = { openStoreCalibrationRuntime };
