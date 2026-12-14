"use strict";

const { createCngReceiptDiagnostic, isFailurePhase } = require("./store-cng-receipt-diagnostic.cjs");

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { readCalibrationTransfer } = require("./store-calibration-admission.cjs");
const { runAdmittedStoreCalibration } = require("./store-calibration-member.cjs");
const { openStoreCalibrationIssuanceHttpsClient } = require("./store-calibration-issuance-https.cjs");
const { openStoreCalibrationCaWinRmReader } = require("./store-calibration-ca-winrm.cjs");

const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration";
const ETW_FAILURE_STEPS = new Set([
  "role-config", "file-guard", "actor-spawn", "actor-config", "actor-ready", "actor-pipes", "bind-loss",
  "bind-loss-wire", "bind-loss-identity", "bind-loss-pid", "bind-loss-filetime", "bind-loss-image", "bind-loss-sid",
  "bind-loss-broker", "bind-loss-ancestry", "bind-loss-trace", "bind-loss-actor", "bind-loss-timeout", "bind-loss-ack",
  "bind-loss-reader-ended",
  "bind-loss-reader-deadline", "bind-loss-reader-owner-ended", "bind-loss-reader-broker-error",
  "bind-loss-reader-broker-exit", "bind-loss-reader-broker-close", "bind-loss-reader-pipe-error",
  "bind-loss-reader-protocol", "bind-loss-reader-command-write", "bind-loss-reader-ack-write",
  "bind-loss-reader-receipt-flush", "bind-loss-reader-receipt-readback",
  "bind-loss-reader-stderr-ack-pending", "bind-loss-reader-stderr-ack-written",
  "bind-loss-reader-peer-broker", "bind-loss-reader-peer-reader", "bind-loss-reader-peer-input-unavailable",
  "bind-loss-reader-peer-input-wire", "bind-loss-reader-peer-event-signal", "bind-loss-reader-peer-evt-next",
  "bind-loss-reader-peer-evt-next-stale", "bind-loss-reader-peer-evt-next-invalid-position",
  "bind-loss-reader-peer-evt-next-access-denied", "bind-loss-reader-peer-evt-next-invalid-handle",
  "bind-loss-reader-peer-evt-next-invalid-parameter", "bind-loss-reader-peer-evt-next-incomplete-result",
  "bind-loss-reader-peer-event-render", "bind-loss-reader-peer-event-validation", "bind-loss-reader-peer-audit-transition",
  "bind-loss-reader-peer-cursor", "bind-loss-reader-peer-output-wire", "bind-loss-reader-peer-deadline",
  "process-trace-ready", "process-trace-binding",
]);
const AUDIT_FAILURE_STEPS = new Set([
  "role-key", "probe-ready", "role-launch", "reader-ready", "cng-stimulus",
  "marker-stimulus", "startup-evidence", "receipt-flush", "receipt-readback",
  "receipt-flush-no-response", "receipt-flush-http-status", "receipt-flush-response-format",
  "receipt-flush-response-proof", "receipt-flush-write-reply", "receipt-flush-window",
  "startup-child-error", "startup-child-exit", "startup-child-stderr", "startup-child-stderr-before-delivery",
  "startup-child-stderr-delivery-pending", "startup-child-stderr-ack-written",
  "startup-peer-broker", "startup-peer-reader", "startup-peer-input-unavailable", "startup-peer-input-wire",
  "startup-peer-event-signal", "startup-peer-evt-next",
  "startup-peer-evt-next-stale", "startup-peer-evt-next-invalid-position",
  "startup-peer-evt-next-access-denied", "startup-peer-evt-next-invalid-handle",
  "startup-peer-evt-next-invalid-parameter", "startup-peer-evt-next-incomplete-result",
  "startup-peer-event-render", "startup-peer-event-validation",
  "startup-peer-audit-transition", "startup-peer-cursor", "startup-peer-output-wire", "startup-peer-deadline",
  "startup-child-close", "startup-framing",
  "startup-catchup-timeout", "startup-ending-ack", "startup-create", "startup-open", "startup-publication", "startup-cursor",
]);

function readRegular(filename, sizeLimit) {
  const stat = fs.lstatSync(filename);
  assert.ok(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= sizeLimit);
  assert.equal(fs.realpathSync(filename).toLowerCase(), path.resolve(filename).toLowerCase());
  return fs.readFileSync(filename, "utf8");
}

function readPublicMediaMetadata(route) {
  assert.match(route, /^(?:commits\/[a-f0-9]{40}|actions\/artifacts\/[1-9][0-9]{0,15}|actions\/runs\/[1-9][0-9]{0,15}\/attempts\/[1-9][0-9]{0,15}|contents\/\.github\/workflows\/windows-agent-(?:signing|launcher-signing)-pilot\.yml\?ref=[a-f0-9]{40})$/);
  const curl = path.join(process.env.SystemRoot, "System32", "curl.exe");
  return JSON.parse(execFileSync(curl, ["--disable", "--fail", "--silent", "--show-error", "--max-time", "5",
    "--proto", "=https", "--header", "Accept: application/vnd.github+json",
    "https://api.github.com/repos/tokentimerch/tokentimer-core/" + route], {
    timeout: 6000, maxBuffer: 16 * 1024 * 1024, windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
  }));
}

async function main([metadataPath, roleRoot, stage, ...extra], reportPhase, startDiagnostic, registerDiagnosticRetention) {
  assert.equal(extra.length, 0);
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.equal(roleRoot, ROLE_ROOT);
  const runDirectory = path.dirname(metadataPath);
  assert.equal(path.dirname(runDirectory), ROLE_ROOT);
  assert.match(path.basename(runDirectory), /^run-[a-f0-9]{32}$/);
  assert.equal(metadataPath, path.join(runDirectory, "continuation.json"));
  assert.equal(stage, path.join(runDirectory, "media"));
  const metadata = JSON.parse(readRegular(metadataPath, 100000));
  const { approval, workflowCommit, prepared, manifest, collectorPublicKey, nativePublicKey } = metadata;
  const transfer = readCalibrationTransfer(manifest, true);
  const remaining = Date.parse(prepared.expiresAt) - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000);
  const signal = AbortSignal.timeout(remaining);
  reportPhase("controller-tls");
  const role = JSON.parse(readRegular(path.join(ROLE_ROOT, "controller.json"), 16384));
  const controllerCertificatePem = readRegular(path.join(ROLE_ROOT, "controller.pem"), 16384);
  const { controllerBinding, issuancePublicKey } = role;
  reportPhase("media");
  const runtimePath = path.join(__dirname, "store-calibration-runtime.cjs");
  assert.ok(fs.existsSync(runtimePath), "The reviewed native Store runtime is not wired on this commit");
  const { openStoreCalibrationRuntime } = require(runtimePath);
  assert.equal(typeof openStoreCalibrationRuntime, "function");
  reportPhase("controller-tls");
  const readIssuanceEvidence = openStoreCalibrationIssuanceHttpsClient({
    apiOrigin: controllerBinding.apiOrigin, nonce: controllerBinding.nonce, controllerCertificatePem,
    controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
  });
  reportPhase("ca-reader");
  const ca = JSON.parse(readRegular(path.join(ROLE_ROOT, "ca-channel.json"), 32768));
  assert.match(metadata.caVmId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.equal(ca.caVmId, metadata.caVmId, "CA channel does not point to the original registered lab CA");
  const result = await runAdmittedStoreCalibration({
    prepared, workflowCommit, controlledApproval: { manifest, digest: approval.manifestSha256, runId: approval.runId },
    collectorSubmission: transfer.collectorSubmission, custodyReceipt: transfer.custodyReceipt,
    keys: { collector: collectorPublicKey, nativeResults: nativePublicKey },
    mediaPaths: { packageStage: stage, packageReceiptPath: path.join(stage, "package-receipt.json"),
      launcherReceiptPath: path.join(stage, "launcher-receipt.json"), launcherPath: path.join(stage, "tokentimer-agent-launcher.exe") },
    programPaths: { collector: path.join(stage, "store-collector.exe"), processWitness: path.join(stage, "store-process-witness.exe"),
      scmController: path.join(stage, "store-scm-controller.exe") },
    helperBuildReceiptPaths: { processWitness: path.join(stage, "store-process-witness-build.json"),
      scmController: path.join(stage, "store-scm-controller-build.json") },
    controllerBinding, controllerCertificatePem, readIssuanceEvidence, issuancePublicKey, readMediaMetadata: readPublicMediaMetadata,
    reportPhase,
    async openNative(options) {
      const diagnostic = startDiagnostic(options.binding.observationRunId);
      reportPhase("ca-reader");
      const caReader = await openStoreCalibrationCaWinRmReader({
        ...ca.reader, caVmId: metadata.caVmId, caEntrySha256: ca.entrySha256,
        binding: options.binding, signal: options.signal,
      });
      let runtime;
      try {
        runtime = await openStoreCalibrationRuntime({ ...options, roleRoot, controllerBinding, controllerCertificatePem, caReader,
          memberVmId: prepared.memberVmId, packageStage: stage, sourceCommit: options.mediaSourceCommit ?? prepared.mediaSource,
          diagnostic, registerDiagnosticRetention, reportPhase });
        assert.equal(typeof runtime.release, "function");
        return {
          ...runtime, caReader,
          async release() {
            const results = await Promise.allSettled([Promise.resolve().then(() => runtime.release()), caReader.release()]);
            const failures = results.filter(result => result.status === "rejected").map(result => result.reason);
            if (failures.length) throw new AggregateError(failures, "Original calibration roles did not release");
          },
        };
      } catch (error) {
        const releases = [caReader.release()];
        if (typeof runtime?.release === "function") releases.push(Promise.resolve().then(() => runtime.release()));
        const failures = (await Promise.allSettled(releases))
          .filter(result => result.status === "rejected").map(result => result.reason);
        if (failures.length) throw new AggregateError([error, ...failures], "Original calibration startup did not release");
        throw error;
      }
    }, signal,
  });
  reportPhase("github-receiver");
  assert.deepEqual(result.calibrationApproval, approval);
  reportPhase("drainage");
  assert.equal(result.calibration.scope, "store-service-loss-drainage");
  const { evidenceSha256, receiptId: evidenceReceiptId, nativeReceiptRefs, nativeObservationReadback } = result.calibration;
  assert.ok(nativeReceiptRefs?.lossSignal && nativeReceiptRefs.runtime, "Original native receipt references required");
  assert.ok(nativeObservationReadback, "Original native observation readback required");
  return { evidenceSha256, evidenceReceiptId, nativeReceiptRefs, nativeObservationReadback };
}

const INSTALLATION_FAILURE_STEPS = new Set(["guard-held", "scm-before", "invoke", "prepared", "publication"]);
const INSTALLATION_ROLLBACK_FAILURE_STEPS = new Set(["drain", "read-after"]);

function run(args) {
  let failurePhase = "pre-admission";
  let failureDetail = "";
  let rollbackFailureDetail = "";
  let diagnostic;
  let retainDiagnostic;
  return main(args, (phase, source, step) => {
    if (!isFailurePhase(phase)) return;
    if (phase === "installation" && source === "rollback") {
      if (failurePhase === phase && failureDetail && INSTALLATION_ROLLBACK_FAILURE_STEPS.has(step)) {
        rollbackFailureDetail = `:${step}`;
      }
      return;
    }
    failurePhase = phase;
    rollbackFailureDetail = "";
    failureDetail = phase === "audit-readers" && (source === "cng" || source === "security") &&
      AUDIT_FAILURE_STEPS.has(step) ? `:${source}:${step}` : "";
    if (phase === "etw" && source === null && ETW_FAILURE_STEPS.has(step)) failureDetail = `:${step}`;
    if (phase === "installation" && source === null && INSTALLATION_FAILURE_STEPS.has(step)) failureDetail = `:${step}`;
  }, runId => diagnostic ??= createCngReceiptDiagnostic("member", runId), retain => { retainDiagnostic = retain; })
    .then(proof => process.stdout.write(JSON.stringify(proof) + "\n")).catch(async () => {
      if (diagnostic && retainDiagnostic) {
        try { await retainDiagnostic({ ...diagnostic.snapshot(), phase: failurePhase }); }
        catch { /* A diagnostic must not replace the original failure. */ }
      }
      process.stdout.write(`CERTOPS_STORE_MEMBER_EXECUTION_FAILED=${failurePhase}${failureDetail}${rollbackFailureDetail}\n`);
      process.exitCode = 1;
    });
}

if (require.main === module) void run(process.argv.slice(2));
