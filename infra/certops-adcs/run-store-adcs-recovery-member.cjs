"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path").win32;
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { validateStoreControlledCaCampaign } = require("./store-controlled-ca-evidence.cjs");
const { storeCalibrationControllerBindingSha256 } = require("./store-calibration-admission.cjs");
const { openStoreCalibrationCaWinRmReader } = require("./store-calibration-ca-winrm.cjs");
const { openStoreCalibrationRuntime } = require("./store-calibration-runtime.cjs");
const { armHeldStoreAcceptance } = require("./store-adcs-held-acceptance.cjs");
const { readMemberVmId } = require("./store-calibration-member.cjs");
const { NAMED_STORE_SCOPE } = require("../../tests/e2e/helpers/certops-adcs-store-named-observation");
const { readNamedStorePhaseEvidence, requireNamedStorePhaseRetention } =
  require("../../tests/e2e/helpers/certops-adcs-store-phase-evidence");
const { qualifyInstalledStoreRecovery, requireActiveObservationInterruption } =
  require("../../tests/e2e/helpers/certops-adcs-store-native-driver");
const { checkRestartBinding, createAdcsStoreRestartPorts, rebindStoppedAdcsStoreService } =
  require("./store-adcs-recovery-restart.cjs");

const ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const RECOVERY_PRODUCT_SOURCE = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
const SCENARIOS = ["recover-issued", "approve-pending"];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
function fields(value, expected) {
  assert.deepEqual(Object.keys(value).sort(), expected.split(" ").sort());
}

function readRecoveryAdmission({ admission, approvalPublicKey, now = Date.now() }) {
  const permit = readSignedReview({ ...admission, publicKey: approvalPublicKey });
  fields(permit, "schema memberVmId workspaceId agentRowId launcherSha256 runtimeSha256 runs");
  const freshCaAdmitted = permit.schema === "certops-adcs-store-product-recovery-admission-v3";
  const restartAdmitted = freshCaAdmitted || permit.schema === "certops-adcs-store-product-recovery-admission-v2";
  assert.ok(restartAdmitted || permit.schema === "certops-adcs-store-product-recovery-admission-v1");
  for (const id of [permit.memberVmId, permit.workspaceId, permit.agentRowId]) assert.match(id, ID);
  for (const digest of [permit.launcherSha256, permit.runtimeSha256]) assert.match(digest, HASH);
  assert.ok(Array.isArray(permit.runs) && permit.runs.length === 2);
  for (const [i, run] of permit.runs.entries()) {
    fields(run, "scenario binding controllerBindingSha256 serviceSha256 caEntrySha256 campaign originalIssue originalCaIdentity" +
      (restartAdmitted ? " custodyPort restart" : ""));
    assert.equal(run.scenario, SCENARIOS[i]);
    const { expiresUnixMs } = normalizeBinding(run.binding);
    validateStoreControlledCaCampaign(run.campaign, run.scenario);
    assert.equal(run.campaign.expiresUnixMs, expiresUnixMs);
    assert.ok(run.campaign.notBeforeUnixMs <= now && now < expiresUnixMs && expiresUnixMs - now <= 8 * 60 * 60 * 1000);
    for (const digest of [run.controllerBindingSha256, run.serviceSha256, run.caEntrySha256]) assert.match(digest, HASH);
    fields(run.originalIssue, "jobId enrollmentId certificateId");
    for (const id of Object.values(run.originalIssue)) assert.match(id, ID);
    fields(run.originalCaIdentity, "requestId csrSha256 spkiSha256" + (i === 0 ? " certificateSha256" : ""));
    const { requestId, ...digests } = run.originalCaIdentity;
    assert.ok(Number.isSafeInteger(requestId) && requestId > 0 && requestId <= 0x7fffffff);
    for (const digest of Object.values(digests)) assert.match(digest, HASH);
    if (restartAdmitted) {
      fields(run.restart, "binding controllerBindingSha256 custodyPort runtimeManifestSha256" +
        (freshCaAdmitted ? " caRoleSha256" : ""));
      checkRestartBinding(run.binding, run.restart.binding);
      assert.match(run.restart.controllerBindingSha256, HASH);
      assert.match(run.restart.runtimeManifestSha256, HASH);
      if (freshCaAdmitted) assert.match(run.restart.caRoleSha256, HASH);
      for (const port of [run.custodyPort, run.restart.custodyPort]) {
        assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535 && port !== 443);
      }
    }
  }
  const [issued, pending] = permit.runs;
  for (const field of ["caVmId", "caCertificateSha256"]) assert.equal(issued.campaign[field], pending.campaign[field]);
  assert.equal(issued.binding.archiveSha256, pending.binding.archiveSha256);
  for (const field of ["subject", "manifestSha256"]) assert.notEqual(issued.campaign[field], pending.campaign[field]);
  const identities = permit.runs.flatMap(({ binding, restart }) =>
    [binding.captureId, binding.observationRunId, ...(restart ? [restart.binding.observationRunId] : [])]);
  assert.equal(new Set(identities).size, identities.length,
    "Original recovery roles must have distinct capture and observation identities");
  if (restartAdmitted) {
    assert.equal(issued.serviceSha256, pending.serviceSha256, "Both recovery runs must use the same installed service");
    assert.equal(new Set(permit.runs.flatMap(run => [run.custodyPort, run.restart.custodyPort])).size, 4,
      "Each original and restart observation requires separate custody routing");
  }
  for (const field of Object.keys(issued.originalIssue)) assert.notEqual(issued.originalIssue[field], pending.originalIssue[field]);
  for (const field of ["requestId", "csrSha256", "spkiSha256"]) {
    assert.notEqual(issued.originalCaIdentity[field], pending.originalCaIdentity[field], `Original recovery reused ${field}`);
  }
  return permit;
}

function readRestartCaRole(bytes, approved, originalCa, approvalPublicKey) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 4096, "Bounded fresh CA role required");
  assert.equal(sha256(bytes), approved.restart.caRoleSha256, "Fresh CA role differs from recovery admission");
  const role = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  fields(role, "schema binding caVmId caEntrySha256 memberMachineSid lifetimeId baselineSha256 publicKey auditBinding");
  assert.equal(role.schema, "certops-adcs-store-restart-ca-role-v1");
  assert.deepEqual(role.binding, approved.restart.binding);
  assert.equal(role.caVmId, approved.campaign.caVmId);
  assert.match(role.caEntrySha256, HASH);
  assert.match(role.memberMachineSid, /^S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}$/);
  assert.match(role.lifetimeId, /^[a-f0-9]{32}$/);
  assert.notEqual(role.lifetimeId, originalCa.lifetimeId, "Restart CA lifetime must differ from original");
  assert.match(role.baselineSha256, HASH);
  const key = readReviewKey(role.publicKey);
  assert.ok(!key.equals(readReviewKey(approvalPublicKey)), "CA and recovery admission signers must differ");
  fields(role.auditBinding, "lifetimeId pid creationFileTime logCreationUtcTicks fileIdentitySha256");
  assert.equal(role.auditBinding.lifetimeId, role.lifetimeId);
  const { pid, creationFileTime, logCreationUtcTicks, fileIdentitySha256 } = role.auditBinding;
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  for (const value of [creationFileTime, logCreationUtcTicks]) {
    assert.match(value, /^[1-9][0-9]{0,18}$/);
    assert.ok(BigInt(value) <= 0x7fffffffffffffffn);
  }
  assert.match(fileIdentitySha256, HASH);
  return {
    binding: normalizeBinding(role.binding), caVmId: role.caVmId, caEntrySha256: role.caEntrySha256,
    lifetimeId: role.lifetimeId, baselineSha256: role.baselineSha256, publicKey: role.publicKey,
    auditBinding: Object.freeze(role.auditBinding), restartMemberMachineSid: role.memberMachineSid,
  };
}

function checkRole(permit, approved, { native, ca, ports, restart }, approvalPublicKey) {
  assert.deepEqual(native.binding, approved.binding);
  assert.equal(native.memberVmId, permit.memberVmId);
  assert.equal(native.controllerBinding.workspaceId, permit.workspaceId);
  assert.match(native.controllerBinding.nativeRoleSha256, HASH);
  assert.equal(storeCalibrationControllerBindingSha256(native.controllerBinding), approved.controllerBindingSha256);
  assert.equal(native.lossSource, "security");
  assert.equal(native.sourceCommit, RECOVERY_PRODUCT_SOURCE, "AD CS recovery requires media from the exact combined product base");
  assert.match(native.verifiedMedia.archiveStem, /^tokentimer-agent-0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?-windows-amd64$/);
  assert.equal(sha256(JSON.stringify([ports.expectedServiceCommand, ports.installedApp, ports.configDir])), approved.serviceSha256,
    "Original service configuration differs from recovery admission");
  assert.equal(ca.caVmId, approved.campaign.caVmId);
  assert.equal(ca.caEntrySha256, approved.caEntrySha256);
  assert.ok(!readReviewKey(ca.publicKey).equals(readReviewKey(approvalPublicKey)), "CA and recovery admission signers must differ");
  assert.equal(ports.fixture.workspaceId, permit.workspaceId);
  assert.equal(ports.api, `/api/v1/workspaces/${permit.workspaceId}/certops`);
  assert.equal(ports.agentRowId, permit.agentRowId);
  const fresh = restart?.native;
  assert.deepEqual(fresh?.binding, approved.restart.binding);
  assert.equal(fresh.memberVmId, permit.memberVmId);
  assert.equal(fresh.lossSource, "security");
  assert.equal(fresh.controllerBinding.workspaceId, permit.workspaceId);
  assert.equal(fresh.controllerBinding.apiOrigin, native.controllerBinding.apiOrigin);
  assert.equal(fresh.controllerBinding.nativeRoleSha256, approved.restart.runtimeManifestSha256);
  assert.equal(storeCalibrationControllerBindingSha256(fresh.controllerBinding), approved.restart.controllerBindingSha256);
  assert.deepEqual(fresh.verifiedMedia, native.verifiedMedia, "Fresh observation must use the same reviewed product media");
  assert.equal(fresh.sourceCommit, native.sourceCommit);
  const common = ["createNativeOperationCapture", "createIndependentCaObservation",
    "readIndependentCaObservation", "inspectCandidateHost", "recordOwnedEnrollment", "ps", "until"];
  const specific = approved.scenario === "recover-issued"
    ? ["jobFinished"] : ["caObserverExec", "approvePendingRequest"];
  for (const port of [...common, ...specific]) assert.equal(typeof ports[port], "function", `Protected recovery port missing: ${port}`);
  return readRestartCaRole(restart.caRoleBytes, approved, ca, approvalPublicKey);
}

function bindPublicRecoveryEvidence(retention) {
  const { native, storeId, signal } = requireNamedStorePhaseRetention(retention);
  const writes = new Map();
  return {
    async writeEvidence({ json, sha256: digest }) {
      const bytes = Buffer.from(json);
      assert.ok(bytes.length <= 8192);
      assert.equal(sha256(bytes), digest);
      const written = await native.writeAndFlush({ bytes, contentSha256: digest, signal });
      assert.deepEqual(written, { receiptId: written.receiptId, contentSha256: digest, storeId, flushCompleted: true });
      assert.ok(!writes.has(written.receiptId), "Public recovery evidence receipt was replayed");
      writes.set(written.receiptId, digest);
      return written;
    },
    async readEvidence({ receiptId, maxBytes }) {
      assert.ok(writes.has(receiptId));
      const bytes = await readNamedStorePhaseEvidence(retention, receiptId);
      assert.equal(bytes.length, maxBytes);
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    },
    async inspectEvidenceDurability({ receiptId, sha256: digest }) {
      assert.equal(writes.get(receiptId), digest);
      assert.equal(sha256(await readNamedStorePhaseEvidence(retention, receiptId)), digest);
      return { storeId, independentReader: true, flushVerified: true, persistentStore: true, continuityProven: true };
    },
  };
}

// In-process entry for the protected member. Calibration's install permit
// cannot authorize either recovery. The caller owns the continuous capture.
async function runStoreAdcsRecoveryMember({ admission, approvalPublicKey, roles, signal }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original protected disposable Windows member required");
  signal.throwIfAborted();
  const permit = readRecoveryAdmission({ admission, approvalPublicKey });
  assert.equal(permit.schema, "certops-adcs-store-product-recovery-admission-v3", "Signed fresh restart CA roles required");
  assert.equal(roles.length, 2);
  const freshCaRoles = permit.runs.map((approved, i) => checkRole(permit, approved, roles[i], approvalPublicKey));
  const freshCaLifetimes = new Set(freshCaRoles.map(role => role.lifetimeId));
  assert.equal(freshCaLifetimes.size, roles.length, "Fresh CA roles share a lifetime");
  for (const { ca } of roles) {
    assert.ok(!freshCaLifetimes.has(ca.lifetimeId), "Fresh CA role aliases an original CA lifetime");
  }
  assert.equal(await readMemberVmId(signal), permit.memberVmId, "Recovery requires the original admitted VM");
  let active;
  let activeRestart;
  async function open(i) {
    const approved = permit.runs[i];
    const { native, ca, ports, restart: companion } = roles[i];
    const freshCaRole = checkRole(permit, approved, roles[i], approvalPublicKey);
    assert.deepEqual(freshCaRole, freshCaRoles[i], "Fresh CA role changed after preflight");
    const lease = AbortSignal.any([signal, native.signal, AbortSignal.timeout(Math.max(1, approved.binding.expiresUnixMs - Date.now()))]);
    const caReader = await openStoreCalibrationCaWinRmReader({ ...ca, binding: approved.binding, signal: lease,
      transport: "kerberos-member", productCampaign: approved.campaign, productScenario: approved.scenario });
    let runtime;
    const release = async () => {
      const results = await Promise.allSettled([Promise.resolve().then(() => runtime?.release()), caReader.release()]);
      const errors = results.filter(result => result.status === "rejected").map(result => result.reason);
      if (errors.length) throw new AggregateError(errors, "Protected recovery role drainage was not proven");
    };
    try {
      runtime = await openStoreCalibrationRuntime({ ...native, binding: approved.binding,
        custodyPort: approved.custodyPort, caReader, signal: lease });
      const { namedStorePhaseRetention } = runtime;
      const receiptHold = approved.scenario === "recover-issued" ? armHeldStoreAcceptance({
        binding: approved.binding, configDir: ports.configDir, originalIssue: approved.originalIssue,
        originalCaIdentity: approved.originalCaIdentity, retention: namedStorePhaseRetention,
      }) : undefined;
      const makeLossCut = (selected, productCa) => ({
        scenario: approved.scenario,
        runtime: { ...selected, productCaReader: productCa },
        originalCaIdentity: Object.freeze(approved.originalCaIdentity),
        caExport: { ...productCa.productRecovery, nativeRetention: { retention: selected.namedStorePhaseRetention.native,
          publicKey: selected.namedStorePhaseRetention.native.publicKey, storeId: selected.namedStorePhaseRetention.storeId } },
        expectedServiceCommand: ports.expectedServiceCommand, installedApp: ports.installedApp,
      });
      const restart = createAdcsStoreRestartPorts({
        originalBinding: approved.binding, restartBinding: approved.restart.binding, originalRetentionKey: runtime.retention.publicKey,
        expectedServiceCommand: ports.expectedServiceCommand, createNativeOperationCapture: target => ports.createNativeOperationCapture(target),
        async openRestartRuntime() {
          // A companion runtime has separate ETW, SCM, audit and relay lifetimes.
          // It cannot take over the original product CA session or continuous capture.
          const freshLease = AbortSignal.any([lease, companion.native.signal]);
          const freshCa = await openStoreCalibrationCaWinRmReader({ ...freshCaRole,
            transport: "kerberos-member", signal: freshLease });
          let freshRuntime;
          async function releaseFresh() {
            const results = await Promise.allSettled([
              Promise.resolve().then(() => freshRuntime?.release()),
              Promise.resolve().then(() => freshCa.release()),
            ]);
            const errors = results.filter(result => result.status === "rejected").map(result => result.reason);
            if (errors.length) throw new AggregateError(errors, "Fresh AD CS roles did not release");
          }
          try {
            assert.notEqual(freshCa.signal, caReader.signal);
            assert.notEqual(freshCa.lifetimeId, caReader.lifetimeId);
            freshRuntime = await openStoreCalibrationRuntime({ ...companion.native, binding: approved.restart.binding,
              custodyPort: approved.restart.custodyPort, caReader: freshCa, signal: freshLease });
            assert.notEqual(freshRuntime.processTrace.signal, runtime.processTrace.signal);
            for (const [source, reader] of Object.entries(runtime.relayOptions.readers)) {
              const fresh = freshRuntime.relayOptions.readers[source];
              assert.notEqual(fresh.signal, reader.signal);
              assert.notEqual(fresh.lifetimeId, reader.lifetimeId);
            }
            return { scenario: approved.scenario, runtime: freshRuntime, expectedServiceCommand: ports.expectedServiceCommand,
              installedApp: ports.installedApp, release: releaseFresh };
          } catch (error) {
            try { await releaseFresh(); }
            catch (releaseError) { throw new AggregateError([error, releaseError], "Fresh AD CS roles did not release"); }
            throw error;
          }
        }, signal: lease,
      });
      const context = {
        ...ports, serviceOwned: true, observationScope: NAMED_STORE_SCOPE,
        originalIssue: Object.freeze(approved.originalIssue),
        archivePath: runtime.selection.archive, candidateArchiveSha256: approved.binding.archiveSha256,
        expectedLauncherSha256: permit.launcherSha256, expectedRuntimeSha256: permit.runtimeSha256,
        launcherPath: path.join(native.packageStage, "tokentimer-agent-launcher.exe"),
        namedStorePhaseRetention, originalDrainageReadbackPublicKey: runtime.retention.publicKey,
        ...bindPublicRecoveryEvidence(namedStorePhaseRetention),
        ...(receiptHold && {
          readHeldStoreAcceptance: receiptHold.readHeldStoreAcceptance,
          confirmHeldStoreAcceptance: receiptHold.confirmHeldStoreAcceptance,
        }),
        createNativeOperationCapture: restart.createNativeOperationCapture,
        readNativeOperationCounts: restart.readNativeOperationCounts,
        startAndVerifyObservedService: restart.startAndVerifyObservedService,
        readPreStartProcessTrace: restart.readPreStartProcessTrace,
        stopAndVerifyOwnedService: restart.stopAndVerifyOwnedService,
        recoveryLossCut: { ...makeLossCut(runtime, caReader), receiptHold, onOriginalDrained: restart.onOriginalDrained },
      };
      requireActiveObservationInterruption(context, approved.scenario);
      active = release;
      activeRestart = restart;
      return context;
    } catch (error) {
      try { await release(); }
      catch (releaseError) { throw new AggregateError([error, releaseError], "Protected recovery setup did not drain"); }
      throw error;
    }
  }
  const issued = await open(0);
  // Do not release an active role after an unproven cut or restart. Its
  // original lease remains bounded and the operator retains the witnesses.
  const result = await qualifyInstalledStoreRecovery({ ...issued, async createPendingRecoveryContext() {
    activeRestart.assertDrained();
    await active();
    await rebindStoppedAdcsStoreService({ previousRunId: permit.runs[0].restart.binding.observationRunId,
      nextRunId: permit.runs[1].binding.observationRunId, expectedServiceCommand: issued.expectedServiceCommand, signal });
    return open(1);
  } });
  activeRestart.assertDrained();
  await active();
  return result;
}

module.exports = { RECOVERY_PRODUCT_SOURCE, readRecoveryAdmission, readRestartCaRole, runStoreAdcsRecoveryMember };
