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
const { readMemberVmId } = require("./store-calibration-member.cjs");
const { NAMED_STORE_SCOPE } = require("../../tests/e2e/helpers/certops-adcs-store-named-observation");
const { readNamedStorePhaseEvidence, requireNamedStorePhaseRetention } =
  require("../../tests/e2e/helpers/certops-adcs-store-phase-evidence");
const { qualifyInstalledStoreRecovery, requireActiveObservationInterruption } =
  require("../../tests/e2e/helpers/certops-adcs-store-native-driver");

const ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const SCENARIOS = ["recover-issued", "approve-pending"];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
function fields(value, expected) {
  assert.deepEqual(Object.keys(value).sort(), expected.split(" ").sort());
}

function readRecoveryAdmission({ admission, approvalPublicKey, now = Date.now() }) {
  const permit = readSignedReview({ ...admission, publicKey: approvalPublicKey });
  fields(permit, "schema memberVmId workspaceId agentRowId launcherSha256 runtimeSha256 runs");
  assert.equal(permit.schema, "certops-adcs-store-product-recovery-admission-v1");
  for (const id of [permit.memberVmId, permit.workspaceId, permit.agentRowId]) assert.match(id, ID);
  for (const digest of [permit.launcherSha256, permit.runtimeSha256]) assert.match(digest, HASH);
  assert.ok(Array.isArray(permit.runs) && permit.runs.length === 2);
  for (const [i, run] of permit.runs.entries()) {
    fields(run, "scenario binding controllerBindingSha256 serviceSha256 caEntrySha256 campaign originalIssue originalCaIdentity");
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
  }
  const [issued, pending] = permit.runs;
  for (const field of ["caVmId", "caCertificateSha256"]) assert.equal(issued.campaign[field], pending.campaign[field]);
  assert.equal(issued.binding.archiveSha256, pending.binding.archiveSha256);
  for (const field of ["subject", "manifestSha256"]) assert.notEqual(issued.campaign[field], pending.campaign[field]);
  assert.equal(new Set(permit.runs.flatMap(({ binding }) => [binding.captureId, binding.observationRunId])).size, 4,
    "Original recovery roles must have distinct capture and observation identities");
  for (const field of Object.keys(issued.originalIssue)) assert.notEqual(issued.originalIssue[field], pending.originalIssue[field]);
  for (const field of ["requestId", "csrSha256", "spkiSha256"]) {
    assert.notEqual(issued.originalCaIdentity[field], pending.originalCaIdentity[field], `Original recovery reused ${field}`);
  }
  return permit;
}

function checkRole(permit, approved, { native, ca, ports }, approvalPublicKey) {
  assert.deepEqual(native.binding, approved.binding);
  assert.equal(native.memberVmId, permit.memberVmId);
  assert.equal(native.controllerBinding.workspaceId, permit.workspaceId);
  assert.match(native.controllerBinding.nativeRoleSha256, HASH);
  assert.equal(storeCalibrationControllerBindingSha256(native.controllerBinding), approved.controllerBindingSha256);
  assert.equal(native.lossSource, "security");
  assert.match(native.verifiedMedia.archiveStem, /^tokentimer-agent-0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?-windows-amd64$/);
  assert.equal(sha256(JSON.stringify([ports.expectedServiceCommand, ports.installedApp, ports.configDir])), approved.serviceSha256,
    "Original service configuration differs from recovery admission");
  assert.equal(ca.caVmId, approved.campaign.caVmId);
  assert.equal(ca.caEntrySha256, approved.caEntrySha256);
  assert.ok(!readReviewKey(ca.publicKey).equals(readReviewKey(approvalPublicKey)), "CA and recovery admission signers must differ");
  assert.equal(ports.fixture.workspaceId, permit.workspaceId);
  assert.equal(ports.api, `/api/v1/workspaces/${permit.workspaceId}/certops`);
  assert.equal(ports.agentRowId, permit.agentRowId);
  const common = ["createNativeOperationCapture", "readNativeOperationCounts", "createIndependentCaObservation",
    "readIndependentCaObservation", "startAndVerifyObservedService", "stopAndVerifyOwnedService",
    "readPreStartProcessTrace", "inspectCandidateHost", "recordOwnedEnrollment", "ps", "until"];
  const specific = approved.scenario === "recover-issued"
    ? ["readHeldStoreAcceptance", "confirmHeldStoreAcceptance", "jobFinished"] : ["caObserverExec", "approvePendingRequest"];
  for (const port of [...common, ...specific]) assert.equal(typeof ports[port], "function", `Protected recovery port missing: ${port}`);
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
// cannot authorize either recovery. The caller owns the native witness ports.
async function runStoreAdcsRecoveryMember({ admission, approvalPublicKey, roles, signal }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original protected disposable Windows member required");
  signal.throwIfAborted();
  const permit = readRecoveryAdmission({ admission, approvalPublicKey });
  assert.equal(roles.length, 2);
  for (const [i, approved] of permit.runs.entries()) checkRole(permit, approved, roles[i], approvalPublicKey);
  assert.equal(await readMemberVmId(signal), permit.memberVmId, "Recovery requires the original admitted VM");
  let active;
  async function open(i) {
    const approved = permit.runs[i];
    const { native, ca, ports } = roles[i];
    checkRole(permit, approved, roles[i], approvalPublicKey);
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
      runtime = await openStoreCalibrationRuntime({ ...native, binding: approved.binding, caReader, signal: lease });
      const { namedStorePhaseRetention } = runtime;
      const context = {
        ...ports, serviceOwned: true, observationScope: NAMED_STORE_SCOPE,
        originalIssue: Object.freeze(approved.originalIssue),
        archivePath: runtime.selection.archive, candidateArchiveSha256: approved.binding.archiveSha256,
        expectedLauncherSha256: permit.launcherSha256, expectedRuntimeSha256: permit.runtimeSha256,
        launcherPath: path.join(native.packageStage, "tokentimer-agent-launcher.exe"),
        namedStorePhaseRetention, originalDrainageReadbackPublicKey: runtime.retention.publicKey,
        ...bindPublicRecoveryEvidence(namedStorePhaseRetention),
        recoveryLossCut: {
          runtime: { ...runtime, productCaReader: caReader },
          originalCaIdentity: Object.freeze(approved.originalCaIdentity),
          caExport: { ...caReader.productRecovery, nativeRetention: { retention: namedStorePhaseRetention.native,
            publicKey: namedStorePhaseRetention.native.publicKey, storeId: namedStorePhaseRetention.storeId } },
          expectedServiceCommand: ports.expectedServiceCommand, installedApp: ports.installedApp,
        },
      };
      requireActiveObservationInterruption(context, approved.scenario);
      active = release;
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
    await active();
    return open(1);
  } });
  await active();
  return result;
}

module.exports = { readRecoveryAdmission, runStoreAdcsRecoveryMember };
