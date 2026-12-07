"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path").win32;
const { readReviewKey, readSignedReview } = require("../store-native-proof-review.cjs");
const { readOriginalIisCaRole } = require("./signed-iis-ca-observation.cjs");
const { measureRegularFile } = require("../../../scripts/certops-adcs-store-media-preflight");
const { bindInstalledReadbackToIntake, expectedObservedIisInstallation, validateReadbackEndpoints } =
  require("../../../scripts/signed-iis-installed-lifetime.cjs");
const { runSignedIisNativeBridge } = require("./run-signed-iis-native-bridge.cjs");
const { openIisContinuationPhaseReaders } = require("./open-signed-iis-phase-readers.cjs");
const { publishSignedIisAcceptance } = require("./signed-iis-acceptance-driver.cjs");

const SHA = /^[a-f0-9]{64}$/;
const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\continuation";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function json(bytes, limit) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= limit, "Bounded original IIS role bytes required");
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(value && typeof value === "object" && !Array.isArray(value) &&
    bytes.equals(Buffer.from(JSON.stringify(value))), "Exact compact IIS role JSON required");
  return value;
}

// The caller supplies the approval key and its independently established pin.
function readIisContinuationPermit({ admission, approvalPublicKey, approvalSpkiSha256, memberRecords, configBytes,
  caSourceReviewBytes, caTrustBytes, caAuditManifest, nativeRoleBytes, now = Date.now() }) {
  assert.match(approvalSpkiSha256, SHA);
  const key = readReviewKey(approvalPublicKey);
  assert.equal(hash(key.export({ type: "spki", format: "der" })), approvalSpkiSha256, "IIS approval key differs from its trusted pin");
  const permit = readSignedReview({ ...admission, publicKey: approvalPublicKey });
  assert.deepEqual(Object.keys(permit).sort(), ["schema", "manifestSha256", "originSha256", "intakePlanSha256",
    "memberIntakeSha256", "configSha256", "caSourceReviewSha256", "caTrustSha256", "caAuditManifestSha256",
    "nativeRoleSha256", "expiresAt"].sort());
  const original = Buffer.from(admission.receiptBase64, "base64");
  assert.deepEqual(json(original, 8192), permit);
  assert.equal(permit.schema, "signed-iis-native-continuation-admission-v1");
  for (const field of Object.keys(permit).filter(field => field.endsWith("Sha256"))) assert.match(permit[field], SHA);
  const { admitted, rootCaCertificateSha256, expiresAt } = bindInstalledReadbackToIntake(memberRecords, now);
  for (const [field, record] of [["manifestSha256", "manifestRecord"], ["originSha256", "originRecord"],
    ["intakePlanSha256", "intakePlan"], ["memberIntakeSha256", "memberIntake"]]) {
    assert.equal(permit[field], memberRecords[record].sha256, "IIS continuation admission references different member records");
  }
  assert.equal(permit.expiresAt, admitted.expiresAt);
  assert.ok(Number.isSafeInteger(now) && now < expiresAt, "IIS continuation lease or collector expired");
  for (const [field, bytes] of [["configSha256", configBytes], ["caSourceReviewSha256", caSourceReviewBytes],
    ["caTrustSha256", caTrustBytes], ["caAuditManifestSha256", caAuditManifest], ["nativeRoleSha256", nativeRoleBytes]]) {
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 65536 && hash(bytes) === permit[field],
      "IIS continuation role differs from its admission");
  }
  const config = json(configBytes, 65536);
  assert.deepEqual(Object.keys(config).sort(), ["mediaStage", "plan", "pwsh"]);
  assert.match(config.mediaStage, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-[a-f0-9]{32}\\media$/);
  assert.match(config.pwsh, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-run-[a-f0-9]{32}\\pwsh\\pwsh\.exe$/);
  assert.equal(config.plan.preparedOrigin, "https://10.64.0.6");
  expectedObservedIisInstallation(config.plan);
  validateReadbackEndpoints(config.plan.tls, config.plan.controlTls, rootCaCertificateSha256);
  const { tls, controlTls } = config.plan;
  assert.ok(controlTls.port !== tls.port && controlTls.servername !== tls.servername &&
    controlTls.expectedFingerprint !== tls.expectedFingerprint && controlTls.owner !== tls.owner,
  "IIS continuation requires an independent control binding");
  const sourceReview = json(caSourceReviewBytes, 16384);
  const trust = json(caTrustBytes, 16384);
  assert.ok(![trust.sourceReviewerSpkiSha256, trust.collectorReviewerSpkiSha256,
    trust.retentionSpkiSha256, trust.priorStoreCutSignerSpkiSha256].includes(approvalSpkiSha256),
  "Continuation approval must remain independent of native roles");
  const originalCa = readOriginalIisCaRole({ memberRecords, sourceReview, trust, auditManifest: caAuditManifest }, now);
  assert.notEqual(originalCa.source.cutSignerSpkiSha256, approvalSpkiSha256,
    "Continuation approval must remain independent of the CA cut signer");
  const caRole = Object.freeze({ ...originalCa, sourceReview, trust, auditManifest: Buffer.from(caAuditManifest) });
  const nativeRole = json(nativeRoleBytes, 65536);
  assert.equal(nativeRole.scope, "signed-iis-native-member-role-v1");
  return Object.freeze({ admitted, config, caRole, expiresAt, nativeRole });
}

function readIisContinuationFiles(read) {
  const names = { manifestRecord: "receiver-manifest.json", originRecord: "receiver-readback.json",
    intakePlan: "intake-plan.json", memberIntake: "member-intake.json" };
  const memberRecords = Object.fromEntries(Object.entries(names).map(([field, file]) => [field, read(file, 16384)]));
  memberRecords.inventoryRecord = read("admitted-inventory.json", 16 * 1024 * 1024);
  const admission = json(read("continuation-admission.json", 16384).bytes, 16384);
  assert.deepEqual(Object.keys(admission).sort(), ["receiptBase64", "signatureBase64"]);
  return { memberRecords, admission, configBytes: read("continuation-config.json", 65536).bytes,
    caSourceReviewBytes: read("ca-source-review.json", 16384).bytes, caTrustBytes: read("ca-trust.json", 16384).bytes,
    caAuditManifest: read("ca-audit-manifest.json", 16384).bytes, nativeRoleBytes: read("native-role.json", 65536).bytes };
}

function loadIisContinuationFiles() {
  assert.equal(fs.realpathSync(ROLE_ROOT).toLowerCase(), ROLE_ROOT.toLowerCase(), "Original IIS continuation directory required");
  return readIisContinuationFiles((name, limit) => {
    const file = path.join(ROLE_ROOT, name);
    const stat = fs.lstatSync(file);
    assert.ok(stat.isFile() && stat.nlink === 1 && fs.realpathSync(file).toLowerCase() === file.toLowerCase(),
      "Original IIS continuation role file required");
    return measureRegularFile(file, limit, true);
  });
}

// Verifies the caller-supplied native pieces. These cannot be provisioned from
// files alone: the member runtime brings phase readers, phase custody, the
// checkpoint signer, the CA cut signer, and the owned recovery driver.
// startPhaseReader is opened here and its release observes the process exit.
// The native bridge enforces the pins and lifetimes. Qualification is
// recomputed from the recovery snapshots.
function assertContinuationNativeInputs({ checkpoint, owned }) {
  assert.ok(checkpoint && typeof checkpoint === "object", "Original IIS checkpoint driver required");
  assert.equal(typeof openIisContinuationPhaseReaders(checkpoint), "function", "Original IIS phase reader opener required");
  assert.equal(typeof checkpoint.signCheckpoint, "function", "Original IIS checkpoint signer required");
  assert.equal(typeof checkpoint.reviewerPublicKey, "string", "Original IIS collector reviewer key required");
  assert.ok(checkpoint.caCutSigner && typeof checkpoint.caCutSigner === "object" &&
    typeof checkpoint.caCutSigner.publicKey === "string" && typeof checkpoint.caCutSigner.signCut === "function",
  "Original IIS CA cut signer required");
  assert.ok(owned && typeof owned === "object", "Original owned IIS recovery driver required");
  for (const method of ["prepareBaseline", "startBaseline", "prepareRecovery", "recover", "cleanup"]) {
    assert.equal(typeof owned[method], "function", "Original owned IIS recovery driver method " + method + " required");
  }
}

async function runSignedIisContinuation(inputs) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original protected disposable Windows member required");
  assert.ok(inputs.signal instanceof AbortSignal);
  inputs.signal.throwIfAborted();
  const files = loadIisContinuationFiles();
  const { admitted, config, caRole, expiresAt, nativeRole } = readIisContinuationPermit({ ...files,
    approvalPublicKey: inputs.approvalPublicKey, approvalSpkiSha256: inputs.approvalSpkiSha256, now: Date.now() });
  assertContinuationNativeInputs(inputs);
  const native = await runSignedIisNativeBridge({ memberRecords: files.memberRecords,
    plan: config.plan, mediaStage: config.mediaStage, pwsh: config.pwsh,
    signal: inputs.signal, caRole,
    checkpoint: { ...inputs.checkpoint, openPhaseReaders: openIisContinuationPhaseReaders(inputs.checkpoint) },
    owned: inputs.owned, approvalSpkiSha256: inputs.approvalSpkiSha256 });
  assert.equal(native.scope, "signed-iis-protected-native-bridge-v1");
  const published = publishSignedIisAcceptance(native);
  assert.equal(published.qualificationStatus, native.qualificationStatus,
    "IIS continuation can only propagate the observation verdict");
  assert.equal(published.administrativeSuccess, published.qualificationStatus === "qualified");
  assert.ok(published.status === "qualified" || published.status === "not-qualified");
  return Object.freeze({ scope: "signed-iis-protected-continuation-v1",
    qualificationStatus: published.qualificationStatus, status: published.status,
    administrativeSuccess: published.administrativeSuccess,
    admittedMemberIntakeSha256: admitted.memberIntakeSha256,
    nativeRoleScope: nativeRole.scope, expiresAt, nativeBridge: native });
}

module.exports = { readIisContinuationFiles, readIisContinuationPermit, runSignedIisContinuation };
