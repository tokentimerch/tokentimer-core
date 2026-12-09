"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { test } = require("node:test");
const {
  RECOVERY_PRODUCT_SOURCE, readRecoveryAdmission, readRestartCaRole,
} = require("../infra/certops-adcs/run-store-adcs-recovery-member.cjs");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const approvalPublicKey = publicKey.export({ type: "spki", format: "pem" });
const id = n => `${String(n).padStart(8, "0")}-0000-0000-0000-000000000000`;
const digest = ch => ch.repeat(64);
const now = 1000;

function fixture() {
  return {
    schema: "certops-adcs-store-product-recovery-admission-v1",
    memberVmId: id(1), workspaceId: id(2), agentRowId: id(3), launcherSha256: digest("a"), runtimeSha256: digest("b"),
    runs: ["recover-issued", "approve-pending"].map((scenario, i) => ({
      scenario, controllerBindingSha256: digest("c"), caEntrySha256: digest("d"), serviceSha256: digest("e"),
      binding: { archiveSha256: digest("e"), collectorSha256: digest("f"), preparationSha256: digest("1"),
        observationRunId: String(2 + i).repeat(32), captureId: String(4 + i).repeat(32), expiresUnixMs: now + 5000 },
      campaign: { manifestSha256: digest(String(6 + i)), caVmId: id(4), caCertificateSha256: digest("8"),
        subject: `certops-adcs-${String(i).repeat(16)}-store.example.test`, expiresUnixMs: now + 5000, notBeforeUnixMs: now - 500 },
      originalIssue: { jobId: id(10 + i), enrollmentId: id(20 + i), certificateId: id(30 + i) },
      originalCaIdentity: { requestId: 9 + i, csrSha256: digest(String(i)), spkiSha256: digest(String(2 + i)),
        ...(i === 0 && { certificateSha256: digest("a") }) },
    })),
  };
}

function admit(permit, deadline = now) {
  const bytes = Buffer.from(JSON.stringify(permit));
  return readRecoveryAdmission({ approvalPublicKey, now: deadline,
    admission: { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64") } });
}

test("recovery product source matches the reviewed 0.21 combined product base", () => {
  assert.equal(RECOVERY_PRODUCT_SOURCE, "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21");
});

test("product admission pins distinct original CA and enrollment identities before either recovery", () => {
  const permit = fixture();
  assert.deepEqual(admit(permit), permit);
  const [accepted, pending] = permit.runs;
  pending.originalCaIdentity.requestId = accepted.originalCaIdentity.requestId;
  assert.throws(() => admit(permit), /reused requestId/);
  pending.originalCaIdentity.requestId++;
  pending.originalIssue.jobId = accepted.originalIssue.jobId;
  assert.throws(() => admit(permit));
});

test("expired, calibration and swapped product roles do not grant recovery admission", () => {
  assert.throws(() => admit(fixture(), now + 5000));
  const permit = fixture();
  permit.runs.reverse();
  assert.throws(() => admit(permit));
  permit.runs.reverse();
  permit.schema = "certops-adcs-store-calibration-admission-v1";
  assert.throws(() => admit(permit));
});

test("fresh restart admissions preserve candidate, capture, lease and the one service registration", () => {
  const permit = fixture();
  permit.schema = "certops-adcs-store-product-recovery-admission-v2";
  for (const [i, run] of permit.runs.entries()) {
    run.custodyPort = 3444 + i * 2;
    run.restart = { binding: { ...run.binding, observationRunId: String(8 + i).repeat(32) },
      runtimeManifestSha256: digest(String(1 + i)), controllerBindingSha256: digest(String(3 + i)),
      custodyPort: run.custodyPort + 1 };
  }
  assert.deepEqual(admit(permit), permit);
  const [issued, pending] = permit.runs;
  const freshRun = pending.restart.binding.observationRunId;
  pending.restart.binding.observationRunId = issued.restart.binding.observationRunId;
  assert.throws(() => admit(permit), /distinct capture and observation identities/);
  pending.restart.binding.observationRunId = freshRun;
  pending.restart.binding.captureId = issued.binding.captureId;
  assert.throws(() => admit(permit), /changed the approved candidate, capture, or lease/);
  pending.restart.binding.captureId = pending.binding.captureId;
  pending.serviceSha256 = digest("0");
  assert.throws(() => admit(permit), /same installed service/);
  pending.serviceSha256 = issued.serviceSha256;
  pending.restart.custodyPort = issued.custodyPort;
  assert.throws(() => admit(permit), /separate custody routing/);
});

test("restart CA admission pins the exact audit role bytes and a distinct lifetime", () => {
  const permit = fixture();
  permit.schema = "certops-adcs-store-product-recovery-admission-v3";
  for (const [i, run] of permit.runs.entries()) {
    run.custodyPort = 3444 + i * 2;
    run.restart = { binding: { ...run.binding, observationRunId: String(8 + i).repeat(32) },
      runtimeManifestSha256: digest(String(1 + i)), controllerBindingSha256: digest(String(3 + i)),
      custodyPort: run.custodyPort + 1, caRoleSha256: digest("0") };
  }
  const run = permit.runs[0];
  const lifetimeId = "1".repeat(32);
  const ca = { lifetimeId: "2".repeat(32) };
  const role = { schema: "certops-adcs-store-restart-ca-role-v1", binding: run.restart.binding,
    caVmId: run.campaign.caVmId, caEntrySha256: digest("3"), memberMachineSid: "S-1-5-21-1-2-3-4",
    lifetimeId, baselineSha256: digest("4"),
    publicKey: generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }),
    auditBinding: { lifetimeId, pid: 12, creationFileTime: "134000000000000000", logCreationUtcTicks: "1",
      fileIdentitySha256: digest("5") } };
  const pin = value => {
    const bytes = Buffer.from(JSON.stringify(value));
    run.restart.caRoleSha256 = createHash("sha256").update(bytes).digest("hex");
    return bytes;
  };
  const bytes = pin(role);
  const approved = admit(permit).runs[0];
  const opened = readRestartCaRole(bytes, approved, ca, approvalPublicKey);
  assert.deepEqual(opened.binding, run.restart.binding);
  assert.deepEqual(opened.auditBinding, role.auditBinding);
  assert.equal(opened.restartMemberMachineSid, role.memberMachineSid);
  assert.throws(() => readRestartCaRole(Buffer.concat([bytes, Buffer.from(" ")]), approved, ca, approvalPublicKey),
    /differs from recovery admission/);
  assert.throws(() => readRestartCaRole(bytes, approved, { lifetimeId }, approvalPublicKey), /differ from original/);
  const wrongBinding = pin({ ...role, binding: run.binding });
  assert.throws(() => readRestartCaRole(wrongBinding, admit(permit).runs[0], ca, approvalPublicKey));
  const sameSigner = pin({ ...role, publicKey: approvalPublicKey });
  assert.throws(() => readRestartCaRole(sameSigner, admit(permit).runs[0], ca, approvalPublicKey), /signers must differ/);
  delete run.restart.caRoleSha256;
  assert.throws(() => admit(permit));
});
