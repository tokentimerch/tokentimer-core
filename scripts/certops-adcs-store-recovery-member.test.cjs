"use strict";

const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const { test } = require("node:test");
const { readRecoveryAdmission } = require("../infra/certops-adcs/run-store-adcs-recovery-member.cjs");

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
