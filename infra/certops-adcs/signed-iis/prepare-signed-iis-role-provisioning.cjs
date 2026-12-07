"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readIisContinuationPermit } = require("./prepare-signed-iis-continuation.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const encode = value => Buffer.from(JSON.stringify(value));
const NAMES = Object.freeze({ manifestRecord: "receiver-manifest.json", originRecord: "receiver-readback.json",
  intakePlan: "intake-plan.json", memberIntake: "member-intake.json", inventoryRecord: "admitted-inventory.json" });

// This prepares bytes only. The caller must use independently authenticated,
// protected delivery to the original member and CA.
function prepareSignedIisRoleProvisioning({ inventoryRecord, memberRecords, clock = Date.now, ...inputs }) {
  assert.equal(typeof clock, "function", "A trusted IIS provisioning clock is required");
  assert.ok(!Object.hasOwn(inputs, "now"), "IIS provisioning must check the live clock");
  const now = clock();
  assert.ok(inventoryRecord && !Object.hasOwn(memberRecords, "inventoryRecord"),
    "One measured IIS inventory is required");
  assert.deepEqual(Object.keys(inputs.admission).sort(), ["receiptBase64", "signatureBase64"]);
  const records = { ...memberRecords, inventoryRecord };
  const { admitted, caRole, expiresAt } = readIisContinuationPermit({ ...inputs, memberRecords: records, now });
  const common = Object.fromEntries(Object.entries(NAMES).map(([key, name]) => [name, Buffer.from(records[key].bytes)]));
  const digests = Object.fromEntries(Object.keys(NAMES).map(key => [key, records[key].sha256]));
  const role = { scope: "signed-iis-ca-bridge-role-v1", lifetimeId: caRole.auditBinding.lifetimeId,
    endpoint: { EndpointName: caRole.endpointName, MemberSid: caRole.memberSid, CaVmId: caRole.caVmId,
      RoleModuleSha256: caRole.source.roleModuleSha256 }, records: digests };
  const caFiles = { ...Object.fromEntries(Object.entries(common).map(([name, bytes]) => [name, Buffer.from(bytes)])),
    "bridge-role.json": encode(role),
    "source-review.json": Buffer.from(inputs.caSourceReviewBytes), "audit-role.json": Buffer.from(inputs.caAuditManifest) };
  const memberFiles = { ...common, "continuation-admission.json": encode(inputs.admission),
    "continuation-config.json": Buffer.from(inputs.configBytes), "ca-source-review.json": Buffer.from(inputs.caSourceReviewBytes),
    "ca-trust.json": Buffer.from(inputs.caTrustBytes), "ca-audit-manifest.json": Buffer.from(inputs.caAuditManifest),
    "native-role.json": Buffer.from(inputs.nativeRoleBytes) };
  for (const files of [caFiles, memberFiles]) {
    for (const [name, bytes] of Object.entries(files)) {
      const limit = name === "admitted-inventory.json" ? 16 << 20 :
        ["continuation-config.json", "native-role.json"].includes(name) ? 65536 : 16384;
      assert.ok(bytes.length > 0 && bytes.length <= limit, "IIS role file exceeds its consumer bound");
    }
  }
  const result = { caFiles, memberFiles, inventorySha256: digests.inventoryRecord, memberIntakeSha256: admitted.memberIntakeSha256,
    expiresAt, qualificationPassed: false,
    caDigests: Object.fromEntries(Object.entries(caFiles).map(([name, bytes]) => [name, hash(bytes)])),
    memberDigests: Object.fromEntries(Object.entries(memberFiles).map(([name, bytes]) => [name, hash(bytes)])) };
  const completedAt = clock();
  assert.ok(Number.isSafeInteger(completedAt) && completedAt >= now && completedAt < expiresAt,
    "The original IIS continuation expired during preparation");
  return result;
}

module.exports = { prepareSignedIisRoleProvisioning };
