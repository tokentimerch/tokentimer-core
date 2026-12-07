"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { readIisContinuationPermit } = require("./prepare-signed-iis-continuation.cjs");
const { TRUST_ANCHOR_SCHEMA } = require("./run-signed-iis-ca-bridge.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const encode = value => Buffer.from(JSON.stringify(value));
const SHA = /^[a-f0-9]{64}$/;
const NAMES = Object.freeze({ manifestRecord: "receiver-manifest.json", originRecord: "receiver-readback.json",
  intakePlan: "intake-plan.json", memberIntake: "member-intake.json", inventoryRecord: "admitted-inventory.json" });
const ROLE_ROOTS = Object.freeze({
  member: "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\continuation",
  ca: "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca",
  trust: "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca-trust",
});

function pathInside(parent, child) {
  const rel = path.win32.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.win32.isAbsolute(rel));
}

// This prepares bytes only. deliverSignedIisPreparedRoles is the existing
// protected delivery: it places member files, CA role files, and the sibling
// trust anchor. The anchor is not a copy of the CA role.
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
  // The sibling anchor carries the existing continuation admission. Its signer
  // is already required to be distinct from the four trust SPKIs. The CA role
  // bundle does not receive those pins.
  const trustBytes = Buffer.from(inputs.caTrustBytes);
  const trustAnchor = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(trustBytes));
  assert.ok(trustAnchor && typeof trustAnchor === "object" && !Array.isArray(trustAnchor) &&
    !Object.hasOwn(trustAnchor, "schema") && trustBytes.equals(Buffer.from(JSON.stringify(trustAnchor))),
  "Approved IIS CA trust bytes must stay canonical and schema-free");
  const pins = [trustAnchor.sourceReviewerSpkiSha256, trustAnchor.collectorReviewerSpkiSha256,
    trustAnchor.retentionSpkiSha256, trustAnchor.priorStoreCutSignerSpkiSha256, trustAnchor.sourceReviewerPublicKey];
  for (const pin of pins.slice(0, 4)) assert.match(pin, SHA, "Approved IIS CA trust pin shape differs");
  assert.equal(new Set(pins.slice(0, 4)).size, 4, "Approved IIS CA trust roles must stay distinct");
  const caAnchorFiles = { "ca-trust.json": encode({ schema: TRUST_ANCHOR_SCHEMA, approvalPublicKey: inputs.approvalPublicKey,
    admission: { receiptBase64: inputs.admission.receiptBase64, signatureBase64: inputs.admission.signatureBase64 },
    caTrustSha256: hash(trustBytes), caTrustBase64: trustBytes.toString("base64") }) };
  for (const [name, bytes] of Object.entries(caFiles)) {
    const text = bytes.toString("utf8");
    assert.ok(pins.every(pin => pin && !text.includes(pin)), "CA role directory cannot supply the IIS trust pins");
    assert.ok(name !== "ca-trust.json", "CA role directory cannot supply the IIS trust pins");
  }
  for (const files of [caFiles, memberFiles, caAnchorFiles]) {
    for (const [name, bytes] of Object.entries(files)) {
      const limit = name === "admitted-inventory.json" ? 16 << 20 :
        files === caAnchorFiles && name === "ca-trust.json" ? 65536 :
        ["continuation-config.json", "native-role.json"].includes(name) ? 65536 : 16384;
      assert.ok(bytes.length > 0 && bytes.length <= limit, "IIS role file exceeds its consumer bound");
    }
  }
  const result = { caFiles, memberFiles, caAnchorFiles, inventorySha256: digests.inventoryRecord,
    memberIntakeSha256: admitted.memberIntakeSha256, expiresAt, qualificationPassed: false,
    caDigests: Object.fromEntries(Object.entries(caFiles).map(([name, bytes]) => [name, hash(bytes)])),
    memberDigests: Object.fromEntries(Object.entries(memberFiles).map(([name, bytes]) => [name, hash(bytes)])),
    caAnchorDigests: Object.fromEntries(Object.entries(caAnchorFiles).map(([name, bytes]) => [name, hash(bytes)])) };
  const completedAt = clock();
  assert.ok(Number.isSafeInteger(completedAt) && completedAt >= now && completedAt < expiresAt,
    "The original IIS continuation expired during preparation");
  return result;
}

function writeRoleFiles(root, files, digests) {
  fs.mkdirSync(root, { recursive: true });
  const real = fs.realpathSync(root);
  assert.equal(real.toLowerCase(), path.win32.resolve(root).toLowerCase(), "IIS role delivery directory must be the real path");
  const stat = fs.lstatSync(real);
  assert.ok(stat.isDirectory() && !stat.isSymbolicLink(), "IIS role delivery directory must be a real directory");
  for (const [name, bytes] of Object.entries(files)) {
    assert.equal(hash(bytes), digests[name], "IIS role delivery digest differs");
    const file = path.win32.join(real, name);
    const fd = fs.openSync(file, "wx");
    try {
      fs.writeFileSync(fd, bytes);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    const written = fs.lstatSync(file);
    assert.ok(written.isFile() && written.nlink === 1 && !written.isSymbolicLink() &&
      fs.realpathSync(file).toLowerCase() === file.toLowerCase(), "IIS role delivery wrote a link");
  }
  return real;
}

// Places the prepared member role, CA role, and sibling trust anchor.
// The trust directory is not the CA role directory and is not inside it.
function deliverSignedIisPreparedRoles(bundle, roots = ROLE_ROOTS) {
  assert.ok(bundle?.caFiles && bundle?.memberFiles && bundle?.caAnchorFiles, "Prepared IIS role delivery required");
  const memberRoot = path.win32.resolve(roots.member);
  const caRoot = path.win32.resolve(roots.ca);
  const trustRoot = path.win32.resolve(roots.trust);
  assert.ok(!pathInside(caRoot, trustRoot) && !pathInside(trustRoot, caRoot) && !pathInside(caRoot, memberRoot),
    "IIS CA trust delivery must stay outside the CA role directory");
  const member = writeRoleFiles(memberRoot, bundle.memberFiles, bundle.memberDigests);
  const ca = writeRoleFiles(caRoot, bundle.caFiles, bundle.caDigests);
  const trust = writeRoleFiles(trustRoot, bundle.caAnchorFiles, bundle.caAnchorDigests);
  assert.ok(!pathInside(fs.realpathSync(ca), fs.realpathSync(trust)), "IIS CA trust delivery landed inside the CA role directory");
  return Object.freeze({ member, ca, trust });
}

module.exports = { prepareSignedIisRoleProvisioning, deliverSignedIisPreparedRoles, ROLE_ROOTS };
