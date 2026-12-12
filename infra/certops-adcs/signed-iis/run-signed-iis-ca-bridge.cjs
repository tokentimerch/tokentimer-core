"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { measureRegularFile } = require("../../../scripts/certops-adcs-store-media-preflight");
const { createSignedIisCaObservation } = require("./signed-iis-ca-observation.cjs");
const { readStoreCollectorFrames } = require("../store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("../store-native-proof-review.cjs");

const ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca";
// Independent of ROOT so the anchor cannot be forged by the CA role data it validates.
const TRUST_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca-trust";
const TRUST_ANCHOR_SCHEMA = "signed-iis-ca-trust-anchor-v1";
const SHA = /^[a-f0-9]{64}$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
const read = (name, limit) => {
  assert.equal(fs.realpathSync(ROOT).toLowerCase(), ROOT.toLowerCase(), "Original IIS CA directory required");
  const file = path.join(ROOT, name);
  const stat = fs.lstatSync(file);
  assert.ok(stat.isFile() && stat.nlink === 1 && fs.realpathSync(file).toLowerCase() === file.toLowerCase(),
    "Original IIS CA role file required");
  return measureRegularFile(file, limit, true);
};

function loadSignedIisCaBridgeInputs(read) {
  const role = parse(read("bridge-role.json", 16384).bytes);
  assert.equal(role.scope, "signed-iis-ca-bridge-role-v1");
  const names = { manifestRecord: "receiver-manifest.json", originRecord: "receiver-readback.json",
    intakePlan: "intake-plan.json", memberIntake: "member-intake.json" };
  const memberRecords = Object.fromEntries(Object.entries(names).map(([key, file]) => {
    const record = read(file, 16384);
    assert.equal(record.sha256, role.records[key]);
    return [key, { bytes: record.bytes, sha256: record.sha256 }];
  }));
  memberRecords.inventoryRecord = read("admitted-inventory.json", 16 * 1024 * 1024);
  assert.equal(memberRecords.inventoryRecord.sha256, role.records.inventoryRecord);
  const sourceReview = parse(read("source-review.json", 16384).bytes);
  const auditManifest = read("audit-role.json", 16384).bytes;
  return { role, memberRecords, sourceReview, auditManifest };
}

function pathInside(parent, child) {
  const rel = path.win32.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.win32.isAbsolute(rel));
}

function assertCaRoleCannotSupplyPins(caRoot, pins, trustBytes) {
  const needles = pins.map(pin => Buffer.from(pin));
  const walk = dir => {
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name);
      const stat = fs.lstatSync(file);
      if (name.toLowerCase() === "ca-trust.json" || name.toLowerCase() === "ca-trust" || stat.isSymbolicLink()) {
        throw new Error("CA role directory cannot supply the IIS trust pins");
      }
      if (stat.isDirectory()) {
        const real = fs.realpathSync(file);
        if (real.toLowerCase() !== file.toLowerCase() || !pathInside(caRoot, real)) {
          throw new Error("CA role directory cannot supply the IIS trust pins");
        }
        walk(file);
        continue;
      }
      assert.ok(stat.isFile() && stat.nlink === 1 &&
        fs.realpathSync(file).toLowerCase() === file.toLowerCase() && stat.size <= 16 * 1024 * 1024,
      "CA role directory cannot supply the IIS trust pins");
      const bytes = fs.readFileSync(file);
      if (bytes.equals(trustBytes) || needles.some(pin => bytes.includes(pin))) {
        throw new Error("CA role directory cannot supply the IIS trust pins");
      }
    }
  };
  walk(caRoot);
}

// The sibling file is the continuation admission. The expected approval SPKI
// is the pin the member caller already passed into readIisContinuationPermit.
function loadIndependentCaTrust(expectedApprovalSpkiSha256) {
  assert.equal(typeof expectedApprovalSpkiSha256, "string", "IIS continuation approval pin required");
  assert.match(expectedApprovalSpkiSha256, SHA, "IIS continuation approval pin required");
  const trustRoot = fs.realpathSync(TRUST_ROOT);
  assert.equal(trustRoot.toLowerCase(), TRUST_ROOT.toLowerCase(), "Independent IIS CA trust directory required");
  const caRoot = fs.realpathSync(ROOT);
  assert.equal(caRoot.toLowerCase(), ROOT.toLowerCase(), "Original IIS CA directory required");
  assert.ok(!pathInside(caRoot, trustRoot) && !pathInside(trustRoot, caRoot),
    "Independent IIS CA trust directory must differ from the CA role directory");
  const file = path.join(TRUST_ROOT, "ca-trust.json");
  const stat = fs.lstatSync(file);
  const fileReal = fs.realpathSync(file);
  assert.ok(stat.isFile() && stat.nlink === 1 && !stat.isSymbolicLink() && fileReal.toLowerCase() === file.toLowerCase() &&
    !pathInside(caRoot, fileReal), "Independent IIS CA trust anchor file required");
  const measured = measureRegularFile(file, 65536, true);
  const anchor = parse(measured.bytes);
  assert.ok(anchor && typeof anchor === "object" && !Array.isArray(anchor) &&
    measured.bytes.equals(Buffer.from(JSON.stringify(anchor))), "Exact compact IIS CA trust anchor JSON required");
  assert.equal(anchor.schema, TRUST_ANCHOR_SCHEMA, "Independent IIS CA trust anchor scope differs");
  assert.deepEqual(Object.keys(anchor).sort(), ["admission", "approvalPublicKey", "caTrustBase64", "caTrustSha256", "schema"],
    "Independent IIS CA trust anchor shape differs");
  assert.deepEqual(Object.keys(anchor.admission).sort(), ["receiptBase64", "signatureBase64"],
    "Independent IIS CA trust anchor admission shape differs");
  const permit = readSignedReview({ receiptBase64: anchor.admission.receiptBase64,
    signatureBase64: anchor.admission.signatureBase64, publicKey: anchor.approvalPublicKey });
  assert.equal(permit.schema, "signed-iis-native-continuation-admission-v1",
    "Independent IIS CA trust anchor admission scope differs");
  assert.equal(anchor.caTrustSha256, permit.caTrustSha256, "IIS CA trust anchor differs from the continuation admission");
  assert.match(anchor.caTrustSha256, SHA, "Independent IIS CA trust anchor pin shape differs");
  const trustBytes = Buffer.from(anchor.caTrustBase64, "base64");
  assert.ok(trustBytes.length > 0 && trustBytes.length <= 16384 && trustBytes.toString("base64") === anchor.caTrustBase64 &&
    sha256(trustBytes) === permit.caTrustSha256, "IIS CA trust anchor differs from the continuation admission");
  const trust = parse(trustBytes);
  assert.ok(trust && typeof trust === "object" && !Array.isArray(trust) &&
    trustBytes.equals(Buffer.from(JSON.stringify(trust))), "Exact compact IIS CA trust JSON required");
  const fields = ["sourceReviewerPublicKey", "sourceReviewerSpkiSha256", "collectorReviewerSpkiSha256",
    "retentionSpkiSha256", "priorStoreCutSignerSpkiSha256"];
  assert.deepEqual(Object.keys(trust).sort(), fields.sort(), "Independent IIS CA trust anchor shape differs");
  const pins = [trust.sourceReviewerSpkiSha256, trust.collectorReviewerSpkiSha256,
    trust.retentionSpkiSha256, trust.priorStoreCutSignerSpkiSha256];
  for (const pin of pins) assert.match(pin, SHA, "Independent IIS CA trust anchor pin shape differs");
  assert.equal(new Set(pins).size, pins.length, "Independent IIS CA trust anchor roles must stay distinct");
  const approvalSpki = sha256(readReviewKey(anchor.approvalPublicKey).export({ type: "spki", format: "der" }));
  assert.equal(approvalSpki, expectedApprovalSpkiSha256, "IIS approval key differs from its trusted pin");
  assert.ok(!pins.includes(approvalSpki), "Continuation approval must remain independent of native roles");
  const key = readReviewKey(trust.sourceReviewerPublicKey);
  assert.equal(sha256(key.export({ type: "spki", format: "der" })), trust.sourceReviewerSpkiSha256,
    "Independent IIS CA trust anchor source reviewer identity diverged");
  assert.ok(!readReviewKey(anchor.approvalPublicKey).equals(key),
    "Continuation approval must remain independent of native roles");
  assertCaRoleCannotSupplyPins(caRoot, [...pins, trust.sourceReviewerPublicKey], trustBytes);
  return Object.freeze(trust);
}

async function run() {
  assert.equal(process.platform, "win32");
  assert.equal(process.argv.length, 3, "IIS continuation approval pin required");
  const trust = loadIndependentCaTrust(process.argv[2]);
  const { memberRecords, sourceReview, auditManifest } = loadSignedIisCaBridgeInputs(read);
  const stop = new AbortController();
  let state, identity;
  const write = value => new Promise((resolve, reject) =>
    process.stdout.write(JSON.stringify(value) + "\n", error => error ? reject(error) : resolve()));
  try {
    for await (const { action, endpoint, request } of readStoreCollectorFrames(process.stdin)) {
      identity = endpoint;
      if (action === "start" && !state && request === null) {
        state = createSignedIisCaObservation({ memberRecords, sourceReview, trust, auditManifest,
          readEndpointIdentity: () => identity, signal: stop.signal });
        await write(await state.start());
      } else if (action === "read" && state) {
        const { bytes, throughRecordId } = await state.read(request);
        await write({ throughRecordId, bytesBase64: bytes.toString("base64") });
      } else if (action === "stop" && state && request === null) {
        await write({ stopped: await state.stop() });
        return;
      } else throw new Error("Original IIS CA bridge action refused");
    }
    throw new Error("Original IIS CA bridge closed before Stop");
  } finally { stop.abort(); }
}

if (require.main === module) run().catch(() => { process.exitCode = 1; });
module.exports = { loadSignedIisCaBridgeInputs, loadIndependentCaTrust, TRUST_ANCHOR_SCHEMA };
