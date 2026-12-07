"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { measureRegularFile } = require("../../../scripts/certops-adcs-store-media-preflight");
const { createSignedIisCaObservation } = require("./signed-iis-ca-observation.cjs");
const { readStoreCollectorFrames } = require("../store-collector-checkpoint-relay.cjs");

const ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca";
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

function loadIndependentCaTrust() {
  throw new Error("Independent IIS CA trust source is not provisioned");
}

async function run() {
  assert.equal(process.platform, "win32");
  assert.equal(process.argv.length, 2);
  const trust = loadIndependentCaTrust();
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
module.exports = { loadSignedIisCaBridgeInputs };
