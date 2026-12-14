"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { CA_READER_SCRIPT, CA_SOURCE_NAMES } = require("../store-native-reader-process.cjs");
const { IIS_CA_ROLE_MODULE, prepareSignedIisCaReaderSources, readSignedIisCaReaderCapsule } =
  require("./prepare-signed-iis-ca-reader-sources.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const fileNames = [CA_READER_SCRIPT, ...CA_SOURCE_NAMES];
const record = inventory => {
  const inventoryBytes = Buffer.from(JSON.stringify(inventory));
  return { inventoryBytes, inventorySha256: hash(inventoryBytes) };
};

function fixture() {
  const files = new Map(fileNames.map(name => [name, Buffer.from("unit test data for " + name)]));
  const inventory = { scope: "store-controlled-ca-product-capsule-source-bytes-v1", sourceCommit: "a".repeat(40),
    overlayTree: "b".repeat(40), readerScriptSha256: hash(files.get(CA_READER_SCRIPT)),
    sources: Object.fromEntries(CA_SOURCE_NAMES.map(name => [name, hash(files.get(name))])),
    sourceFileSha256: { ...Object.fromEntries(fileNames.map(name => [name, hash(files.get(name))])),
      "channel.json": "c".repeat(64), "StoreCaObservationServer.psm1": "d".repeat(64) } };
  return { files, inventory };
}

test("IIS CA source preparation reuses the exact stock reader and native source set only", () => {
  const { files, inventory } = fixture();
  const reads = [];
  const prepared = prepareSignedIisCaReaderSources({ ...record(inventory), readSource(name, limit) {
    reads.push(name);
    assert.equal(limit, 32768);
    return files.get(name);
  } });
  assert.deepEqual(reads, fileNames);
  assert.deepEqual(prepared.files, files);
  assert.equal(prepared.readback.readerScriptSha256, inventory.readerScriptSha256);
  assert.equal(prepared.readback.nativeAdmission, false);
  assert.equal(prepared.readback.qualificationPassed, false);
});

test("IIS CA source preparation refuses foreign, ambiguous or partial stock reader evidence", () => {
  const { files, inventory } = fixture();
  const args = { ...record(inventory), readSource: name => files.get(name) };
  assert.throws(() => prepareSignedIisCaReaderSources({ ...args, inventorySha256: "0".repeat(64) }), /stock CA inventory/);
  assert.throws(() => prepareSignedIisCaReaderSources({ ...args, ...record({ ...inventory, sources: {} }) }));
  const mixed = { ...inventory, readerScriptSha256: "0".repeat(64) };
  assert.throws(() => prepareSignedIisCaReaderSources({ ...args, ...record(mixed) }), /CA reader inventory differs/);
  for (const substitute of [undefined, Buffer.from("foreign bytes"), Buffer.alloc(32769)]) {
    assert.throws(() => prepareSignedIisCaReaderSources({ ...args, readSource: name =>
      name === CA_READER_SCRIPT ? substitute : files.get(name) }), /CA reader source bytes differ/);
  }
});

test("IIS CA capsule uses the stock ZIP filename rules while pinning the original Windows sources", () => {
  const { files, inventory } = fixture();
  const moduleBytes = Buffer.from("test-only module bytes");
  files.set(IIS_CA_ROLE_MODULE, moduleBytes);
  function archiveFor(entries, lowerCase = true) {
    const input = JSON.stringify([...entries].map(([name, bytes]) => [lowerCase ? name.toLowerCase() : name, bytes.toString("base64")]));
    return execFileSync(process.platform === "win32" ? "python" : "python3", ["-I", "-c",
      "import io,json,sys,zipfile,base64\nb=io.BytesIO()\nwith zipfile.ZipFile(b,'w') as z:\n for n,data in json.load(sys.stdin): z.writestr(n,base64.b64decode(data))\nsys.stdout.buffer.write(b.getvalue())"],
    { input, timeout: 10000 });
  }
  const archive = archiveFor(files);
  const args = { archive, archiveSha256: hash(archive), sources: inventory.sources,
    readerScriptSha256: inventory.readerScriptSha256, roleModuleSha256: hash(moduleBytes) };
  assert.deepEqual(readSignedIisCaReaderCapsule(args), files);
  const mixedCase = archiveFor(files, false);
  assert.throws(() => readSignedIisCaReaderCapsule({ ...args, archive: mixedCase, archiveSha256: hash(mixedCase) }),
    /Artifact ZIP refused/);
  const incomplete = archiveFor([...files].filter(([name]) => name !== IIS_CA_ROLE_MODULE));
  assert.throws(() => readSignedIisCaReaderCapsule({ ...args, archive: incomplete, archiveSha256: hash(incomplete) }),
    /role module inventory required/);
  assert.throws(() => readSignedIisCaReaderCapsule({ ...args, readerScriptSha256: "0".repeat(64) }),
    /capsule member differs/);
});
