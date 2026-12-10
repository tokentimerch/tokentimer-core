"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { CA_READER_SCRIPT, CA_SOURCE_NAMES } = require("../store-native-reader-process.cjs");
const { read: readZip } = require("../../../scripts/certops-artifact-zip.cjs");

const SHA = /^[a-f0-9]{64}$/;
const GIT = /^[a-f0-9]{40}$/;
const LIMIT = 32768;
const MAX_CAPSULE = 73728;
const IIS_CA_ROLE_MODULE = "SignedIisCaObservationServer.psm1";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// Only source bytes are reusable. The IIS CA endpoint and its independent
// signed role admission are prepared separately on the original CA.
function prepareSignedIisCaReaderSources({ inventoryBytes, inventorySha256, readSource }) {
  assert.match(inventorySha256, SHA);
  assert.ok(Buffer.isBuffer(inventoryBytes) && inventoryBytes.length > 0 && inventoryBytes.length <= LIMIT &&
    hash(inventoryBytes) === inventorySha256, "Exact reviewed stock CA inventory required");
  const inventory = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(inventoryBytes));
  assert.equal(inventory?.scope, "store-controlled-ca-product-capsule-source-bytes-v1");
  assert.ok(Buffer.from(JSON.stringify(inventory)).equals(inventoryBytes), "Original canonical CA source inventory required");
  assert.match(inventory.sourceCommit, GIT);
  assert.match(inventory.overlayTree, GIT);
  assert.deepEqual(Object.keys(inventory.sources).sort(), [...CA_SOURCE_NAMES].sort());
  assert.equal(typeof readSource, "function");

  const sources = { ...inventory.sources, [CA_READER_SCRIPT]: inventory.readerScriptSha256 };
  const files = new Map();
  for (const name of [CA_READER_SCRIPT, ...CA_SOURCE_NAMES]) {
    const digest = sources[name];
    assert.match(digest, SHA);
    assert.equal(inventory.sourceFileSha256?.[name], digest, "Reviewed CA reader inventory differs");
    const bytes = readSource(name, LIMIT);
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMIT && hash(bytes) === digest,
      "Reviewed CA reader source bytes differ");
    files.set(name, Buffer.from(bytes));
  }
  return {
    files,
    readback: Object.freeze({ scope: "signed-iis-ca-reader-source-inputs-v1", inventorySha256,
      stockSourceCommit: inventory.sourceCommit, stockSourceTree: inventory.overlayTree,
      readerScriptSha256: inventory.readerScriptSha256,
      sources: Object.freeze({ ...inventory.sources }), nativeAdmission: false, qualificationPassed: false }),
  };
}

// The caller must first verify the original IIS role-source signature and
// extract these pins from the signed record. The stock ZIP reader keeps its
// lower-case entry rules; Windows role files keep their exact source names.
function readSignedIisCaReaderCapsule({ archive, archiveSha256, sources, readerScriptSha256, roleModuleSha256 }) {
  assert.match(archiveSha256, SHA);
  assert.ok(Buffer.isBuffer(archive) && archive.length >= 22 && archive.length <= MAX_CAPSULE &&
    hash(archive) === archiveSha256, "Exact signed IIS CA capsule bytes required");
  assert.deepEqual(Object.keys(sources).sort(), [...CA_SOURCE_NAMES].sort());
  const pins = { ...sources, [CA_READER_SCRIPT]: readerScriptSha256, [IIS_CA_ROLE_MODULE]: roleModuleSha256 };
  const entries = readZip(archive);
  assert.deepEqual([...entries.keys()].sort(), Object.keys(pins).map(name => name.toLowerCase()).sort(),
    "Exact IIS CA reader and role module inventory required");
  return new Map(Object.entries(pins).map(([name, digest]) => {
    assert.match(digest, SHA);
    const bytes = entries.get(name.toLowerCase());
    assert.ok(bytes.length > 0 && bytes.length <= LIMIT && hash(bytes) === digest,
      "Reviewed IIS CA capsule member differs");
    return [name, bytes];
  }));
}

module.exports = { IIS_CA_ROLE_MODULE, prepareSignedIisCaReaderSources, readSignedIisCaReaderCapsule };
