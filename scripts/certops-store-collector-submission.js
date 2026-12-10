"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { createHash } = require("node:crypto");
const artifactZip = require("./certops-artifact-zip.cjs");
const { verifyReceipts } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { prepareCollectorSubmission, collectorReviewKeySha256, packageCollectorReview } =
  require("../infra/certops-adcs/store-collector-review.cjs");

const utf8 = new TextDecoder("utf-8", { fatal: true });

function readBounded(file, maxBytes) {
  const descriptor = fs.openSync(file, "r");
  try {
    const stat = fs.fstatSync(descriptor);
    assert.ok(stat.isFile() && stat.size > 0 && stat.size <= maxBytes);
    const bytes = Buffer.alloc(stat.size);
    assert.equal(fs.readSync(descriptor, bytes, 0, bytes.length), bytes.length);
    assert.equal(fs.readSync(descriptor, Buffer.alloc(1), 0, 1), 0);
    return bytes;
  } finally { fs.closeSync(descriptor); }
}

function readPreparationArchive(file, digest) {
  const archive = readBounded(file, 64 * 1024);
  assert.equal(createHash("sha256").update(archive).digest("hex"), digest, "Exact preparation ZIP digest required");
  return artifactZip.read(archive);
}

function main([mode, ...args], now = Date.now()) {
  if (mode === "key") {
    assert.equal(args.length, 1);
    return { algorithm: "Ed25519", spkiSha256: collectorReviewKeySha256(utf8.decode(readBounded(args[0], 4096))) };
  }
  if (mode === "package") {
    assert.equal(args.length, 4);
    const [receipt, signature, publicKey, expectedKeySha256] = args;
    return packageCollectorReview({ receipt: readBounded(receipt, 8192), signature: readBounded(signature, 64),
      publicKey: utf8.decode(readBounded(publicKey, 4096)), expectedKeySha256 });
  }
  assert.equal(mode, "prepare");
  assert.equal(args.length, 5);
  const [coordinates, registration, preparation, collector, procedure] = args;
  const { context, build, registrationZipSha256, preparationZipSha256 } =
    JSON.parse(utf8.decode(readBounded(coordinates, 8192)));
  const prepared = verifyReceipts(readPreparationArchive(registration, registrationZipSha256),
    readPreparationArchive(preparation, preparationZipSha256), context, now);
  return prepareCollectorSubmission({ prepared, build, now,
    archive: readBounded(collector, artifactZip.LIMIT), procedure: readBounded(procedure, 1024 * 1024) });
}

if (require.main === module) {
  const [mode] = process.argv.slice(2);
  try {
    const output = main(process.argv.slice(2));
    process.stdout.write(Buffer.isBuffer(output) ? output : JSON.stringify(output) + "\n");
  } catch {
    const refusal = {
      key: "Expected an Ed25519 public key in SPKI PEM format.",
      package: "Collector review refused. Check the approved key fingerprint, exact receipt bytes and detached signature.",
      prepare: "Collector receipt refused. Check the reviewed artifact and preparation digests, procedure and live lease.",
    };
    console.error(Object.hasOwn(refusal, mode) ? refusal[mode] : "Expected prepare, key or package mode.");
    process.exitCode = 1;
  }
}

module.exports = { main };
