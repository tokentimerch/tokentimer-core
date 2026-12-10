"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { holdStoreNativeReaderFiles } = require("../infra/certops-adcs/store-native-reader-process.cjs");

const fixtureBytes = Buffer.from("Benign native reader staging fixture\n");
const digest = createHash("sha256").update(fixtureBytes).digest("hex");

async function fileFixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "store-native-reader-files-"));
  const file = path.join(dir, "reader-input.txt");
  const renamed = path.join(dir, "renamed.txt");
  await fs.writeFile(file, fixtureBytes);
  t.after(async () => {
    await fs.unlink(file).catch(error => { if (error.code !== "ENOENT") throw error; });
    await fs.unlink(renamed).catch(error => { if (error.code !== "ENOENT") throw error; });
    await fs.rmdir(dir);
  });
  return { file, renamed, descriptor: { path: file, sha256: digest, maximumBytes: 1000 } };
}

test("native reader custody holds the exact staged file across its lifetime", { skip: process.platform !== "win32" }, async t => {
  const { file, renamed, descriptor } = await fileFixture(t);
  const controller = new AbortController();
  const held = await holdStoreNativeReaderFiles({ files: [descriptor], signal: controller.signal });
  try {
    assert.equal(held.signal.aborted, false);
    await assert.rejects(fs.rename(file, renamed));
    await assert.rejects(fs.writeFile(file, "Replacement"));
    assert.deepEqual(await fs.readFile(file), fixtureBytes);
  } finally {
    await held.release();
  }
  await fs.rename(file, renamed);
  assert.equal(held.signal.aborted, true);
});

test("native reader custody rejects a changed digest or a dead launch signal", { skip: process.platform !== "win32" }, async t => {
  const { file, renamed, descriptor } = await fileFixture(t);
  const signal = new AbortController().signal;
  await assert.rejects(holdStoreNativeReaderFiles({ files: [{ ...descriptor, sha256: "f".repeat(64) }], signal }),
    /Original native reader file custody ended/);
  await assert.rejects(holdStoreNativeReaderFiles({
    files: [{ ...descriptor, publisherLeafSha256: "a".repeat(64) }], signal,
  }), /Original native reader file custody ended/);
  await assert.rejects(holdStoreNativeReaderFiles({ files: [descriptor], signal: AbortSignal.abort(new Error("Owned launch ended")) }),
    /Owned launch ended/);
  await fs.rename(file, renamed);
});
