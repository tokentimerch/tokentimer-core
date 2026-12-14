"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { verifyAcmeStoreStaged } = require("./certops-acme-store-media-intake.cjs");
const { measureRegularFile } = require("./certops-adcs-store-media-preflight");

const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const RUN = /^[1-9][0-9]*$/;
const TOOL_MODULE = "github.com/letsencrypt/pebble/v2";
const TOOL_RECEIPT = "pebble-build-receipt.json";
const TOOLS = ["pebble.exe", "pebble-challtestsrv.exe"];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function acmeStorePrivateEntryLimits(version) {
  assert.match(version, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  const stem = `tokentimer-agent-${version}-windows-amd64-qualification-acme-store`;
  return Object.freeze({
    "launcher-policy.json": 16 << 10,
    "tokentimer-agent-launcher.exe": 32 << 20,
    "package-receipt.json": 1 << 20,
    "launcher-receipt.json": 1 << 20,
    [`${stem}.tgz`]: 128 << 20,
    [`${stem}.inventory.json`]: 16 << 20,
    [`${stem}.inventory.json.p7`]: 8 << 20,
    [`${stem}.cdx.json`]: 16 << 20,
    "pebble.exe": 16 << 20,
    "pebble-challtestsrv.exe": 16 << 20,
    [TOOL_RECEIPT]: 16 << 10,
  });
}

function readPebbleBuildReceipt(bytes, entries) {
  const build = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.deepEqual(Object.keys(build).sort(), ["files", "goVersion", "goarch", "goos", "module", "moduleSum", "schema", "version"]);
  assert.equal(build.schema, "certops-pebble-windows-build-v1");
  assert.equal(build.module, TOOL_MODULE);
  assert.equal(build.version, "v2.8.0");
  assert.equal(build.goos, "windows");
  assert.equal(build.goarch, "amd64");
  assert.match(build.goVersion, /^go[0-9]+\.[0-9]+(?:\.[0-9]+)?$/);
  assert.match(build.moduleSum, /^h1:[A-Za-z0-9+/]{43}=$/);
  assert.deepEqual(Object.keys(build.files).sort(), [...TOOLS].sort());
  for (const name of TOOLS) {
    assert.deepEqual(build.files[name], { packagePath: `${TOOL_MODULE}/cmd/${name.slice(0, -4)}`, sha256: entries[name] },
      `Pebble build receipt differs from the reviewed executable: ${name}`);
  }
  return { version: build.version, moduleSum: build.moduleSum, goVersion: build.goVersion,
    fileSha256: Object.fromEntries(TOOLS.map(name => [name, build.files[name].sha256])) };
}

// The approved digests come from protected readback outside the staged media.
function readAcmeStorePrivateManifest({ manifestBytes, approvedManifestSha256, expectedReceiver,
  approvedToolsReceiptSha256, custody, now = Date.now() }) {
  assert.match(approvedManifestSha256, HASH);
  assert.match(approvedToolsReceiptSha256, HASH);
  assert.ok(Buffer.isBuffer(manifestBytes) && manifestBytes.length > 0 && manifestBytes.length <= 16384);
  assert.equal(sha256(manifestBytes), approvedManifestSha256, "Approved ACME private manifest changed");
  const manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes));
  const { memberVmId, preparationSha256, receiverRunId, receiverAttempt, recipientSha256, expiresAt } = expectedReceiver;
  assert.match(memberVmId, UUID);
  for (const value of [recipientSha256, preparationSha256, custody.receiptSha256]) assert.match(value, HASH);
  assert.match(receiverRunId, RUN);
  assert.match(receiverAttempt, RUN);
  assert.ok(now < Date.parse(expiresAt), "The original ACME member lease expired");
  assert.deepEqual(manifest, {
    schema: "certops-acme-store-private-media-v1", memberVmId, preparationSha256, receiverRunId, receiverAttempt, recipientSha256,
    expiresAt, sourceCommit: custody.sourceCommit, version: custody.version, mediaReceiptSha256: custody.receiptSha256,
    toolsReceiptSha256: approvedToolsReceiptSha256, entries: manifest.entries,
  }, "ACME media manifest differs from the approved receiver, media or tools");

  const limits = acmeStorePrivateEntryLimits(custody.version);
  const names = Object.keys(limits).sort();
  assert.deepEqual(Object.keys(manifest.entries).sort(), names, "The exact ACME manifest inventory is required");
  for (const name of names) assert.match(manifest.entries[name], HASH);
  assert.equal(manifest.entries[TOOL_RECEIPT], approvedToolsReceiptSha256, "Pebble receipt is outside the approved tool build");
  return { manifest, limits };
}

// The member must still hold the original files through native signature and installation checks.
function verifyAcmeStorePrivateStage({ stage, custodyBytes, now = Date.now(), ...input }) {
  const { manifest, limits } = readAcmeStorePrivateManifest({ ...input, now });
  const names = Object.keys(limits).sort();
  assert.ok(path.isAbsolute(stage) && fs.lstatSync(stage).isDirectory(), "An original absolute ACME stage is required");
  assert.deepEqual(fs.readdirSync(stage).sort(), names, "The exact ACME stage inventory is required");
  let toolReceiptBytes;
  for (const name of names) {
    const item = measureRegularFile(path.join(stage, name), limits[name], name === TOOL_RECEIPT);
    assert.equal(item.sha256, manifest.entries[name], `Staged ACME entry differs: ${name}`);
    if (name === TOOL_RECEIPT) toolReceiptBytes = item.bytes;
  }
  const tools = readPebbleBuildReceipt(toolReceiptBytes, manifest.entries);
  const media = verifyAcmeStoreStaged(custodyBytes, { ...input.custody, now, packageStage: stage,
    packageReceiptPath: path.join(stage, "package-receipt.json"), launcherReceiptPath: path.join(stage, "launcher-receipt.json"),
    launcherPath: path.join(stage, "tokentimer-agent-launcher.exe") });
  return { scope: "acme-store-private-staged-bytes", manifestSha256: input.approvedManifestSha256,
    preparationSha256: manifest.preparationSha256, memberVmId: manifest.memberVmId, receiverRunId: manifest.receiverRunId,
    receiverAttempt: manifest.receiverAttempt, media, toolsReceiptSha256: manifest.toolsReceiptSha256, tools };
}

module.exports = { acmeStorePrivateEntryLimits, readAcmeStorePrivateManifest, verifyAcmeStorePrivateStage };
