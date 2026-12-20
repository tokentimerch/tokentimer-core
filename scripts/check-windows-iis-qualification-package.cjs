"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {
  DEFAULT_INPUT_PATH,
  readAndValidateManifest,
  renderGeneratedModule,
} = require("../packages/agent/scripts/build-qualified-capabilities.js");

const capability = "windows-material-iis-v1";

function checkOverlay(packageRoot, baseline) {
  assert.ok(!baseline.includes(capability), "IIS qualification requires the standard manifest to keep the capability closed");
  const capabilityDir = path.join(packageRoot, "src", "capabilities");
  const actual = readAndValidateManifest(path.join(capabilityDir, "qualified-capabilities.json"));
  assert.deepEqual(actual, [...baseline, capability], "IIS qualification must add exactly one capability to the standard manifest");
  const generated = fs.readFileSync(path.join(capabilityDir, "qualified-capabilities.generated.js"), "utf8");
  assert.equal(generated, renderGeneratedModule(actual), "Packaged IIS capability module differs from the verified manifest");
  return actual;
}

if (require.main === module) {
  const [packageRoot, receiptPath] = process.argv.slice(2);
  const { GITHUB_SHA: sourceSha, TT_ARCHIVE_SHA256: archiveSha256 } = process.env;
  assert.match(sourceSha || "", /^[a-f0-9]{40}$/);
  assert.match(archiveSha256 || "", /^[a-f0-9]{64}$/);
  const qualified = checkOverlay(packageRoot, readAndValidateManifest(DEFAULT_INPUT_PATH));
  fs.writeFileSync(receiptPath, JSON.stringify({
    schemaVersion: 1,
    profile: "windows-material-iis-qualification",
    sourceSha,
    archiveSha256,
    capabilities: qualified,
  }, null, 2) + "\n", { flag: "wx" });
}

module.exports = { checkOverlay };
