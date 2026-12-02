"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");
const { promisify } = require("node:util");

const {
  readStoreControlledCaBaseline,
  validateStoreControlledCaCampaign,
  verifyStoreControlledCaEvidence,
} = require("../../../infra/certops-adcs/store-controlled-ca-evidence.cjs");

const runFile = promisify(execFile);
const captureScript = path.resolve(__dirname, "../../../infra/certops-adcs/read-store-controlled-ca-snapshot.ps1");
const MAX_EXPORT = 2 * 1024 * 1024;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function requireLive(campaign, signal) {
  signal?.throwIfAborted();
  const now = Date.now();
  assert.ok(Number.isSafeInteger(campaign.notBeforeUnixMs) && Number.isSafeInteger(campaign.expiresUnixMs) &&
    campaign.notBeforeUnixMs <= now && now < campaign.expiresUnixMs,
    "Controlled CA action is outside the approved campaign window");
  return now;
}

async function captureCa(campaign, phase, cursor, signal, execute) {
  const remaining = campaign.expiresUnixMs - requireLive(campaign, signal);
  let result;
  try {
    result = await execute("powershell.exe", [
      "-NoProfile", "-NonInteractive", "-File", captureScript,
      "-Phase", phase, "-ManifestSha256", campaign.manifestSha256,
      "-ExpectedCaVmId", campaign.caVmId, "-Subject", campaign.subject,
      "-ExpiresUnixMs", String(campaign.expiresUnixMs), "-AfterRecordId", cursor,
    ], { windowsHide: true, encoding: "buffer", timeout: Math.min(60000, remaining), maxBuffer: MAX_EXPORT, signal });
  } catch {
    // Native command failures may carry the entire private stdout and stderr.
    throw new Error("The private CA snapshot command failed (" + phase + ")");
  }
  requireLive(campaign, signal);
  assert.ok(Buffer.isBuffer(result.stdout) && result.stdout.length > 0 && result.stdout.length <= MAX_EXPORT,
    "Missing bounded private CA snapshot");
  return result.stdout;
}

async function retainCa(directory, phase, bytes) {
  const destination = path.join(directory, "controlled-ca-" + phase + ".json");
  const file = await fs.open(destination, "wx", 0o600);
  try {
    await file.writeFile(bytes);
    await file.sync();
  } finally {
    await file.close();
  }
  const reloaded = await fs.readFile(destination);
  assert.ok(reloaded.equals(bytes), "The retained private CA export changed");
  return sha256(reloaded);
}

// The caller owns the already private evidence directory and the actual
// installed-product driver. Product code returns { result, expected }, with
// public artifact digests from the original operation. This adds CA evidence
// to that result and leaves its independent service/key assertions in place.
async function observeStoreControlledCaAction({
  campaign, scenario, evidenceDirectory, perform, signal, execFileImpl = runFile,
}) {
  assert.equal(typeof perform, "function");
  assert.ok(path.isAbsolute(evidenceDirectory), "A protected absolute evidence directory is required");
  campaign = Object.freeze({ ...campaign });
  validateStoreControlledCaCampaign(campaign, scenario);
  const remaining = campaign.expiresUnixMs - requireLive(campaign, signal);
  const lease = AbortSignal.timeout(Math.min(0x7fffffff, remaining));
  const active = signal ? AbortSignal.any([lease, signal]) : lease;
  const directory = await fs.realpath(evidenceDirectory);
  assert.ok((await fs.lstat(evidenceDirectory)).isDirectory(), "Original private evidence directory required");
  const before = await captureCa(campaign, "before", "0", active, execFileImpl);
  const beforeSha256 = await retainCa(directory, "before", before);
  let cursor;
  try {
    cursor = readStoreControlledCaBaseline({ campaign, scenario, before });
  } catch {
    throw new Error("Controlled CA baseline was not valid");
  }
  const startedUnixMs = requireLive(campaign, active);
  const { result, expected } = await perform({ signal: active });
  const completedUnixMs = requireLive(campaign, active);
  const after = await captureCa(campaign, "after", cursor, active, execFileImpl);
  const afterSha256 = await retainCa(directory, "after", after);

  let ca;
  try {
    ca = verifyStoreControlledCaEvidence({
      campaign, scenario, expected, before, after, execution: { startedUnixMs, completedUnixMs },
    });
  } catch {
    // Assertion diagnostics can include private CA rows. Both exact exports
    // are already in the caller's private evidence directory.
    throw new Error("Controlled CA evidence did not match the observed product action");
  }
  assert.equal(ca.beforeSha256, beforeSha256);
  assert.equal(ca.afterSha256, afterSha256);
  requireLive(campaign, active);
  return { result, ca };
}

module.exports = { observeStoreControlledCaAction };
