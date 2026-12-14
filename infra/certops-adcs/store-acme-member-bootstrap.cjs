"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { win32 } = require("node:path");
const { isDeepStrictEqual } = require("node:util");
const { verifyAcmeRecipientReadback } = require("./store-acme-receiver-recipient.cjs");

const HASH = /^[a-f0-9]{64}$/;
const ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const decode = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function exact(record, keys) {
  assert.ok(record && typeof record === "object" && !Array.isArray(record));
  assert.deepEqual(Object.keys(record).sort(), [...keys].sort(), "Unexpected ACME bootstrap record fields");
}

function runtimePins(request, observed, runDirectory) {
  exact(request, ["node", "python"]);
  exact(observed, ["node", "python"]);
  const result = {};
  for (const name of ["node", "python"]) {
    const pin = request[name], seen = observed[name];
    exact(pin, ["archiveSha256", "executableSha256"]);
    exact(seen, ["archiveSha256", "executableSha256", "path"]);
    assert.match(pin.archiveSha256, HASH);
    assert.match(pin.executableSha256, HASH);
    assert.equal(seen.archiveSha256, pin.archiveSha256, "Original ACME runtime archive differs");
    assert.equal(seen.executableSha256, pin.executableSha256, "Original ACME runtime executable differs");
    assert.ok(win32.isAbsolute(seen.path), "An original absolute ACME runtime path is required");
    assert.equal(win32.normalize(seen.path), seen.path);
    assert.equal(win32.basename(seen.path), name + ".exe");
    assert.match(win32.relative(runDirectory, seen.path), /^tools\\(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\\)*(?:node|python)[.]exe$/);
    if (name === "python") assert.equal(seen.path, win32.join(runDirectory, "tools", "python", "python.exe"),
      "Original protected CPython image path differs");
    result[name] = Object.freeze({ path: seen.path, sha256: pin.executableSha256 });
  }
  return Object.freeze(result);
}

function verifyAcmeMemberBootstrap(raw, { approval, receiver, request, now }) {
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= 16384);
  const bootstrap = decode(raw);
  exact(bootstrap, ["scope", "requestSha256", "receiverRunId", "receiverAttempt", "preparationSha256",
    "memberVmId", "expiresAt", "windowsBuild", "architecture", "runDirectory", "recipient", "runtime"]);
  for (const [key, value] of Object.entries({ scope: "acme-store-member-bootstrap-readback-v1",
    requestSha256: approval.manifestSha256, receiverRunId: approval.runId, receiverAttempt: approval.attempt,
    preparationSha256: receiver.preparationSha256, memberVmId: receiver.memberVmId, expiresAt: receiver.expiresAt,
    windowsBuild: "20348", architecture: "x64" })) assert.equal(bootstrap[key], value, "ACME bootstrap differs for " + key);
  assert.equal(win32.dirname(bootstrap.runDirectory), ROOT);
  assert.match(win32.basename(bootstrap.runDirectory), /^run-[a-f0-9]{32}$/);
  const recipient = bootstrap.recipient;
  const manifest = verifyAcmeRecipientReadback(recipient, request, approval, now);
  return { recipient, manifest, runtime: runtimePins(request.runtime, bootstrap.runtime, bootstrap.runDirectory),
    runDirectory: bootstrap.runDirectory };
}

function projectionFor(bootstrapBytes, { recipient }, reviewed, knownPublicRun) {
  const projection = {
    scope: "acme-store-member-bootstrap-public-v1",
    verdict: "bootstrap-readback-verified",
    bootstrapSha256: sha256(bootstrapBytes),
    recipientSha256: recipient.recipientSha256,
  };
  if (knownPublicRun !== undefined) {
    exact(knownPublicRun, ["runId", "attempt"]);
    assert.equal(knownPublicRun.runId, reviewed.approval.runId);
    assert.equal(knownPublicRun.attempt, reviewed.approval.attempt);
    Object.assign(projection, { receiverRunId: knownPublicRun.runId, receiverAttempt: knownPublicRun.attempt });
  }
  return Object.freeze(projection);
}

function projectAcmeStoreBootstrap(bootstrapBytes, reviewed, knownPublicRun) {
  return projectionFor(bootstrapBytes, verifyAcmeMemberBootstrap(bootstrapBytes, reviewed), reviewed, knownPublicRun);
}

function verifyAcmeStoreBootstrapProjection(projection, originalBytes, reviewed, knownPublicRun) {
  const member = verifyAcmeMemberBootstrap(originalBytes, reviewed);
  assert.ok(isDeepStrictEqual(projection, projectionFor(originalBytes, member, reviewed, knownPublicRun)),
    "Public ACME projection differs from the original privately retained bootstrap");
  return member;
}

module.exports = { projectAcmeStoreBootstrap, verifyAcmeStoreBootstrapProjection };
