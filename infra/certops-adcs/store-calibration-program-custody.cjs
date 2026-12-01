"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");

const ROLES = ["collector", "processWitness", "scmController"];
const HELPERS = ["processWitness", "scmController"];
const SHA256 = /^[a-f0-9]{64}$/;
const MAX_RECEIPT_BYTES = 4096;
const RECEIPT_SCHEMA = "certops-adcs-store-calibration-helper-build-v1";

function exact(value, fields) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), [...fields].sort());
}

function verifyStoreCalibrationHelperBuildReceipt(raw, role, program) {
  assert.ok(HELPERS.includes(role), "A dedicated Store helper receipt role is required");
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= MAX_RECEIPT_BYTES,
    "A bounded original helper build receipt is required");
  assert.equal(createHash("sha256").update(raw).digest("hex"), program.buildReceiptSha256,
    "The original helper build receipt differs from admission");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const receipt = JSON.parse(text);
  exact(receipt, ["schema", "role", "sourceCommit", "platform", "peSha256", "buildChainId"]);
  const compact = JSON.stringify(receipt);
  assert.ok(text === compact || text === compact + "\n", "Expected compact UTF-8 helper build receipt");
  assert.equal(receipt.schema, RECEIPT_SCHEMA);
  assert.equal(receipt.role, role, "The helper build receipt belongs to a different role");
  assert.match(receipt.sourceCommit, /^[a-f0-9]{40}$/);
  assert.equal(receipt.sourceCommit, program.sourceCommit, "The helper build source differs from admission");
  assert.equal(receipt.platform, "windows/amd64");
  assert.match(receipt.peSha256, SHA256);
  assert.equal(receipt.peSha256, program.binarySha256, "The helper build receipt describes a different PE");
  assert.match(receipt.buildChainId, /^sha256:[a-f0-9]{64}$/);
}

function assertPath(file) {
  assert.match(file, /^[A-Za-z]:\\[^:\\/][^:\\/]*(?:\\[^:\\/]+)*$/, "An exact local staged path is required");
  assert.equal(path.win32.normalize(file), file, "An unambiguous staged path is required");
}

async function holdStoreCalibrationPrograms({ programs, programPaths, helperBuildReceiptPaths, signal }) {
  assert.equal(process.platform, "win32");
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  exact(programs, ROLES);
  exact(programPaths, ROLES);
  exact(helperBuildReceiptPaths, HELPERS);
  const pinnedPaths = Object.freeze({ ...programPaths });
  const request = Object.fromEntries(ROLES.map(role => {
    const file = pinnedPaths[role];
    assertPath(file);
    assert.equal(path.win32.extname(file).toLowerCase(), ".exe");
    const { binarySha256, publisherLeafSha256, buildReceiptSha256 } = programs[role];
    assert.match(binarySha256, SHA256);
    assert.match(publisherLeafSha256, SHA256);
    if (role === "collector") return [role, { path: file, binarySha256, publisherLeafSha256 }];
    const receiptPath = helperBuildReceiptPaths[role];
    assertPath(receiptPath);
    assert.match(buildReceiptSha256, SHA256);
    return [role, { path: file, binarySha256, publisherLeafSha256, receiptPath, receiptSha256: buildReceiptSha256 }];
  }));

  const child = spawn("pwsh.exe", ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "verify-store-calibration-program.ps1")],
  { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const terminal = new AbortController();
  const loss = () => terminal.abort(new Error("Windows Store program custody was lost or refused"));
  const ready = Promise.withResolvers();
  const closed = Promise.withResolvers();
  let releasing;
  let held = false;

  child.once("error", loss);
  child.once("exit", () => { if (!releasing) loss(); });
  child.once("close", (code, signal) => closed.resolve({ code, signal }));
  for (const stream of [child.stdin, child.stdout, child.stderr]) stream.on("error", loss);
  // Windows diagnostics can contain private staging paths.
  child.stderr.on("data", loss);
  void (async () => {
    for await (const frame of readStoreCollectorFrames(child.stdout)) {
      assert.equal(held, false, "Unexpected second Store program custody response");
      exact(frame, ["scope", "receipts"]);
      assert.equal(frame.scope, "store-calibration-programs-held-v1");
      exact(frame.receipts, HELPERS);
      for (const role of HELPERS) {
        const base64 = frame.receipts[role];
        assert.ok(typeof base64 === "string" && base64.length <= Math.ceil(MAX_RECEIPT_BYTES / 3) * 4);
        const raw = Buffer.from(base64, "base64");
        assert.equal(raw.toString("base64"), base64);
        verifyStoreCalibrationHelperBuildReceipt(raw, role, programs[role]);
      }
      held = true;
      ready.resolve();
    }
    if (!releasing) loss();
  })().catch(loss);

  function assertHeld() {
    terminal.signal.throwIfAborted();
    assert.ok(held && !releasing && child.exitCode === null && child.signalCode === null,
      "The original Windows Store program handles must still be held");
  }

  const waitForClose = () => beforeAbort(AbortSignal.timeout(5000), () => closed.promise);
  function release() {
    releasing ??= Promise.resolve().then(async () => {
      child.stdin.end();
      try {
        assert.deepEqual(await waitForClose(), { code: 0, signal: null }, "Store program custody did not close cleanly");
      } catch (error) {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill();
          await waitForClose();
        }
        throw error;
      }
    });
    return releasing;
  }

  const startup = AbortSignal.any([signal, terminal.signal, AbortSignal.timeout(60000)]);
  try {
    await beforeAbort(startup, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(request))));
    await beforeAbort(startup, () => ready.promise);
    startup.throwIfAborted();
    assertHeld();
    return Object.freeze({ programPaths: pinnedPaths, signal: terminal.signal, assertHeld, [Symbol.asyncDispose]: release });
  } catch (error) {
    // A rejected read-only guard owns no launches. Wait for its handles to close.
    child.kill();
    await waitForClose();
    throw error;
  }
}

module.exports = { holdStoreCalibrationPrograms, verifyStoreCalibrationHelperBuildReceipt };
