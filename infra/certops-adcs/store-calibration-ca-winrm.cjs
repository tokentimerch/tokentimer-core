"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const path = require("node:path");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");

const SHA = /^[a-f0-9]{64}$/;
const MAX_FRAME = 45000;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

async function openStoreCalibrationCaWinRmReader({ binding, signal, lifetimeId, baselineSha256, publicKey, auditBinding,
  caVmId, caEntrySha256, transport = "credential" }) {
  assert.equal(process.platform, "win32");
  binding = normalizeBinding(binding);
  assert.match(lifetimeId, /^[a-f0-9]{32}$/);
  assert.match(baselineSha256, SHA);
  assert.match(caVmId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.match(caEntrySha256, SHA);
  assert.equal(auditBinding.lifetimeId, lifetimeId);
  const signerSpkiSha256 = hash(readReviewKey(publicKey).export({ format: "der", type: "spki" }));
  signal.throwIfAborted();
  assert.ok(transport === "credential" || transport === "kerberos-member", "Unknown approved CA reader transport");
  const command = path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = transport === "kerberos-member" ? "store-calibration-ca-winrm-restricted.ps1" : "store-calibration-ca-winrm.ps1";
  const child = spawn(command, ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, script),
    "-ExpectedCaVmId", caVmId, "-ExpectedEntrySha256", caEntrySha256],
    { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const stop = new AbortController();
  const live = AbortSignal.any([signal, stop.signal]);
  const drain = once(child, "close");
  void drain.catch(() => {});
  const readiness = Promise.withResolvers();
  let pending = readiness;
  let received = Buffer.alloc(0);
  let last;
  let releasing;

  function fail(message) {
    if (!stop.signal.aborted) stop.abort(new Error(message));
  }
  child.once("error", () => fail("Original CA transport could not start"));
  child.once("exit", () => fail("Original CA transport ended"));
  child.stdin.on("error", () => fail("Original CA challenge stream was lost"));
  child.stderr.on("error", () => fail("Original CA diagnostic stream was lost"));
  child.stderr.on("data", () => fail("Original CA transport reported a native failure"));
  child.stdout.on("error", () => fail("Original CA response stream was lost"));
  child.stdout.on("data", data => {
    try {
      assert.ok(pending && received.length + data.length <= MAX_FRAME);
      received = Buffer.concat([received, data]);
      const end = received.indexOf(10);
      if (end < 0) return;
      assert.equal(end, received.length - 1, "Unexpected CA frame after the original response");
      const response = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(received.subarray(0, end)));
      const waiter = pending;
      pending = undefined;
      received = Buffer.alloc(0);
      waiter.resolve(response);
    } catch { fail("Invalid original CA channel frame"); }
  });

  function release() {
    return releasing ??= (async () => {
      child.stdin.end();
      const [code] = await beforeAbort(AbortSignal.timeout(8000), () => drain);
      assert.equal(code, 0, "Original CA transport cleanup was not proven");
    })();
  }
  live.addEventListener("abort", () => void release().catch(() => {}), { once: true });
  try {
    const hello = await beforeAbort(AbortSignal.any([live, AbortSignal.timeout(18000)]), () => readiness.promise);
    assert.deepEqual(hello, { type: "ready", lifetimeId, baselineSha256, signerSpkiSha256 });
  } catch (error) { fail("Original CA did not arm"); await release().catch(() => {}); throw error; }

  return {
    lifetimeId, baselineSha256, key: publicKey, signal: live, ready: Promise.resolve(),
    async read(request, { signal: challengeSignal }) {
      const active = AbortSignal.any([live, challengeSignal]);
      try {
        active.throwIfAborted();
        assert.equal(pending, undefined);
        assert.equal(last, undefined);
        assert.deepEqual(request.binding, binding);
        assert.equal(request.source, "ca");
        assert.equal(request.lifetimeId, lifetimeId);
        const response = Promise.withResolvers();
        pending = response;
        child.stdin.write(JSON.stringify(request) + "\n");
        const packet = await beforeAbort(active, () => response.promise);
        assert.equal(packet.type, "cut");
        assert.equal(packet.challenge, request.challenge);
        assert.ok(typeof packet.evidenceBase64 === "string" && packet.evidenceBase64.length <= MAX_FRAME);
        const bytes = Buffer.from(packet.evidenceBase64, "base64");
        assert.equal(bytes.toString("base64"), packet.evidenceBase64);
        const evidenceSha256 = hash(bytes);
        assert.deepEqual(readSignedReview({ ...packet.review, publicKey }),
          { schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256, lostRecords: 0 });
        last = { request, evidenceSha256 };
        return { bytes, review: packet.review };
      } catch (error) { fail("Original CA evidence was lost"); throw error; }
    },
    verifyEvidence(bytes, request, { signal: challengeSignal }) {
      try {
        AbortSignal.any([live, challengeSignal]).throwIfAborted();
        assert.deepEqual(last, { request, evidenceSha256: hash(bytes) });
        const cut = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
        assert.equal(cut.scope, "native-ca-audit-cut-response-v1");
        assert.equal(cut.nativeAdmission, false);
        assert.equal(cut.lifetimeId, lifetimeId);
        assert.equal(cut.nonce, request.challenge);
        assert.equal(cut.sequence, request.sequence);
        assert.equal(cut.originalPid, auditBinding.pid);
        assert.equal(cut.originalCreationFileTime, auditBinding.creationFileTime);
        assert.equal(cut.logCreationUtcTicks, auditBinding.logCreationUtcTicks);
        assert.equal(cut.fileIdentitySha256, auditBinding.fileIdentitySha256);
        last = undefined;
        return true;
      } catch (error) { fail("Original CA audit cut binding changed"); throw error; }
    },
    release,
  };
}

module.exports = { openStoreCalibrationCaWinRmReader };
