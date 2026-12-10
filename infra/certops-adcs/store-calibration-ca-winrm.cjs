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
  caVmId, caEntrySha256, transport = "credential", productCampaign, productScenario = "recover-issued",
  restartMemberMachineSid }) {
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
  assert.ok(productScenario === "recover-issued" || productScenario === "approve-pending", "Unknown approved CA product scenario");
  assert.ok(productScenario === "recover-issued" || productCampaign, "Original pending CA manifest required");
  const args = ["-ExpectedCaVmId", caVmId, "-ExpectedEntrySha256", caEntrySha256];
  if (restartMemberMachineSid !== undefined) {
    assert.equal(transport, "kerberos-member");
    assert.equal(productCampaign, undefined, "Fresh CA transport is audit-only");
    assert.match(restartMemberMachineSid, /^S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}$/);
    const descriptor = {
      caVmId, entrySha256: caEntrySha256, preparationSha256: binding.preparationSha256,
      memberMachineSid: restartMemberMachineSid, lifetimeId, baselineSha256, signerSpkiSha256,
    };
    args.push("-RestartBindingBase64", Buffer.from(JSON.stringify(descriptor)).toString("base64"));
  }
  if (productCampaign !== undefined) {
    assert.equal(transport, "kerberos-member", "Original CA product exports require the restricted Kerberos session");
    const { validateStoreControlledCaCampaign } = require("./store-controlled-ca-evidence.cjs");
    productCampaign = Object.freeze({ ...productCampaign });
    validateStoreControlledCaCampaign(productCampaign, productScenario);
    assert.equal(productCampaign.caVmId, caVmId, "Original CA product VM differs");
    assert.equal(productCampaign.expiresUnixMs, binding.expiresUnixMs, "Original CA product lease differs");
    const now = Date.now();
    assert.ok(productCampaign.notBeforeUnixMs <= now && now < binding.expiresUnixMs, "Original CA product lease is inactive");
    args.push("-ProductManifestSha256", productCampaign.manifestSha256);
    if (productScenario === "approve-pending") args.push("-ProductScenario", productScenario);
  }
  const command = path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = transport === "kerberos-member" ? "store-calibration-ca-winrm-restricted.ps1" : "store-calibration-ca-winrm.ps1";
  const child = spawn(command, ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, script), ...args],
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
      assert.ok(pending && received.length + data.length <= MAX_FRAME + 2);
      received = Buffer.concat([received, data]);
      const end = received.indexOf(10);
      if (end < 0) return;
      assert.equal(end, received.length - 1, "Unexpected CA frame after the original response");
      const payloadEnd = received[end - 1] === 13 ? end - 1 : end;
      assert.ok(payloadEnd > 0 && payloadEnd <= MAX_FRAME);
      const response = new TextDecoder("utf-8", { fatal: true }).decode(received.subarray(0, payloadEnd));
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
  let channel = Promise.resolve();
  function exchange(frame, active, limit = 4096) {
    assert.ok(typeof frame === "string" && Buffer.byteLength(frame) < limit && !/[\r\n]/.test(frame));
    // Audit challenges and CertView export blocks share the original pipe.
    const exchangeFrame = channel.then(async () => {
      active.throwIfAborted();
      assert.equal(pending, undefined);
      const response = Promise.withResolvers();
      pending = response;
      child.stdin.write(frame + "\n");
      const reply = await beforeAbort(active, () => response.promise);
      active.throwIfAborted();
      return reply;
    });
    channel = exchangeFrame.catch(() => {});
    return beforeAbort(active, () => exchangeFrame);
  }
  let productRecovery;
  try {
    const hello = JSON.parse(await beforeAbort(AbortSignal.any([live, AbortSignal.timeout(18000)]), () => readiness.promise));
    assert.deepEqual(hello, { type: "ready", lifetimeId, baselineSha256, signerSpkiSha256 });
    if (productCampaign !== undefined) {
      const { openStoreCaProductExportCapture } = require("./store-controlled-ca-recovery-port.cjs");
      const captureOriginal = openStoreCaProductExportCapture({ binding, campaign: productCampaign, lifetimeId, signal: live,
        scenario: productScenario,
        async exchange(frame, { signal: active }) {
          try {
            return await exchange(frame, active);
          } catch (error) { fail("Original CA export transport was lost"); throw error; }
        } });
      productRecovery = Object.freeze({ binding, campaign: productCampaign, scenario: productScenario,
        auditBinding: Object.freeze({ ...auditBinding }), baselineSha256, publicKey, signerSpkiSha256, captureOriginal });
    }
  } catch (error) {
    fail("Original CA did not arm");
    try { await release(); }
    catch (releaseError) { throw new AggregateError([error, releaseError], "Original CA startup and drainage failed"); }
    throw error;
  }

  return Object.freeze({
    lifetimeId, baselineSha256, key: publicKey, signal: live, ready: Promise.resolve(),
    ...(productRecovery && { productRecovery, captureOriginal: productRecovery.captureOriginal }),
    async read(request, { signal: challengeSignal }) {
      const active = AbortSignal.any([live, challengeSignal]);
      try {
        assert.equal(last, undefined, "Previous original CA cut was not verified");
        assert.deepEqual(request.binding, binding);
        assert.equal(request.source, "ca");
        assert.equal(request.lifetimeId, lifetimeId);
        const packet = JSON.parse(await exchange(JSON.stringify(request), active));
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
    async attestOperationWindow(request, { signal: challengeSignal } = {}) {
      const active = challengeSignal ? AbortSignal.any([live, challengeSignal]) : live;
      try {
        const packet = JSON.parse(await exchange(JSON.stringify({ type: "attest-window", request }), active, MAX_FRAME));
        assert.equal(packet.type, "attest-window");
        const attested = readSignedReview({ ...packet.envelope, publicKey });
        assert.equal(attested.schema, "certops-adcs-proof-only-operation-binding-v1");
        assert.equal(attested.source, "ca");
        return packet.envelope;
      } catch (error) { fail("Original CA operation window attestation was lost"); throw error; }
    },
    release,
  });
}

module.exports = { openStoreCalibrationCaWinRmReader };
