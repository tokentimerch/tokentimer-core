"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { createHash, createPublicKey, KeyObject, X509Certificate } = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");
const { promisify } = require("node:util");

const {
  readStoreControlledCaBaseline,
  validateStoreControlledCaCampaign,
  verifyStoreControlledCaEvidence,
  verifyStoreControlledCaPendingSequence,
} = require("../../../infra/certops-adcs/store-controlled-ca-evidence.cjs");
const { retainCaExportBytes } = require("./certops-adcs-store-ca-exports");
const { openStoreCaRecoveryExportVerifier, storeCaExportPhases } = require("../../../infra/certops-adcs/store-controlled-ca-export-review.cjs");
const { extractSpkiFromCsr, pemToDer } = require("../../../packages/agent/src/issuers/der-extensions");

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
  return { bytes: reloaded };
}

// The caller supplies its original private retention and installed-product
// driver. Product code returns { result, expected }, with
// public artifact digests from the original operation. This adds CA evidence
// to that result and leaves its independent service/key assertions in place.
async function observeStoreControlledCaAction({
  campaign, scenario, evidenceDirectory, nativeRetention, perform, signal, execFileImpl = runFile,
}) {
  assert.equal(typeof perform, "function");
  campaign = Object.freeze({ ...campaign });
  validateStoreControlledCaCampaign(campaign, scenario);
  const remaining = campaign.expiresUnixMs - requireLive(campaign, signal);
  const lease = AbortSignal.timeout(Math.min(0x7fffffff, remaining));
  const active = signal ? AbortSignal.any([lease, signal]) : lease;
  let directory;
  if (nativeRetention === undefined) {
    assert.ok(path.isAbsolute(evidenceDirectory), "A protected absolute evidence directory is required");
    directory = await fs.realpath(evidenceDirectory);
    assert.ok((await fs.lstat(evidenceDirectory)).isDirectory(), "Original private evidence directory required");
  } else {
    assert.equal(evidenceDirectory, undefined, "Select the original retention channel before capture");
    nativeRetention = Object.freeze({ ...nativeRetention });
  }
  async function captureAndReopen(phase, cursor) {
    const bytes = await captureCa(campaign, phase, cursor, active, execFileImpl);
    if (directory !== undefined) return retainCa(directory, phase, bytes);
    try {
      return await retainCaExportBytes({ ...nativeRetention, bytes, signal: active });
    } catch {
      throw new Error("The original CA export could not be reopened through native retention (" + phase + ")");
    }
  }
  const before = await captureAndReopen("before", "0");
  let cursor;
  try {
    cursor = readStoreControlledCaBaseline({ campaign, scenario, before: before.bytes });
  } catch {
    throw new Error("Controlled CA baseline was not valid");
  }
  const startedUnixMs = requireLive(campaign, active);
  const { result, expected } = await perform({ signal: active });
  const completedUnixMs = requireLive(campaign, active);
  const after = await captureAndReopen("after", cursor);

  let ca;
  try {
    ca = verifyStoreControlledCaEvidence({
      campaign, scenario, expected, before: before.bytes, after: after.bytes, execution: { startedUnixMs, completedUnixMs },
    });
  } catch {
    // Assertion diagnostics can include private CA rows. Both exact exports
    // are already in the caller's private evidence directory.
    throw new Error("Controlled CA evidence did not match the observed product action");
  }
  if (nativeRetention !== undefined) {
    assert.notEqual(before.receiptId, after.receiptId, "Two original CA export receipts are required");
    ca.beforeReceiptId = before.receiptId;
    ca.afterReceiptId = after.receiptId;
  }
  requireLive(campaign, active);
  return { result, ca, capturedCuts: { campaign, scenario, expected, execution: { startedUnixMs, completedUnixMs },
    before: before.bytes, after: after.bytes } };
}

// The protected recovery driver supplies the admitted CA capture call and the
// independently verified product identity. This joins evidence only and does
// not activate, interrupt or authorize recovery.
function readRetainedStoreCaRecoveryExport(frame) {
  assert.ok(Buffer.isBuffer(frame) && frame.length > 2 && frame.length <= (400 << 10));
  const end = 2 + frame.readUInt16BE();
  assert.ok(end > 2 && end < frame.length && end <= 4098, "Invalid retained CA export envelope bounds");
  const header = frame.subarray(2, end);
  const envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(header));
  const { receiptBase64, signatureBase64 } = envelope;
  assert.ok(typeof receiptBase64 === "string" && typeof signatureBase64 === "string" &&
    header.equals(Buffer.from(JSON.stringify({ receiptBase64, signatureBase64 }))));
  return { bytes: frame.subarray(end), envelope };
}

function readOriginalStoreCaCsr(enrollment, requestId) {
  assert.equal(enrollment.kind, "valid", "The original enrollment journal is required");
  const { journal, artifacts } = enrollment;
  assert.match(requestId, /^[1-9][0-9]{0,9}$/);
  assert.ok(Number(requestId) <= 2147483647);
  assert.equal(sha256(artifacts.csrPem), journal.csrSha256, "The original CSR bytes changed");
  const der = pemToDer(artifacts.csrPem);
  const key = createPublicKey({ key: extractSpkiFromCsr(der), type: "spki", format: "der" });
  const spki = key.export({ type: "spki", format: "der" });
  const spkiSha256 = sha256(spki);
  assert.equal(spkiSha256, journal.csrSpkiSha256, "The original CSR key differs from the journal");
  return { spki, identity: { requestId: Number(requestId), csrSha256: sha256(der), spkiSha256 } };
}

function readOriginalStoreCaPendingIdentity({ enrollment, requestId }) {
  const { identity } = readOriginalStoreCaCsr(enrollment, requestId);
  assert.equal(enrollment.journal.state, "pending", "The original RequestId must still be pending");
  assert.equal(String(enrollment.journal.requestId), requestId, "The original pending RequestId differs");
  return Object.freeze(identity);
}

function readOriginalStoreCaRecoveryIdentity({ fault, enrollment, observedRequestId, subject }) {
  const requestId = String(observedRequestId);
  const { spki, identity } = readOriginalStoreCaCsr(enrollment, requestId);
  const { journal, artifacts } = enrollment;
  assert.equal(journal.state, "installing");
  assert.match(fault.snapshotSha256, /^[a-f0-9]{64}$/);
  for (const field of ["jobId", "containerName", "snapshotSha256", "csrSpkiSha256"]) {
    assert.equal(journal[field], fault[field], "The retained original enrollment identity changed");
  }
  for (const id of [fault.requestId, journal.requestId]) {
    if (id != null) assert.equal(String(id), requestId, "The observed CA RequestId differs from the original enrollment");
  }
  const leaf = new X509Certificate(artifacts.leafPem);
  const certificateSha256 = sha256(leaf.raw);
  assert.equal(certificateSha256, fault.fingerprintSha256, "The original leaf bytes changed");
  assert.ok(leaf.publicKey.export({ type: "spki", format: "der" }).equals(spki), "The original leaf key differs");
  assert.equal(leaf.checkHost(subject), subject, "The original leaf is outside the reviewed CA campaign");
  return Object.freeze({ ...identity, certificateSha256 });
}

function openRetainedStoreCaRecoveryProof({ scenario = "recover-issued", ...options }) {
  assert.ok(scenario === "recover-issued" || scenario === "proof-only", "Expected an issued product CA export scenario");
  return openRetainedStoreCaProof({ ...options, scenario });
}

function openRetainedStoreCaPendingProof(options) {
  return openRetainedStoreCaProof({ ...options, scenario: "approve-pending" });
}

function openRetainedStoreCaProof({ captureOriginal, nativeRetention, scenario, ...review }) {
  assert.equal(typeof captureOriginal, "function");
  assert.equal(typeof nativeRetention?.retention?.writeAndFlush, "function");
  assert.equal(typeof nativeRetention?.retention?.readBack, "function");
  nativeRetention = Object.freeze({ ...nativeRetention });
  const campaign = Object.freeze({ ...review.campaign });
  validateStoreControlledCaCampaign(campaign, scenario);
  const pendingApproval = scenario === "approve-pending";
  const sourceScenario = pendingApproval ? scenario : "recover-issued";
  const phases = storeCaExportPhases(sourceScenario);
  if (pendingApproval) {
    const supplied = nativeRetention.publicKey;
    const custodyKey = supplied instanceof KeyObject ? supplied : createPublicKey(supplied);
    assert.ok(custodyKey.type === "public" && custodyKey.asymmetricKeyType === "ed25519");
    assert.equal(sha256(custodyKey.export({ type: "spki", format: "der" })), nativeRetention.storeId,
      "Original pending export custody key differs");
    assert.notEqual(nativeRetention.storeId, review.signerSpkiSha256, "CA source and custody must be independent");
  }
  const expected = Object.freeze({ ...review.expected });
  const stop = new AbortController();
  const signal = AbortSignal.any([review.signal, stop.signal]);
  const verifier = openStoreCaRecoveryExportVerifier({ ...review, signal, campaign, expected, scenario: sourceScenario });
  const captures = [];
  let busy = false;

  return Object.freeze({
    async capture(phase) {
      signal.throwIfAborted();
      assert.ok(!busy && captures.length < phases.length, "The original CA capture is unavailable");
      assert.equal(phase, phases[captures.length], "Unexpected CA recovery proof phase");
      busy = true;
      try {
        const challenge = verifier.nextChallenge();
        const { bytes, envelope } = await captureOriginal(challenge, { signal });
        const receipt = verifier.verify({ bytes, envelope });
        const signed = Buffer.from(JSON.stringify(envelope));
        assert.ok(signed.length <= 4096, "Bounded signed CA export receipt required");
        const header = Buffer.alloc(2);
        header.writeUInt16BE(signed.length);
        const framed = Buffer.concat([header, signed, bytes]);
        const reopened = await retainCaExportBytes({ ...nativeRetention, bytes: framed, signal });
        const reference = Object.freeze({ receiptId: reopened.receiptId, contentSha256: sha256(reopened.bytes) });
        const retained = readRetainedStoreCaRecoveryExport(reopened.bytes);
        assert.equal(sha256(retained.bytes), receipt.contentSha256);
        captures.push({ reference, bytes: retained.bytes, observedUnixMs: receipt.observedUnixMs });
        return reference;
      } catch {
        stop.abort();
        throw new Error("The original CA recovery export could not be verified and retained (" + phase + ")");
      } finally { busy = false; }
    },
    complete(execution, { includeVerifiedTime = false, readCapturedCuts } = {}) {
      signal.throwIfAborted();
      assert.ok(!busy && captures.length === phases.length, pendingApproval
        ? "Three original CA pending exports are required" : "Two original CA recovery exports are required");
      assert.ok((review.now ?? Date.now)() < campaign.expiresUnixMs, "Original CA recovery lease elapsed");
      const [before, second, third] = captures;
      let issued;
      try {
        assert.equal(new Set(captures.map(capture => capture.reference.receiptId)).size, captures.length,
          "Distinct CA recovery export references required");
        if (pendingApproval) {
          // The product caller supplies the installed leaf from the independently
          // inspected Store, after checking its original signed job and claim.
          assert.ok(expected.certificateSha256 === undefined || expected.certificateSha256 === execution.certificateSha256);
          const requestId = verifyStoreControlledCaPendingSequence({ campaign,
            expected: { ...expected, certificateSha256: execution.certificateSha256 }, before: before.bytes,
            afterRestart: second.bytes, after: third.bytes });
          return Object.freeze({ requestId, before: before.reference, afterRestart: second.reference, after: third.reference });
        }
        const after = second;
        const observed = verifyStoreControlledCaEvidence({ campaign, scenario, expected, execution,
          before: before.bytes, after: after.bytes });
        issued = {
          publicResult: { requestId: observed.requestId, before: before.reference, after: after.reference,
            ...(includeVerifiedTime && { afterObservedUnixMs: after.observedUnixMs }) },
          cuts: { campaign, scenario, expected, execution, before: before.bytes, after: after.bytes },
        };
      } catch {
        throw new Error(pendingApproval ? "The retained CA exports did not verify the original pending request"
          : "The two retained CA exports did not verify the original issued recovery");
      } finally {
        captures.length = 0;
        stop.abort();
      }
      if (typeof readCapturedCuts === "function") readCapturedCuts(issued.cuts);
      return Object.freeze(issued.publicResult);
    },
  });
}

module.exports = { observeStoreControlledCaAction, openRetainedStoreCaRecoveryProof, readOriginalStoreCaRecoveryIdentity,
  openRetainedStoreCaPendingProof, readOriginalStoreCaPendingIdentity, readRetainedStoreCaRecoveryExport };
