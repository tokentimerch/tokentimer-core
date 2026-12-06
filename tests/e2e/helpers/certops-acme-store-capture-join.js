"use strict";

const assert = require("node:assert/strict");
const { createHash, verify, X509Certificate } = require("node:crypto");
const { normalizeBinding } = require("../../../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { normalizeAcmeRetentionBinding } = require("../../../infra/certops-adcs/store-acme-retention-admission.cjs");
const { readReviewKey, readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage } = require("./certops-adcs-store-process-drainage");
const { validateNativeCngEvidence } = require("./certops-adcs-store-native-cng");
const { PHASES, validateCounter } = require("./certops-acme-store-native-qualification");
const { readStoreEnrollment } = require("../../../packages/agent/src/issuers/acme-store-journal");
const { inspectStoreOnlyCertificate } = require("../../../packages/agent/src/windows-cert-store/store-only");

const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const utf8 = new TextDecoder("utf-8", { fatal: true });
const epoch = 11644473600000n;

function sameLifetime(observed, retained) {
  assert.ok(observed?.sid === "S-1-5-18", "The signed Windows service must run under LocalSystem");
  assert.ok(Number.isSafeInteger(observed.pid) && observed.pid > 0 && observed.pid <= 0xffffffff);
  assert.match(observed.createdFileTime, FILETIME);
  assert.ok(BigInt("0x" + observed.createdFileTime) > 0n);
  assert.ok(typeof observed.image === "string" && observed.image.length > 0 && observed.image.length <= 32768);
  if (retained) {
    assert.equal(observed.pid, retained.pid, "Retained Windows PID differs");
    assert.equal(observed.createdFileTime, retained.createdFileTime, "Retained Windows FILETIME differs");
    assert.equal(observed.image.toLowerCase(), retained.image.toLowerCase(), "Retained Windows image differs");
  }
  return observed;
}

function readAdmittedLifetimes(observed, binding) {
  assert.equal(observed.memberVmId, binding.memberVmId, "Original ACME member VM changed");
  assert.equal(observed.archiveSha256, binding.archiveSha256, "Original signed ACME package changed");
  assert.equal(observed.scope, "acme-store-signed-installed-readback");
  const host = sameLifetime(observed.service?.hostLifetime);
  const worker = sameLifetime(observed.service?.workerLifetime);
  assert.notEqual(host.pid, worker.pid);
  assert.ok(BigInt("0x" + worker.createdFileTime) >= BigInt("0x" + host.createdFileTime));
  return { host, worker };
}

function pinPublicKey(publicKey, spkiSha256) {
  assert.match(spkiSha256, HASH);
  assert.equal(sha(readReviewKey(publicKey).export({ type: "spki", format: "der" })), spkiSha256,
    "Original native readback key differs");
}

// Use the original signed ETW final transport reply and the separately
// retained process-witness record. An ETW window returned as a JSON object
// without its original bytes cannot establish custody or a loss-free interval.
function verifyAcmeOriginalCutDrainage({ acmeBinding, processBinding, installed, etwAnchor, etwFinal, drainage,
  etwPublicKey, etwSpkiSha256, drainagePublicKey, drainageSpkiSha256, signal, now = Date.now() }) {
  signal.throwIfAborted();
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  const native = normalizeBinding(processBinding);
  for (const field of ["archiveSha256", "preparationSha256", "expiresUnixMs"]) {
    assert.equal(native[field], binding[field], "Original native cut belongs to another ACME preparation or lease");
  }
  assert.ok(binding.createdUnixMs <= now && now < binding.expiresUnixMs, "Original ACME cut lease expired");
  const { host, worker } = readAdmittedLifetimes(installed, binding);
  pinPublicKey(etwPublicKey, etwSpkiSha256);
  pinPublicKey(drainagePublicKey, drainageSpkiSha256);
  assert.notEqual(etwSpkiSha256, drainageSpkiSha256, "ETW and drainage custody must have independent signers");
  const { key, trace } = bindOriginalStoreReadback({ trace: etwAnchor, observationRunId: native.observationRunId,
    publicKey: drainagePublicKey });
  assert.ok(Buffer.isBuffer(etwFinal?.windowBytes) && etwFinal.windowBytes.length > 0 &&
    etwFinal.windowBytes.length <= 4 * 1024 * 1024, "Exact original ETW bytes are required");
  const receipt = readSignedReview({ ...etwFinal.signedReceipt, publicKey: etwPublicKey });
  assert.match(receipt.nonce, HASH);
  assert.match(receipt.lossFileTime, FILETIME);
  assert.deepEqual(receipt, { scope: "certops-adcs-store-native-process-trace-v1", kind: "final", binding: native,
    anchor: trace, nonce: receipt.nonce, lossFileTime: receipt.lossFileTime, windowSha256: sha(etwFinal.windowBytes) });
  assert.equal(receipt.nonce, etwFinal.expectedNonce, "Original ETW cut challenge differs");

  const { raw, receiptId, nonce, signature, evidenceSha256 } = drainage;
  for (const digest of [receiptId, nonce, evidenceSha256]) assert.match(digest, HASH);
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= (16 << 10));
  assert.equal(sha(raw), evidenceSha256);
  const challenge = Buffer.from(JSON.stringify({ receiptId, storeId: drainageSpkiSha256, nonce, contentSha256: evidenceSha256 }));
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, challenge, key, signature),
    "Original process drainage readback signature is invalid");
  const proof = JSON.parse(utf8.decode(raw));
  const { schema, etw, ...facts } = proof;
  assert.equal(schema, "certops-adcs-store-original-process-drainage-v1");
  const hostCreated = Number(BigInt("0x" + host.createdFileTime) / 10000n - epoch);
  const checked = prepareOriginalStoreDrainage({ witness: { type: "exits", ...facts }, etw, trace,
    candidateArchiveSha256: binding.archiveSha256, captureId: native.captureId,
    serviceProcess: { pid: host.pid, created: new Date(hostCreated).toISOString() } });
  assert.ok(raw.equals(checked), "Retained ACME process drainage bytes differ");
  assert.deepEqual(proof.etw, JSON.parse(utf8.decode(etwFinal.windowBytes)), "Retained drainage and original ETW window differ");
  assert.equal(proof.interruptionFileTime, receipt.lossFileTime, "The authenticated ETW interruption boundary differs");
  sameLifetime(host, proof.handles.host);
  sameLifetime(worker, proof.handles.worker);
  const times = [receipt.lossFileTime, proof.handles.host.exitedFileTime, proof.handles.worker.exitedFileTime];
  for (const time of times) {
    const observed = Number(BigInt("0x" + time) / 10000n - epoch);
    assert.ok(binding.createdUnixMs <= observed && observed <= now && observed < binding.expiresUnixMs,
      "Native interruption or exit is outside the exact lease");
  }
  signal.throwIfAborted();
  return { captureId: native.captureId, archiveSha256: binding.archiveSha256, memberVmId: binding.memberVmId,
    expiresUnixMs: binding.expiresUnixMs, etwSha256: receipt.windowSha256, processDrainSha256: drainage.evidenceSha256,
    interruptionFileTime: receipt.lossFileTime, latestExitFileTime: times.slice(1).sort().at(-1) };
}

function checkAcmeCapturedCounts({ acmeBinding, original, recovered, before, atFault, after, drained }) {
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  assert.match(drained.captureId, ID);
  assert.match(drained.latestExitFileTime, FILETIME);
  assert.equal(drained.memberVmId, binding.memberVmId);
  assert.equal(drained.archiveSha256, binding.archiveSha256);
  assert.equal(drained.expiresUnixMs, binding.expiresUnixMs);
  const first = readAdmittedLifetimes(original, binding);
  const restart = readAdmittedLifetimes(recovered, binding);
  assert.ok(BigInt("0x" + restart.host.createdFileTime) > BigInt("0x" + drained.latestExitFileTime),
    "Recovery cannot begin before drainage of the original Windows processes");
  validateCounter(before, atFault, after);
  let previous;
  for (const [snapshot, pair] of [[before, first], [atFault, first], [after, restart]]) {
    assert.equal(snapshot.captureId, drained.captureId);
    const cng = validateNativeCngEvidence(snapshot, previous);
    assert.equal(cng.candidateSha256, binding.archiveSha256);
    const endOfProbes = cng.events.findIndex(event => event.kind === "baseline") + 1;
    const delta = cng.events.slice(Math.max(endOfProbes, previous?.events.length ?? 0));
    for (const { evidence } of delta) {
      assert.ok([pair.host, pair.worker].some(process =>
        process.pid === evidence.pid && process.createdFileTime === evidence.createdFileTime),
      "Native CNG call does not belong to the measured SCM lifetime");
    }
    previous = cng;
  }
}

// Only the protected Windows caller may hold these role-bound locks. Read
// the machine Store between two reads of the original journal, without
// scheduling a claim or accepting a certificate.
async function observeAcmeHeldStoreCheckpoint({ acmeBinding, installed, jobId, agentId, requestSha256, dnsName,
  stateDir, certificatePem, assertJournalLock, assertMachineStoreLock, signal }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1", "An admitted disposable Windows member is required");
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  readAdmittedLifetimes(installed, binding);
  assert.match(jobId, UUID);
  assert.match(requestSha256, HASH);
  assert.equal(typeof assertJournalLock, "function");
  assert.equal(typeof assertMachineStoreLock, "function");
  const held = () => {
    signal.throwIfAborted();
    const now = Date.now();
    assert.ok(binding.createdUnixMs <= now && now < binding.expiresUnixMs, "Original ACME Store lease expired");
    assertJournalLock();
    assertMachineStoreLock();
  };
  const read = () => readStoreEnrollment({ stateDir, jobId, agentId, assertLock: held });
  const journal = read();
  assert.equal(journal?.requestSha256, requestSha256, "Original durable ACME request changed");
  assert.equal(journal.domainsSha256, sha(JSON.stringify([dnsName])));
  const store = await inspectStoreOnlyCertificate({ certificatePem, containerName: journal.containerName, signal });
  assert.ok(["absent", "complete"].includes(store.status), "Original held machine Store inspection was incomplete");
  assert.deepEqual(read(), journal, "The original durable ACME checkpoint changed during Store inspection");
  held();
  return {
    journal: { jobId, requestSha256, state: journal.state, containerName: journal.containerName,
      csrSpkiSha256: journal.csrSpkiSha256, ...(journal.certificatePem && { certificatePem: journal.certificatePem }) },
    store,
  };
}

// This checks original transport and member observations. The evidence
// collector still has to deliver a held, independent journal/Store readback;
// passing an agent log as an input would not establish that provenance.
function verifyAcmeFaultBoundary({ acmeBinding, drained, phase, dnsName, order, transport, journal, store,
  expectedJobId, expectedRequestSha256, originalClaim }) {
  const binding = normalizeAcmeRetentionBinding(acmeBinding);
  assert.ok(PHASES.includes(phase));
  assert.match(dnsName, /^tt-acme-[a-f0-9]{24}\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/);
  assert.equal(drained.memberVmId, binding.memberVmId);
  assert.equal(drained.archiveSha256, binding.archiveSha256);
  assert.equal(drained.expiresUnixMs, binding.expiresUnixMs);
  assert.match(drained.interruptionFileTime, FILETIME);
  const interrupted = Number(BigInt("0x" + drained.interruptionFileTime) / 10000n - epoch);
  const committed = phase === "after-save-upload-lost" && transport.faultMode === "committed-ack-loss";
  const faultAt = committed ? transport.acknowledgementLostAtUnixMs : transport.refusedAtUnixMs;
  assert.ok(Number.isSafeInteger(faultAt) && binding.createdUnixMs <= faultAt &&
    faultAt <= interrupted && interrupted < binding.expiresUnixMs,
  "Original refusal must be observed in this lease before its native interruption");
  assert.equal(order.dnsName, dnsName);
  assert.equal(order.coverageComplete, true);
  assert.equal(order.ordersForDns, 1);
  assert.equal(order.finalizedOrdersForDns, 1);
  assert.match(order.orderId, HASH);
  assert.match(order.fingerprintSha256, HASH);
  assert.match(expectedJobId, UUID);
  assert.match(expectedRequestSha256, HASH);
  assert.equal(journal.jobId, expectedJobId);
  assert.equal(journal.requestSha256, expectedRequestSha256);
  assert.equal(store.status, "absent", "ACME Store must be absent before acceptance");
  assert.equal(store.fingerprintSha256, order.fingerprintSha256);
  if (phase === "after-finalization-before-save") {
    assert.equal(transport.certificateDeliveryRestored, false);
    assert.equal(journal.state, "submitting");
    assert.equal(journal.certificatePem, undefined);
    assert.equal(transport.fingerprintSha256, order.fingerprintSha256);
    if (order.source === "isolated-ca-proxy") assert.equal(transport.orderId, order.orderId);
    assert.ok(Number.isSafeInteger(transport.refusedIssuedCertificate) && transport.refusedIssuedCertificate > 0);
    assert.equal(transport.deliveredIssuedCertificate, 0);
  } else {
    assert.ok([undefined, "pre-send", "committed-ack-loss"].includes(transport.faultMode));
    assert.equal(transport.deliveryRestored, false);
    assert.equal(originalClaim.jobId, expectedJobId);
    assert.equal(originalClaim.requestSha256, expectedRequestSha256);
    assert.match(originalClaim.claimId, UUID);
    assert.equal(transport.jobId, originalClaim.jobId);
    assert.equal(transport.claimId, originalClaim.claimId);
    assert.equal(journal.state, "issued");
    const certificate = new X509Certificate(journal.certificatePem);
    assert.equal(sha(certificate.raw), order.fingerprintSha256, "Durable ACME leaf differs from original Pebble issuance");
    assert.equal(transport.fingerprintSha256, order.fingerprintSha256);
    assert.match(transport.evidenceSha256, HASH, "The original interrupted evidence digest is required");
    if (committed) {
      assert.equal(transport.refusedEvidence, 0);
      assert.equal(transport.refusedAtUnixMs, undefined);
      assert.equal(transport.enrollmentId, originalClaim.enrollmentId);
      assert.equal(transport.requestSha256, expectedRequestSha256);
      assert.equal(transport.containerName, originalClaim.containerName);
      assert.match(transport.receiptId, UUID);
      assert.match(transport.clientEvidenceId, HASH);
      assert.ok(Number.isSafeInteger(transport.commitObservedAtUnixMs) && binding.createdUnixMs <= transport.commitObservedAtUnixMs &&
        transport.commitObservedAtUnixMs <= faultAt, "ACME acceptance must be committed before the owned ACK cut");
    } else {
      assert.equal(transport.commitObservedAtUnixMs, undefined);
      assert.equal(transport.acknowledgementLostAtUnixMs, undefined);
      assert.ok(Number.isSafeInteger(transport.refusedEvidence) && transport.refusedEvidence > 0);
    }
    assert.equal(transport.forwardedEvidence, committed ? 1 : 0);
    assert.equal(transport.mismatchedResults, 0);
  }
}

module.exports = { readAdmittedLifetimes, verifyAcmeOriginalCutDrainage, checkAcmeCapturedCounts,
  observeAcmeHeldStoreCheckpoint, verifyAcmeFaultBoundary };
