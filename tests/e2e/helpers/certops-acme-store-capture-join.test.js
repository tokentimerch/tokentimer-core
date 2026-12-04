"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { CANDIDATE_SHA256, nativeCounts } = require("./certops-adcs-store-native-cng.fixture");
const { verifyAcmeOriginalCutDrainage, checkAcmeCapturedCounts, verifyAcmeFaultBoundary } =
  require("./certops-acme-store-capture-join");
const { qualifyCrashRecovery } = require("./certops-acme-store-native-qualification");

const sha = value => createHash("sha256").update(value).digest("hex");
const vm = "11111111-1111-4111-8111-111111111111";
const caVm = "22222222-2222-4222-8222-222222222222";
const runId = "1".repeat(32);
const captureId = "a".repeat(32);
const now = Date.parse("2026-12-04T12:00:00Z");
const acmeBinding = {
  scope: "certops-acme-retention-binding-v1", archiveSha256: CANDIDATE_SHA256, preparationSha256: sha("preparation"),
  requestSha256: sha("approved request"), workflowCommit: "2".repeat(40), receiverRunId: "120", receiverAttempt: "1",
  subscriptionId: "33333333-3333-4333-8333-333333333333", resourceGroup: "tt-certops-100-1",
  memberVmId: vm, controllerVmId: caVm, createdUnixMs: now - 60000, expiresUnixMs: now + 60000,
};
const processBinding = {
  archiveSha256: acmeBinding.archiveSha256, preparationSha256: acmeBinding.preparationSha256,
  collectorSha256: sha("collector fixture"), observationRunId: runId, captureId, expiresUnixMs: acmeBinding.expiresUnixMs,
};
const host = { image: "C:\\TokenTimer\\agent.exe", pid: 51, createdFileTime: "01dbffffffffffff", sid: "S-1-5-18" };
const worker = { image: "C:\\TokenTimer\\node.exe", pid: 52, createdFileTime: "01dc000000000000", sid: "S-1-5-18" };
const measured = (hostLifetime, workerLifetime) => ({
  scope: "acme-store-signed-installed-readback", memberVmId: vm, archiveSha256: CANDIDATE_SHA256,
  service: { hostLifetime, workerLifetime },
});
const original = measured(host, worker);
const recovered = measured({ ...host, pid: 53, createdFileTime: "01dc000000000006" },
  { ...worker, pid: 54, createdFileTime: "01dc000000000007" });
const checkpoint = (orders, keygens, accepts) => ({ ...nativeCounts({ captureId, keygens, accepts }), orders });

test("raw CNG capture is cumulative and belongs to the measured Windows lifetimes", () => {
  const input = {
    acmeBinding, original, recovered, before: checkpoint(0, 0, 0), atFault: checkpoint(1, 1, 0), after: checkpoint(1, 1, 1),
    drained: { captureId, memberVmId: vm, archiveSha256: CANDIDATE_SHA256,
      expiresUnixMs: acmeBinding.expiresUnixMs, latestExitFileTime: "01dc000000000004" },
  };
  assert.doesNotThrow(() => checkAcmeCapturedCounts(input));
  assert.throws(() => checkAcmeCapturedCounts({ ...input, after: { ...input.after, cngEvidence: undefined } }), /Raw CNG evidence/);
  assert.throws(() => checkAcmeCapturedCounts({ ...input, recovered: { ...recovered, memberVmId: caVm } }), /member VM changed/);
  assert.throws(() => checkAcmeCapturedCounts({ ...input, drained: { ...input.drained, latestExitFileTime: "01dc000000000009" } }),
    /cannot begin before drainage/);
  const foreign = structuredClone(input);
  for (const snapshot of [foreign.atFault, foreign.after]) {
    for (const event of snapshot.cngEvidence.events) {
      if (event.evidence?.pid === worker.pid) event.evidence.createdFileTime = "01dc000000000002";
    }
  }
  assert.throws(() => checkAcmeCapturedCounts(foreign), /measured SCM lifetime/);
});

test("same member and lease are required before an original signed ETW cut can be reopened", async () => {
  const spki = Buffer.from("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  const pem = "-----BEGIN PUBLIC KEY-----\n" + spki.toString("base64") + "\n-----END PUBLIC KEY-----\n";
  const input = {
    acmeBinding, processBinding, installed: original, etwAnchor: { observationRunId: runId,
      computer: "fixture", afterOrdinal: "0", sessionGuid: vm },
    etwPublicKey: pem, drainagePublicKey: pem, etwSpkiSha256: sha(spki), drainageSpkiSha256: sha(spki),
    signal: new AbortController().signal, now,
  };
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input, processBinding: { ...processBinding, expiresUnixMs: now } }),
    /another ACME preparation or lease/);
  assert.throws(() => verifyAcmeOriginalCutDrainage(input), /Exact original ETW bytes/);
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input, etwFinal: { windowBytes: Buffer.from("{}"),
    signedReceipt: { receiptBase64: Buffer.from("{}").toString("base64"), signatureBase64: Buffer.alloc(64).toString("base64") } } }),
  /Untrusted Store review receipt/);
  await assert.rejects(qualifyCrashRecovery(), /real observation and action drainage are not qualified/);
});

test("the two fault boundaries distinguish refused delivery from durable-leaf evidence", () => {
  const publicLeaf = fs.readFileSync(path.join(__dirname, "../../../packages/agent/src/verify/fixtures/leaf.crt.pem"), "utf8");
  const fingerprintSha256 = sha(new X509Certificate(publicLeaf).raw);
  const dnsName = "tt-acme-" + "a".repeat(24) + ".lab.test";
  const expectedJobId = vm, expectedRequestSha256 = sha("request fixture"), claimId = caVm;
  const filetime = milliseconds => ((BigInt(milliseconds) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
  const order = { source: "isolated-ca-proxy", dnsName, coverageComplete: true, ordersForDns: 1,
    finalizedOrdersForDns: 1, orderId: sha("order"), fingerprintSha256 };
  const drained = { memberVmId: vm, archiveSha256: CANDIDATE_SHA256, expiresUnixMs: acmeBinding.expiresUnixMs,
    interruptionFileTime: filetime(now + 1000) };
  const common = { acmeBinding, drained, dnsName, order, expectedJobId, expectedRequestSha256,
    store: { status: "absent", fingerprintSha256 } };
  const before = { ...common, phase: "after-finalization-before-save",
    journal: { jobId: expectedJobId, requestSha256: expectedRequestSha256, state: "submitting" },
    transport: { certificateDeliveryRestored: false, fingerprintSha256, orderId: order.orderId, refusedAtUnixMs: now,
      refusedIssuedCertificate: 1, deliveredIssuedCertificate: 0 } };
  const after = { ...common, phase: "after-save-upload-lost",
    journal: { ...before.journal, state: "issued", certificatePem: publicLeaf },
    originalClaim: { jobId: expectedJobId, claimId, requestSha256: expectedRequestSha256 },
    transport: { deliveryRestored: false, fingerprintSha256, evidenceSha256: sha("refusal fixture"), refusedAtUnixMs: now,
      jobId: expectedJobId, claimId, refusedEvidence: 1, forwardedEvidence: 0, mismatchedResults: 0 } };
  assert.doesNotThrow(() => verifyAcmeFaultBoundary(before));
  assert.doesNotThrow(() => verifyAcmeFaultBoundary(after));
  assert.throws(() => verifyAcmeFaultBoundary({ ...before, journal: after.journal }));
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, store: { ...after.store, status: "complete" } }), /be absent before acceptance/);
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, evidenceSha256: undefined } }), /original rejected evidence bytes/);
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, claimId: vm } }));
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, refusedAtUnixMs: now + 1001 } }),
    /before its native interruption/);
});
