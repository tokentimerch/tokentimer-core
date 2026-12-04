"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, X509Certificate } = require("node:crypto");
const { extractSpkiFromCsr } = require("../../packages/agent/src/issuers/der-extensions");

const SCHEMA = "certops-adcs-store-controlled-ca-snapshot-v1";
const CA = "tt-ca.lab.certops.test\\TTQualificationRoot";
const REQUESTER = "TTQUAL\\tt-agent$";
const MAX_ROWS = 2048;
const MAX_RECORDS = 4096;
const MAX_PUBLIC_DER = 64 * 1024;
const MAX_EXPORT = 2 * 1024 * 1024;
const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const SUBJECT = /^certops-adcs-(?:[a-f0-9]{10}-[a-z0-9]+|[a-f0-9]{16,32}-store)\.example\.test$/;
const SCENARIOS = Object.freeze({
  issue: { baselineDisposition: null, requests: [4886, 4887] },
  "issue-pending": { baselineDisposition: null, requests: [4886, 4889, 4887] },
  "approve-pending": { baselineDisposition: 9, requests: [4887] },
  "recover-issued": { baselineDisposition: 20, requests: [] },
  "proof-only": { baselineDisposition: 20, requests: [] },
});
const UNEXPECTED_AUDIT = new Set([
  1100, 1101, 1102, 1104, 1108, 4719, 4870, 4875, 4876, 4877, 4878, 4879, 4880, 4881,
  4882, 4884, 4885, 4890, 4891, 4892, 4894, 4895, 4896, 4897, 4899, 4900,
]);
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function decimal(value, label) {
  assert.ok(typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value), label);
  return BigInt(value);
}

function publicDer(value, label) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(MAX_PUBLIC_DER / 3) * 4, label);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= MAX_PUBLIC_DER && bytes.toString("base64") === value, label);
  return bytes;
}

function readRows(rows, subject) {
  assert.ok(Array.isArray(rows) && rows.length <= MAX_ROWS, "A bounded, exhausted CA request view is required");
  const byId = new Map();
  for (const row of rows) {
    assert.ok(Number.isInteger(row.requestId) && row.requestId > 0 && row.requestId <= 2147483647 &&
      !byId.has(row.requestId), "Duplicate or invalid native RequestId");
    assert.ok(Number.isInteger(row.disposition) && row.disposition >= 0 &&
      typeof row.commonName === "string" && row.commonName.length <= 1024 &&
      typeof row.requester === "string" && row.requester.length <= 256, "Malformed native CA request");
    for (const hash of [row.requestSha256, row.certificateSha256]) {
      assert.ok(hash === null || typeof hash === "string" && HASH.test(hash), "Malformed native CA digest");
    }
    if (row.commonName.toLowerCase() === subject) {
      assert.equal(row.requester.toLowerCase(), REQUESTER.toLowerCase(), "Foreign requester for the campaign subject");
    } else {
      assert.equal(row.requestDerB64, null, "Foreign public request bytes in CA export");
      assert.equal(row.certificateDerB64, null, "Foreign public certificate bytes in CA export");
    }
    byId.set(row.requestId, row);
  }
  return byId;
}

function readSnapshot(raw, campaign, phase) {
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= MAX_EXPORT, "Bounded CA export bytes required");
  const cut = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  assert.equal(cut.schema, SCHEMA);
  assert.equal(cut.phase, phase);
  assert.equal(cut.manifestSha256, campaign.manifestSha256, "CA export belongs to another manifest");
  assert.equal(cut.subject, campaign.subject);
  const { startedUnixMs, observedUnixMs, ca, audit, rows } = cut;
  assert.ok(Number.isSafeInteger(startedUnixMs) && Number.isSafeInteger(observedUnixMs) &&
    campaign.notBeforeUnixMs <= startedUnixMs && startedUnixMs <= observedUnixMs &&
    observedUnixMs < campaign.expiresUnixMs && observedUnixMs - startedUnixMs <= 30000,
  "CA export was outside its authorized observation window");

  assert.equal(ca.config, CA);
  assert.equal(ca.vmId, campaign.caVmId, "CA export identifies another VM");
  assert.ok(Number.isInteger(ca.pid) && ca.pid > 0, "Original CertSvc process required");
  decimal(ca.creationFileTime, "Original CertSvc creation time required");
  const certificate = publicDer(ca.certificateDerB64, "Original CA certificate required");
  assert.equal(sha256(certificate), campaign.caCertificateSha256, "CA certificate differs from the manifest");
  const issuer = new X509Certificate(certificate);
  assert.ok(issuer.ca && issuer.raw.equals(certificate), "Malformed original CA certificate");

  assert.equal(audit.enabled, true, "Security log was disabled");
  assert.equal(audit.policyMask, 3, "Certification Services audit policy was not effective");
  assert.equal(audit.caFilter, 127, "CA audit filter was not effective");
  const oldest = decimal(audit.oldestRecordId, "Security log retention is unknown");
  const floor = decimal(audit.afterRecordId, "Security log starting cursor is unknown");
  const tail = decimal(audit.throughRecordId, "Security log tail is unknown");
  decimal(audit.logCreatedFileTime, "Security log identity is unknown");
  assert.ok(oldest <= floor && floor <= tail && tail - floor <= BigInt(MAX_RECORDS),
    "Security log cursor was lost or the window exceeded its bound");
  assert.ok(Array.isArray(audit.records) && BigInt(audit.records.length) === tail - floor,
    "Security log cursor did not return every record in the observed interval");
  const requests = [];
  for (const [index, record] of audit.records.entries()) {
    assert.equal(decimal(record.recordId, "Invalid Security record identifier"), floor + BigInt(index + 1),
      "Security log record gap or replay");
    assert.ok(Number.isInteger(record.eventId) && record.eventId > 0, "Invalid Security event");
    assert.ok(!UNEXPECTED_AUDIT.has(record.eventId), "Unexpected CA or Security log change");
    if (record.eventId >= 4886 && record.eventId <= 4889) {
      assert.ok(Number.isInteger(record.requestId) && record.requestId > 0 &&
        typeof record.xml === "string" && Buffer.byteLength(record.xml) <= 32768 && sha256(record.xml) === record.xmlSha256,
        "Observed CA audit event lacks a native RequestId or XML digest");
      requests.push({ eventId: record.eventId, requestId: record.requestId });
    }
  }
  if (phase === "before") assert.equal(tail, floor, "Baseline must capture its original Security cursor");
  return { cut, issuer, byId: readRows(rows, campaign.subject), requests };
}

function readOwned(row, expected, issuer) {
  assert.ok(row, "Original owned CA request is absent");
  const req = publicDer(row.requestDerB64, "Original public CSR is absent");
  assert.equal(sha256(req), row.requestSha256, "CA CSR export digest differs");
  assert.equal(row.requestSha256, expected.csrSha256, "CA CSR is not the observed product CSR");
  const key = createPublicKey({ key: extractSpkiFromCsr(req), format: "der", type: "spki" });
  const spki = key.export({ format: "der", type: "spki" });
  assert.equal(sha256(spki), expected.spkiSha256, "CSR is not bound to the observed product key");
  if (row.disposition === 9) {
    assert.equal(row.certificateDerB64, null, "Pending request already exposes a leaf");
    assert.equal(row.certificateSha256, null, "Pending request already has a leaf digest");
    return;
  }
  assert.equal(row.disposition, 20, "The original request was not issued");
  const der = publicDer(row.certificateDerB64, "Issued public certificate is absent");
  const leaf = new X509Certificate(der);
  assert.ok(leaf.raw.equals(der) && leaf.checkIssued(issuer) && leaf.verify(issuer.publicKey),
    "The leaf does not verify under the original CA certificate");
  assert.ok(leaf.publicKey.export({ format: "der", type: "spki" }).equals(spki),
    "The issued leaf does not use the original CSR key");
  assert.equal(sha256(der), row.certificateSha256, "CA leaf export digest differs");
  assert.equal(row.certificateSha256, expected.certificateSha256, "CA leaf is not the observed product certificate");
}

function validateStoreControlledCaCampaign(campaign, scenario) {
  assert.match(campaign.manifestSha256, HASH);
  assert.match(campaign.caVmId, UUID);
  assert.match(campaign.caCertificateSha256, HASH);
  assert.match(campaign.subject, SUBJECT);
  assert.ok(Number.isSafeInteger(campaign.notBeforeUnixMs) && Number.isSafeInteger(campaign.expiresUnixMs) &&
    campaign.notBeforeUnixMs < campaign.expiresUnixMs, "Missing controlled campaign observation window");
  assert.ok(typeof scenario === "string" && Object.hasOwn(SCENARIOS, scenario), "Unexpected CA scenario");
  return SCENARIOS[scenario];
}

function ownedRows(snapshot, subject) {
  return [...snapshot.byId.values()].filter(row => row.commonName.toLowerCase() === subject);
}

function verifyBaseline(snapshot, subject, baselineDisposition) {
  const matching = ownedRows(snapshot, subject);
  assert.equal(matching.length, baselineDisposition === null ? 0 : 1,
    "Unexpected baseline request count for the campaign subject");
  if (baselineDisposition !== null) {
    assert.equal(matching[0].disposition, baselineDisposition, "Unexpected original disposition");
  }
  return matching[0];
}

function readStoreControlledCaBaseline({ campaign, scenario, before }) {
  const plan = validateStoreControlledCaCampaign(campaign, scenario);
  const snapshot = readSnapshot(before, campaign, "before");
  verifyBaseline(snapshot, campaign.subject, plan.baselineDisposition);
  return snapshot.cut.audit.throughRecordId;
}

function readStoreControlledCaIssuedCut({ raw, campaign, phase, expected }) {
  validateStoreControlledCaCampaign(campaign, "recover-issued");
  assert.ok(phase === "before" || phase === "after");
  const snapshot = readSnapshot(raw, campaign, phase);
  const row = verifyBaseline(snapshot, campaign.subject, 20);
  assert.equal(row.requestId, expected.requestId, "The original RequestId was replaced");
  readOwned(row, expected, snapshot.issuer);
  const { audit, ca, startedUnixMs, observedUnixMs } = snapshot.cut;
  return { ca, audit, startedUnixMs, observedUnixMs };
}

function readStoreControlledCaPendingCut({ raw, campaign, phase, expected }) {
  assert.ok(phase === "before" || phase === "after-restart" || phase === "after");
  validateStoreControlledCaCampaign(campaign, "approve-pending");
  const issued = phase === "after";
  // The maintained CertView script calls every non-baseline raw cut "after".
  // The source envelope authenticates the exact position in the pending run.
  const snapshot = readSnapshot(raw, campaign, phase === "before" ? "before" : "after");
  const row = verifyBaseline(snapshot, campaign.subject, issued ? 20 : 9);
  assert.equal(row.requestId, expected.requestId, "The original pending RequestId was replaced");
  readOwned(row, { ...expected, certificateSha256: expected.certificateSha256 ?? row.certificateSha256 }, snapshot.issuer);
  assert.deepEqual(snapshot.requests, issued ? [{ eventId: 4887, requestId: row.requestId }] : [],
    "Original CA request activity does not match the pending recovery phase");
  return { ...snapshot.cut, row, byId: snapshot.byId };
}

function verifyStoreControlledCaPendingSequence({ campaign, expected, before, afterRestart, after }) {
  assert.match(expected.certificateSha256, HASH, "The independently observed installed leaf is required");
  const first = readStoreControlledCaPendingCut({ raw: before, campaign, phase: "before", expected });
  const restarted = readStoreControlledCaPendingCut({ raw: afterRestart, campaign, phase: "after-restart", expected });
  const final = readStoreControlledCaPendingCut({ raw: after, campaign, phase: "after", expected });
  for (const [prior, next] of [[first, restarted], [restarted, final]]) {
    assert.deepEqual(next.ca, prior.ca, "The original CertSvc process or CA identity changed");
    assert.equal(next.audit.logCreatedFileTime, prior.audit.logCreatedFileTime, "Security log identity changed");
    assert.equal(next.audit.afterRecordId, prior.audit.throughRecordId, "Pending CA sequence lost the original Security cursor");
    assert.ok(prior.observedUnixMs < next.startedUnixMs, "Pending CA cuts were not ordered");
  }
  assert.deepEqual(restarted.byId, first.byId, "The CA request population changed across the pending restart");
  assert.equal(final.byId.size, restarted.byId.size, "The CA request population changed during pending approval");
  for (const [id, row] of restarted.byId) {
    const expectedRow = id === expected.requestId ? { ...row, disposition: 20,
      certificateDerB64: final.row.certificateDerB64, certificateSha256: final.row.certificateSha256 } : row;
    assert.deepEqual(final.byId.get(id), expectedRow, "A CA request changed outside the original pending issuance");
  }
  return final.row.requestId;
}

// Called with the trusted workflow's campaign tuple and the two retained guest
// exports. It verifies the bounded request and audit deltas in the controlled lab.
function verifyStoreControlledCaEvidence({ campaign, scenario, expected, execution, before, after }) {
  const plan = validateStoreControlledCaCampaign(campaign, scenario);
  for (const hash of [expected.csrSha256, expected.spkiSha256, expected.certificateSha256]) assert.match(hash, HASH);
  if (["approve-pending", "issue-pending", "recover-issued"].includes(scenario) || expected.requestId != null) {
    assert.ok(Number.isInteger(expected.requestId) && expected.requestId > 0, "Original RequestId is required");
  }

  const first = readSnapshot(before, campaign, "before");
  const final = readSnapshot(after, campaign, "after");
  assert.deepEqual(final.cut.ca, first.cut.ca, "The original CertSvc process or CA identity changed");
  assert.ok(Number.isSafeInteger(execution.startedUnixMs) && Number.isSafeInteger(execution.completedUnixMs) &&
    first.cut.observedUnixMs <= execution.startedUnixMs && execution.startedUnixMs <= execution.completedUnixMs &&
    execution.completedUnixMs <= final.cut.startedUnixMs, "CA exports did not enclose the measured scenario");
  assert.equal(final.cut.audit.logCreatedFileTime, first.cut.audit.logCreatedFileTime, "Security log identity changed");
  assert.equal(final.cut.audit.afterRecordId, first.cut.audit.throughRecordId, "The after export did not use the original Security cursor");

  const firstOwned = verifyBaseline(first, campaign.subject, plan.baselineDisposition);
  const finalOwned = ownedRows(final, campaign.subject);
  assert.equal(finalOwned.length, 1, "Expected exactly one final request for the campaign subject");
  const row = finalOwned[0];
  if (expected.requestId != null) {
    assert.equal(row.requestId, expected.requestId, "The original RequestId was replaced");
  }
  if (firstOwned) {
    assert.equal(row.requestId, firstOwned.requestId, "Baseline request does not match the original RequestId");
    readOwned(firstOwned, expected, first.issuer);
  }
  assert.equal(row.disposition, 20, "Expected an issued final request");
  readOwned(row, expected, final.issuer);

  let newRequests = 0;
  for (const [id, finalRow] of final.byId) {
    const previous = first.byId.get(id);
    if (!previous) {
      assert.equal(id, row.requestId, "Unexpected added CA request");
      newRequests++;
    } else if (!(scenario === "approve-pending" && id === row.requestId)) {
      assert.deepEqual(finalRow, previous, "A baseline CA request changed");
    } else {
      assert.equal(finalRow.commonName, previous.commonName, "The pending subject changed");
      assert.equal(finalRow.requester, previous.requester, "The pending requester changed");
    }
  }
  assert.equal(newRequests, plan.baselineDisposition === null ? 1 : 0, "Unexpected new CA request count");
  assert.equal(final.byId.size, first.byId.size + newRequests, "A baseline CA request was removed");
  assert.deepEqual(final.requests, plan.requests.map(eventId => ({ eventId, requestId: row.requestId })),
    "Native request events do not match the observed CA delta");

  return {
    scope: "store-controlled-lab-ca-observation",
    scenario,
    requestId: row.requestId,
    observedNewRequests: newRequests,
    observedIssuances: final.requests.filter(record => record.eventId === 4887).length,
    observedSecurityRecords: final.cut.audit.records.length,
    beforeSha256: sha256(before),
    afterSha256: sha256(after),
  };
}

module.exports = { validateStoreControlledCaCampaign, readStoreControlledCaBaseline, readStoreControlledCaIssuedCut,
  readStoreControlledCaPendingCut, verifyStoreControlledCaPendingSequence, verifyStoreControlledCaEvidence };
