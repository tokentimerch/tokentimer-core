"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { verifyStoreControlledCaEvidence } = require("../infra/certops-adcs/store-controlled-ca-evidence.cjs");
const { observeStoreControlledCaAction } = require("../tests/e2e/helpers/certops-adcs-store-controlled-ca");

// Public-only fixtures from a disposable local issuer. These exercise the
// review code and never represent a native CA or product execution.
const issuerB64 = "MIIBWDCCAQqgAwIBAgIBATAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjArMSkwJwYDVQQDDCBEaXNwb3NhYmxlIENvbnRyb2xsZWQgQ0EgRml4dHVyZTAqMAUGAytlcAMhAOdnqhhXEb5WLHNouEmgKE+HqfIsEAYzAhMj5ud2Gbf1o1MwUTAdBgNVHQ4EFgQUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwHwYDVR0jBBgwFoAUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQAilc5EsmQCRINqlBYMEd4M7qycAVx92h4srjcN9vcFxgElwudKR9dZ9yFcQl8f2RVofy8KGAO0Uf6Bh249+H4L";
const csrB64 = "MIHKMH4CAQAwSzFJMEcGA1UEAwxAY2VydG9wcy1hZGNzLTAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmLXN0b3JlLmV4YW1wbGUudGVzdDAqMAUGAytlcAMhADc/f8TsX1boZ59SXC+IlGhI0WoqkSrBTlSN9BpEth3HoAAwBQYDK2VwA0EAcgK+bmHZlpW/7QbrrlEtBjl0GIWGIaemUPxSIqZFcqLTxsYYvCvxdHD9ShzCiVaZ+AdnfL2Ld6CiGYo73+2EDw==";
const leafB64 = "MIIBZzCCARmgAwIBAgIBAjAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjBLMUkwRwYDVQQDDEBjZXJ0b3BzLWFkY3MtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYtc3RvcmUuZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEANz9/xOxfVuhnn1JcL4iUaEjRaiqRKsFOVI30GkS2HcejQjBAMB0GA1UdDgQWBBTNCXaqdcprEMIZwAqvkaQo/baxUTAfBgNVHSMEGDAWgBS2tg8UfUsZTkLJ3didc6Rgn9jUtjAFBgMrZXADQQDhqWBWDaM5yd42xxZUlAB6slznrmJ6W74JNhlIOMMdgL+zZRH+VZ15naEXypdS1Zgzg3Msudfw2gNTGnhv2BIO";
const caDer = Buffer.from(issuerB64, "base64");
const csrDer = Buffer.from(csrB64, "base64");
const leafDer = Buffer.from(leafB64, "base64");
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const campaign = {
  manifestSha256: "a".repeat(64), caCertificateSha256: sha256(caDer),
  caVmId: "12345678-0000-2222-4444-000000000001",
  subject: "certops-adcs-0123456789abcdef0123456789abcdef-store.example.test",
  notBeforeUnixMs: 100000, expiresUnixMs: 200000,
};
const expected = {
  requestId: 2, csrSha256: sha256(csrDer), certificateSha256: sha256(leafDer),
  spkiSha256: sha256(new X509Certificate(leafDer).publicKey.export({ format: "der", type: "spki" })),
};
const inherited = {
  requestId: 1, commonName: "previous.example.test", requester: "previous", disposition: 20,
  requestSha256: "b".repeat(64), certificateSha256: "c".repeat(64),
  requestDerB64: null, certificateDerB64: null,
};
const owned = {
  requestId: expected.requestId, commonName: campaign.subject, requester: "TTQUAL\\tt-agent$", disposition: 20,
  requestSha256: expected.csrSha256, certificateSha256: expected.certificateSha256,
  requestDerB64: csrB64, certificateDerB64: leafB64,
};
const pending = { ...owned, disposition: 9, certificateSha256: null, certificateDerB64: null };

function auditRequest(recordId, eventId, requestId = expected.requestId) {
  const xml = `<Event><EventData><Data Name="RequestId">${requestId}</Data></EventData></Event>`;
  return { recordId: String(recordId), eventId, requestId, xml, xmlSha256: sha256(xml) };
}

function snapshot(phase, rows, records = []) {
  const startedUnixMs = phase === "before" ? 110000 : 120000;
  return {
    schema: "certops-adcs-store-controlled-ca-snapshot-v1", phase,
    manifestSha256: campaign.manifestSha256, subject: campaign.subject,
    startedUnixMs, observedUnixMs: startedUnixMs + 200,
    ca: {
      config: "tt-ca.lab.certops.test\\TTQualificationRoot", vmId: campaign.caVmId,
      certificateDerB64: issuerB64, pid: 1400, creationFileTime: "134295823317869542",
    },
    audit: {
      enabled: true, policyMask: 3, caFilter: 127, logCreatedFileTime: "134295814355410001",
      oldestRecordId: "7", afterRecordId: "40", throughRecordId: String(40 + records.length), records,
    },
    rows: [inherited, ...rows],
  };
}

function fixture(scenario) {
  const records = {
    issue: [auditRequest(41, 4886), { recordId: "42", eventId: 4688 }, auditRequest(43, 4887)],
    "issue-pending": [auditRequest(41, 4886), auditRequest(42, 4889), auditRequest(43, 4887)],
    "approve-pending": [auditRequest(41, 4887)],
    "proof-only": [{ recordId: "41", eventId: 4688 }],
  };
  return {
    before: snapshot("before", ["issue", "issue-pending"].includes(scenario) ? [] : [scenario === "approve-pending" ? pending : owned]),
    after: snapshot("after", [owned], records[scenario]),
    expected: ["issue", "proof-only"].includes(scenario) ? { ...expected, requestId: undefined } : expected,
    execution: { startedUnixMs: 111000, completedUnixMs: 119000 },
  };
}

function verify(scenario, change = () => {}) {
  const data = structuredClone(fixture(scenario));
  change(data);
  return verifyStoreControlledCaEvidence({
    campaign, scenario, expected: data.expected, execution: data.execution,
    before: Buffer.from(JSON.stringify(data.before)), after: Buffer.from(JSON.stringify(data.after)),
  });
}

test("one immediate issuance and its replay window use CSR/leaf/key correlation without an input RequestId", () => {
  const observed = verify("issue");
  assert.equal(observed.requestId, 2);
  assert.equal(observed.observedNewRequests, 1);
  assert.equal(observed.observedIssuances, 1);
  assert.equal(observed.observedSecurityRecords, 3);
  assert.equal(observed.scope, "store-controlled-lab-ca-observation");
  assert.ok(!("coverageComplete" in observed) && !("noPurgeProven" in observed) && !("noRestoreProven" in observed));
});

test("pending approval issues the original request exactly once, and proof-only does not resubmit", () => {
  const approved = verify("approve-pending");
  assert.equal(approved.observedNewRequests, 0);
  assert.equal(approved.observedIssuances, 1);
  const recovered = verify("proof-only");
  assert.equal(recovered.observedNewRequests, 0);
  assert.equal(recovered.observedIssuances, 0);
});

test("full pending recovery requires the submitted and journaled RequestId through issuance", () => {
  const recovered = verify("issue-pending");
  assert.equal(recovered.requestId, expected.requestId);
  assert.equal(recovered.observedNewRequests, 1);
  assert.equal(recovered.observedIssuances, 1);
  assert.throws(() => verify("issue-pending", ({ expected }) => { delete expected.requestId; }), /Original RequestId/);
  assert.throws(() => verify("issue-pending", ({ after }) => { after.audit.records[1] = auditRequest(42, 4889, 3); }),
    /events do not match/);
});

test("refuses duplicate and foreign additions, removed baseline, or substituted pending RequestId", () => {
  assert.throws(() => verify("issue", ({ after }) => after.rows.push({ ...owned, requestId: 3 })),
    /exactly one final request/);
  assert.throws(() => verify("issue", ({ after }) => after.rows.push({ ...inherited, requestId: 3 })),
    /Unexpected added CA request/);
  assert.throws(() => verify("issue", ({ after }) => after.rows.shift()), /baseline CA request was removed/);
  assert.throws(() => verify("approve-pending", ({ after }) => { after.rows[1].requestId = 3; }),
    /RequestId was replaced/);
});

test("refuses altered audit XML, request-id mismatch, loss, and observed restore or purge", () => {
  assert.throws(() => verify("issue", ({ after }) => { after.audit.records[0].xml += "changed"; }), /XML digest/);
  assert.throws(() => verify("issue", ({ after }) => { after.audit.records[0] = auditRequest(41, 4886, 3); }),
    /events do not match/);
  assert.throws(() => verify("issue", ({ after }) => { after.audit.records.pop(); }), /every record/);
  assert.throws(() => verify("issue", ({ after }) => { after.audit.records[1].recordId = "43"; }), /record gap/);
  for (const eventId of [4878, 4896, 1102]) {
    assert.throws(() => verify("proof-only", ({ after }) => { after.audit.records[0].eventId = eventId; }),
      /Unexpected CA or Security log change/);
  }
});

test("refuses a missing cursor, changed CA lifetime, expired window, or foreign certificate and CSR binding", () => {
  assert.throws(() => verify("issue", ({ after }) => { after.audit.oldestRecordId = "41"; }), /cursor was lost/);
  assert.throws(() => verify("issue", ({ after }) => { after.ca.pid++; }), /original CertSvc process/);
  assert.throws(() => verify("issue", ({ after }) => { after.observedUnixMs = 200000; }), /authorized observation window/);
  assert.throws(() => verify("issue", ({ execution }) => { execution.completedUnixMs = 121000; }), /enclose the measured scenario/);
  assert.throws(() => verify("issue", data => { data.expected.spkiSha256 = "f".repeat(64); }), /product key/);
  assert.throws(() => verify("issue", data => { data.expected.certificateSha256 = "f".repeat(64); }), /product certificate/);
  assert.throws(() => verify("issue", data => { data.expected.csrSha256 = "f".repeat(64); }), /product CSR/);
});

async function fixtureDirectory(t) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "controlled-ca-fixture-"));
  t.after(async () => {
    for (const name of ["controlled-ca-before.json", "controlled-ca-after.json"]) {
      await fs.unlink(path.join(directory, name)).catch(error => {
        if (error.code !== "ENOENT") throw error;
      });
    }
    await fs.rmdir(directory);
  });
  return directory;
}

function fixturePort(scenario) {
  const data = structuredClone(fixture(scenario));
  const calls = [];
  const nativeBytes = new Map();
  const context = { ...campaign, notBeforeUnixMs: Date.now() - 60000, expiresUnixMs: Date.now() + 60000 };
  return {
    data, calls, nativeBytes, context,
    async execFileImpl(file, args, options) {
      assert.equal(file, "powershell.exe");
      assert.match(args[3], /read-store-controlled-ca-snapshot\.ps1$/);
      assert.equal(options.encoding, "buffer");
      const phase = args[args.indexOf("-Phase") + 1];
      assert.equal(args[args.indexOf("-ExpectedCaVmId") + 1], campaign.caVmId);
      assert.equal(args[args.indexOf("-AfterRecordId") + 1], phase === "before" ? "0" : "40");
      options.signal.throwIfAborted();
      calls.push(phase);
      data[phase].startedUnixMs = Date.now();
      data[phase].observedUnixMs = data[phase].startedUnixMs;
      const stdout = Buffer.from(JSON.stringify(data[phase]));
      nativeBytes.set(phase, stdout);
      return { stdout };
    },
  };
}

test("E2E adapter brackets the product and keeps exact guest JSON in private files", async t => {
  const directory = await fixtureDirectory(t);
  const run = fixturePort("issue-pending");
  const { result, ca } = await observeStoreControlledCaAction({
    campaign: run.context, scenario: "issue-pending", evidenceDirectory: directory, execFileImpl: run.execFileImpl,
    async perform({ signal }) {
      assert.ok(!signal.aborted);
      run.calls.push("product");
      assert.deepEqual(await fs.readFile(path.join(directory, "controlled-ca-before.json")), run.nativeBytes.get("before"));
      return { result: { observedKeyPossession: true }, expected: run.data.expected };
    },
  });
  assert.deepEqual(run.calls, ["before", "product", "after"]);
  assert.deepEqual(await fs.readFile(path.join(directory, "controlled-ca-after.json")), run.nativeBytes.get("after"));
  assert.deepEqual(result, { observedKeyPossession: true });
  assert.equal(ca.afterSha256, sha256(run.nativeBytes.get("after")));
  assert.equal(ca.observedIssuances, 1);
  assert.ok(!JSON.stringify(ca).includes(csrB64));
});

test("E2E adapter stops before side effects if the private baseline is foreign", async t => {
  const directory = await fixtureDirectory(t);
  const run = fixturePort("issue");
  run.data.before.ca.vmId = "12345678-0000-2222-4444-000000000002";
  await assert.rejects(observeStoreControlledCaAction({
    campaign: run.context, scenario: "issue", evidenceDirectory: directory, execFileImpl: run.execFileImpl,
    async perform() { assert.fail("Product action must remain gated"); },
  }), /Controlled CA baseline was not valid/);
  assert.deepEqual(run.calls, ["before"]);
});

test("E2E adapter stops after cancellation and keeps only the already retained baseline", async t => {
  const directory = await fixtureDirectory(t);
  const run = fixturePort("issue");
  const end = new AbortController();
  await assert.rejects(observeStoreControlledCaAction({
    campaign: run.context, scenario: "issue", evidenceDirectory: directory, execFileImpl: run.execFileImpl,
    signal: end.signal,
    async perform() { end.abort(new Error("Owned test cancelled")); return { expected: run.data.expected }; },
  }), /Owned test cancelled/);
  assert.deepEqual(run.calls, ["before"]);
  assert.deepEqual(await fs.readdir(directory), ["controlled-ca-before.json"]);
});
