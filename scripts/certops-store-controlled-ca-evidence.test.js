"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { verifyStoreControlledCaEvidence } = require("../infra/certops-adcs/store-controlled-ca-evidence.cjs");
const { openStoreCaRecoveryExportSigner, openStoreCaRecoveryExportVerifier } =
  require("../infra/certops-adcs/store-controlled-ca-export-review.cjs");
const { openStoreCaLocalRecoveryProducer } = require("../infra/certops-adcs/store-controlled-ca-local-producer.cjs");
const { createStoreCaProductExportCommand, openOriginalCaProductExportCommand, openStoreCaProductExportCapture } =
  require("../infra/certops-adcs/store-controlled-ca-recovery-port.cjs");
const { openStoreCaRoleWire } = require("../infra/certops-adcs/run-store-calibration-ca-role.cjs");
const { createStoreCalibrationRetentionRoutes, openStoreCalibrationRetention } =
  require("../infra/certops-adcs/store-calibration-retention.cjs");
const { readNamedStorePhaseEvidence } = require("../tests/e2e/helpers/certops-adcs-store-phase-evidence");
const { observeStoreControlledCaAction, openRetainedStoreCaRecoveryProof, openRetainedStoreCaPendingProof, readOriginalStoreCaRecoveryIdentity,
  readOriginalStoreCaPendingIdentity, readRetainedStoreCaRecoveryExport } =
  require("../tests/e2e/helpers/certops-adcs-store-controlled-ca");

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

test("the CA export identity comes from the original post-accept enrollment and independent CA RequestId", () => {
  const csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + csrB64 + "\n-----END CERTIFICATE REQUEST-----\n";
  const leafPem = new X509Certificate(leafDer).toString();
  const fault = { jobId: "original", containerName: "owned-container", snapshotSha256: "b".repeat(64),
    csrSpkiSha256: expected.spkiSha256, fingerprintSha256: expected.certificateSha256, requestId: undefined };
  const journal = { state: "installing", jobId: fault.jobId, containerName: fault.containerName,
    snapshotSha256: fault.snapshotSha256, csrSpkiSha256: fault.csrSpkiSha256, csrSha256: sha256(csrPem), requestId: 2 };
  const input = { fault, enrollment: { kind: "valid", journal, artifacts: { csrPem, leafPem } },
    observedRequestId: "2", subject: campaign.subject };
  assert.deepEqual(readOriginalStoreCaRecoveryIdentity(input), expected);
  assert.throws(() => readOriginalStoreCaRecoveryIdentity({ ...input, observedRequestId: "3" }), /RequestId differs/);
  assert.throws(() => readOriginalStoreCaRecoveryIdentity({ ...input, fault: { ...fault, jobId: "foreign" } }), /identity changed/);
  assert.throws(() => readOriginalStoreCaRecoveryIdentity({ ...input, enrollment: { ...input.enrollment,
    artifacts: { ...input.enrollment.artifacts, csrPem: csrPem + "\n" } } }), /CSR bytes changed/);
  assert.throws(() => readOriginalStoreCaRecoveryIdentity({ ...input, subject: "foreign.example.test" }), /outside the reviewed/);
});

test("the pending CA selector is bound to the original RequestId and CSR, without a leaf", () => {
  const csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + csrB64 + "\n-----END CERTIFICATE REQUEST-----\n";
  const journal = { state: "pending", requestId: 2, csrSha256: sha256(csrPem), csrSpkiSha256: expected.spkiSha256 };
  const enrollment = { kind: "valid", journal, artifacts: { csrPem } };
  assert.deepEqual(readOriginalStoreCaPendingIdentity({ enrollment, requestId: "2" }), {
    requestId: 2, csrSha256: expected.csrSha256, spkiSha256: expected.spkiSha256,
  });
  assert.throws(() => readOriginalStoreCaPendingIdentity({ enrollment, requestId: "3" }), /RequestId differs/);
  for (const [change, reason] of [[{ state: "issued" }, /must still be pending/], [{ csrSpkiSha256: "0".repeat(64) }, /CSR key differs/]]) {
    assert.throws(() => readOriginalStoreCaPendingIdentity({ enrollment: { ...enrollment, journal: { ...journal, ...change } },
      requestId: "2" }), reason);
  }
});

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
    "recover-issued": [{ recordId: "41", eventId: 4688 }],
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

test("resuming an already issued request requires its observed RequestId and no further CA activity", () => {
  assert.equal(verify("recover-issued").requestId, expected.requestId);
  assert.throws(() => verify("recover-issued", data => { delete data.expected.requestId; }), /Original RequestId/);
  assert.throws(() => verify("recover-issued", ({ after }) => { after.audit.records[0] = auditRequest(41, 4887); }),
    /events do not match/);
});

function exportReviewFixture() {
  const data = structuredClone(fixture("recover-issued"));
  const pair = generateKeyPairSync("ed25519");
  const binding = { archiveSha256: "d".repeat(64), collectorSha256: "e".repeat(64), preparationSha256: "f".repeat(64),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: campaign.expiresUnixMs };
  const auditBinding = { lifetimeId: "3".repeat(32), floor: "12", pid: data.before.ca.pid,
    creationFileTime: data.before.ca.creationFileTime, fileIdentitySha256: "4".repeat(64), logCreationUtcTicks: "638950000000000000" };
  let time = data.before.startedUnixMs - 1;
  const controller = new AbortController();
  const options = { binding, campaign, auditBinding, expected, signal: controller.signal, now: () => time,
    baselineSha256: sha256(Buffer.from(JSON.stringify({ scope: "controlled-store-calibration-ca-v1", binding, auditBinding }))),
    publicKey: pair.publicKey.export({ type: "spki", format: "pem" }),
    signerSpkiSha256: sha256(pair.publicKey.export({ type: "spki", format: "der" })) };
  return { data, options, controller, setTime(value) { time = value; }, signCut: value => sign(null, value, pair.privateKey) };
}

async function beforeExportReview(run) {
  const verifier = openStoreCaRecoveryExportVerifier(run.options);
  const signer = openStoreCaRecoveryExportSigner({ ...run.options, signCut: run.signCut });
  const challenge = verifier.nextChallenge();
  const bytes = Buffer.from(JSON.stringify(run.data.before));
  run.setTime(run.data.before.observedUnixMs + 1);
  const envelope = await signer.sign({ bytes, challenge });
  return { verifier, signer, challenge, bytes, envelope };
}

async function localExportProducerFixture(run, edit = {}, open = openStoreCaLocalRecoveryProducer) {
  const calls = [];
  const phases = run.phases ?? ["before", "after"];
  let index = 0;
  const life = new AbortController();
  const holds = new AbortController();
  const { baselineSha256, publicKey, auditBinding } = run.options;
  const producer = await open({ ...run.options, signCut: run.signCut,
    snapshotSha256: sha256("reviewed local script"), systemRoot: "C:\\Windows", reader: {
      baselineSha256, key: publicKey, lifetimeId: auditBinding.lifetimeId, signal: life.signal, ready: Promise.resolve(),
    },
    async holdFiles({ files, signal }) {
      signal.throwIfAborted();
      assert.equal(files.length, 1);
      assert.match(files[0].path, /store-controlled-ca-snapshot\.ps1$/);
      assert.equal(files[0].sha256, sha256("reviewed local script"));
      calls.push("hold");
      return { signal: holds.signal, async release() { calls.push("release"); } };
    },
    async executeFile(command, args, options) {
      options.signal.throwIfAborted();
      const phase = phases[index];
      const cut = run.data[phase];
      assert.equal(args[args.indexOf("-Phase") + 1], cut.phase);
      assert.equal(command, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
      assert.deepEqual(args.slice(0, 3), ["-NoProfile", "-NonInteractive", "-File"]);
      assert.equal(args.at(-1), "-OutputUtf8");
      assert.equal(args[args.indexOf("-ManifestSha256") + 1], campaign.manifestSha256);
      assert.equal(args[args.indexOf("-ExpectedCaVmId") + 1], campaign.caVmId);
      assert.equal(args[args.indexOf("-AfterRecordId") + 1], index === 0 ? "0" : run.data[phases[index - 1]].audit.throughRecordId);
      assert.equal(options.maxBuffer, 400 << 10);
      index++;
      calls.push(phase);
      run.setTime(cut.observedUnixMs + 1);
      return { stdout: Buffer.from(JSON.stringify(cut)), stderr: Buffer.alloc(0) };
    }, ...edit });
  return { producer, calls, life };
}

async function issuedRoleFixture(run, editProduct = () => {}) {
  const { producer: exchange, calls } = await localExportProducerFixture(run, {}, options => {
    const { reader, binding, signCut, signal, auditBinding, signerSpkiSha256, campaign, expected, snapshotSha256 } = options;
    const productRecovery = { scope: "certops-adcs-store-ca-product-export-port-v1",
      manifestSha256: campaign.manifestSha256, campaign: { ...campaign }, expected: { ...expected }, snapshotSha256 };
    editProduct(productRecovery);
    return openStoreCaRoleWire({ config: { auditBinding, signerSpkiSha256, productRecovery }, reader, binding, signCut, signal,
      openProduct: selected => openOriginalCaProductExportCommand({ ...options, ...selected }),
    });
  });
  return { exchange, calls };
}

test("the stock CA role keeps its audit wire and refuses unadmitted product traffic", async () => {
  const run = exportReviewFixture();
  const challenge = "c".repeat(64);
  const bytes = Buffer.from("private audit fixture");
  const review = { receiptBase64: "fixture", signatureBase64: "fixture" };
  const wire = await openStoreCaRoleWire({ config: {}, signal: run.options.signal, reader: {
    async read(request) { assert.equal(request.challenge, challenge); return { bytes, review }; },
    verifyEvidence(actual) { assert.deepEqual(actual, bytes); return true; },
  }, openProduct: () => assert.fail("The stock role has no product selection") });
  assert.deepEqual(JSON.parse(await wire(JSON.stringify({ source: "ca", challenge }))),
    { type: "cut", challenge, evidenceBase64: bytes.toString("base64"), review });
  await assert.rejects(wire('{"scope":"certops-adcs-store-ca-product-export-port-v1"}'), /was not admitted/);
});

test("the protected CA role refuses changed selection and RequestId supplied over the wire", async () => {
  const run = exportReviewFixture();
  await assert.rejects(issuedRoleFixture(run, product => { product.manifestSha256 = "0".repeat(64); }));
  await assert.rejects(issuedRoleFixture(run, product => { product.expected.requestId = null; }), /original product checkpoint/);
  await assert.rejects(issuedRoleFixture(run, product => { product.command = "fixture"; }));
  const { exchange, calls } = await issuedRoleFixture(run);
  const challenge = openStoreCaRecoveryExportVerifier(run.options).nextChallenge();
  const capture = openStoreCaProductExportCapture({ ...run.options, lifetimeId: run.options.auditBinding.lifetimeId,
    exchange(frame) { return exchange(JSON.stringify({ ...JSON.parse(frame), requestId: expected.requestId })); } });
  await assert.rejects(capture(challenge, { signal: run.options.signal }), /could not be transferred/);
  assert.deepEqual(calls, []);
});

test("the local CA producer holds the reviewed reader and signs its exact two outputs", async () => {
  const run = exportReviewFixture();
  const live = await localExportProducerFixture(run);
  const verifier = openStoreCaRecoveryExportVerifier(run.options);
  const before = await live.producer.capture(verifier.nextChallenge());
  assert.equal(verifier.verify(before).phase, "before");
  run.setTime(run.data.after.startedUnixMs - 1);
  const after = await live.producer.capture(verifier.nextChallenge());
  assert.equal(verifier.verify(after).phase, "after");
  assert.deepEqual(live.calls, ["hold", "before", "release", "hold", "after", "release"]);
});

test("the local CA producer refuses a dead role and sanitizes failed reader output", async () => {
  const run = exportReviewFixture();
  const dead = await localExportProducerFixture(run);
  const verifier = openStoreCaRecoveryExportVerifier(run.options);
  const challenge = verifier.nextChallenge();
  dead.life.abort(new Error("Fixture original role stopped"));
  await assert.rejects(dead.producer.capture(challenge), /Fixture original role stopped/);
  assert.deepEqual(dead.calls, []);

  const failed = await localExportProducerFixture(run, {
    async executeFile() { throw new Error("Fixture private CA command bytes"); },
    signCut() { assert.fail("No read-only bytes were captured"); },
  });
  await assert.rejects(failed.producer.capture(challenge), { message: "The original CA could not read and sign the recovery export" });
  assert.deepEqual(failed.calls, ["hold", "release"]);
});

test("the original CA role signs a compact receipt for each ordered export and both verify", async () => {
  const run = exportReviewFixture();
  const { verifier, signer, challenge, bytes, envelope } = await beforeExportReview(run);
  const before = verifier.verify({ bytes, envelope });
  assert.equal(before.caPid, run.options.auditBinding.pid);
  assert.equal(before.caCreationFileTime, run.options.auditBinding.creationFileTime);
  assert.equal(before.requestId, expected.requestId);
  assert.equal(before.contentSha256, sha256(bytes));
  assert.equal(before.previousExportSha256, null);
  run.setTime(run.data.after.startedUnixMs - 1);
  const second = verifier.nextChallenge();
  assert.notEqual(challenge.challenge, second.challenge);
  assert.throws(() => verifier.nextChallenge(), /one outstanding/);
  const afterBytes = Buffer.from(JSON.stringify(run.data.after));
  run.setTime(run.data.after.observedUnixMs + 1);
  const afterEnvelope = await signer.sign({ bytes: afterBytes, challenge: second });
  const after = verifier.verify({ bytes: afterBytes, envelope: afterEnvelope });
  assert.equal(after.previousExportSha256, before.contentSha256);
  assert.equal(after.contentSha256, sha256(afterBytes));
  const receipt = Buffer.from(afterEnvelope.receiptBase64, "base64");
  assert.ok(receipt.length < 2048 && !receipt.includes(leafB64) && !receipt.includes(csrB64) && !receipt.includes(issuerB64));
  assert.throws(() => verifier.verify({ bytes: afterBytes, envelope: afterEnvelope }), /outstanding/);
  await assert.rejects(signer.sign({ bytes: afterBytes, challenge: second }), /unavailable/);
});

test("the CA role refuses wrong CA identity, manifest, time, phase or RequestId before signing", async () => {
  const cases = [
    [cut => { cut.ca.pid++; }, /PID changed/],
    [cut => { cut.ca.creationFileTime = "134295823317869543"; }, /FILETIME changed/],
    [cut => { cut.ca.vmId = "12345678-0000-2222-4444-000000000002"; }, /another VM/],
    [cut => { cut.manifestSha256 = "5".repeat(64); }, /another manifest/],
    [cut => { cut.rows[1].requestId++; }, /RequestId was replaced/],
    [cut => { cut.phase = "after"; }, /Expected values to be strictly equal/],
    [cut => { cut.startedUnixMs -= 20; }, /fresh challenge window/],
  ];
  for (const [modify, message] of cases) {
    const run = exportReviewFixture();
    const challenge = openStoreCaRecoveryExportVerifier(run.options).nextChallenge();
    const signer = openStoreCaRecoveryExportSigner({ ...run.options, signCut: () => assert.fail("Foreign cut reached the signer") });
    modify(run.data.before);
    run.setTime(run.data.before.observedUnixMs + 1);
    await assert.rejects(signer.sign({ bytes: Buffer.from(JSON.stringify(run.data.before)), challenge }), message);
  }
});

test("a correctly signed CA receipt is refused under a different challenge or export", async () => {
  for (const divergence of ["new challenge", "changed bytes"]) {
    const run = exportReviewFixture();
    const { verifier, bytes, envelope } = await beforeExportReview(run);
    const otherVerifier = divergence === "new challenge" ? openStoreCaRecoveryExportVerifier(run.options) : verifier;
    if (otherVerifier !== verifier) {
      run.setTime(run.data.before.startedUnixMs - 1);
      otherVerifier.nextChallenge();
      run.setTime(run.data.before.observedUnixMs + 1);
    }
    const exported = divergence === "changed bytes" ? Buffer.concat([bytes, Buffer.from(" ")]) : bytes;
    assert.throws(() => otherVerifier.verify({ bytes: exported, envelope }), /differs from this recovery export/);
    assert.throws(() => otherVerifier.nextChallenge(), /outstanding/);
  }
});

test("original role authority and lease cannot be substituted", async () => {
  const run = exportReviewFixture();
  assert.throws(() => openStoreCaRecoveryExportVerifier({ ...run.options, signerSpkiSha256: "8".repeat(64) }), /approved CA role key/);
  assert.throws(() => openStoreCaRecoveryExportVerifier({ ...run.options, baselineSha256: "9".repeat(64) }), /original CA audit binding/);
  assert.throws(() => openStoreCaRecoveryExportVerifier({ ...run.options,
    binding: { ...run.options.binding, expiresUnixMs: campaign.expiresUnixMs + 1 } }), /original CA export lease/);
  const challenge = openStoreCaRecoveryExportVerifier(run.options).nextChallenge();
  const signer = openStoreCaRecoveryExportSigner({ ...run.options, signCut: () => assert.fail("Stale challenge reached the signer") });
  run.setTime(challenge.issuedUnixMs + 60001);
  await assert.rejects(signer.sign({ bytes: Buffer.from(JSON.stringify(run.data.before)), challenge }), /fresh CA recovery challenge/);
  run.setTime(campaign.expiresUnixMs);
  assert.throws(() => openStoreCaRecoveryExportVerifier(run.options), /lease is inactive/);
});

test("the producer withholds a signature if the lease or role changes while signing", async () => {
  for (const divergence of ["expired lease", "foreign role"]) {
    const run = exportReviewFixture();
    const challenge = openStoreCaRecoveryExportVerifier(run.options).nextChallenge();
    const signer = openStoreCaRecoveryExportSigner({ ...run.options, signCut: async receipt => {
      if (divergence === "foreign role") return sign(null, receipt, generateKeyPairSync("ed25519").privateKey);
      run.setTime(campaign.expiresUnixMs);
      return run.signCut(receipt);
    } });
    run.setTime(run.data.before.observedUnixMs + 1);
    await assert.rejects(signer.sign({ bytes: Buffer.from(JSON.stringify(run.data.before)), challenge }),
      divergence === "expired lease" ? /lease is inactive/ : /Untrusted Store review/);
  }
});

test("after-phase review requires the original cursor and rejects foreign signatures", async () => {
  const run = exportReviewFixture();
  const { verifier, signer, envelope, bytes } = await beforeExportReview(run);
  verifier.verify({ envelope, bytes });
  run.setTime(run.data.after.startedUnixMs - 1);
  const challenge = verifier.nextChallenge();
  run.data.after.audit.afterRecordId = "39";
  run.data.after.audit.records.unshift({ recordId: "40", eventId: 4688 });
  run.setTime(run.data.after.observedUnixMs + 1);
  await assert.rejects(signer.sign({ bytes: Buffer.from(JSON.stringify(run.data.after)), challenge }), /original Security cursor/);

  const foreign = exportReviewFixture();
  const cross = await beforeExportReview(foreign);
  const wrongKey = generateKeyPairSync("ed25519").privateKey;
  const signatureBase64 = sign(null, Buffer.from(cross.envelope.receiptBase64, "base64"), wrongKey).toString("base64");
  assert.throws(() => cross.verifier.verify({ bytes: cross.bytes, envelope: { ...cross.envelope, signatureBase64 } }), /Untrusted Store review/);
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

async function fixtureRetention(t, modifyReadback = bytes => bytes) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "controlled-ca-custody-"));
  const files = new Map();
  const calls = [];
  t.after(async () => {
    for (const file of files.values()) await fs.unlink(file);
    await fs.rmdir(directory);
  });
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const storeId = sha256(publicKey.export({ type: "spki", format: "der" }));
  const signReadback = bytes => sign(null, bytes, privateKey);
  const routes = createStoreCalibrationRetentionRoutes({
    storeId, key: publicKey, signReadback, storage: {
      native: {
        async writeAndFlush({ bytes, contentSha256 }) {
          assert.equal(sha256(bytes), contentSha256);
          const receiptId = sha256(Buffer.from(storeId + contentSha256));
          const file = path.join(directory, receiptId + ".bin");
          const writer = await fs.open(file, "wx", 0o600);
          files.set(receiptId, file);
          try {
            await writer.writeFile(bytes);
            await writer.sync();
          } finally { await writer.close(); }
          calls.push("write");
          return { receiptId, contentSha256, storeId, flushCompleted: true };
        },
        async readBack({ receiptId, nonce, maxBytes }) {
          const disk = await fs.readFile(files.get(receiptId));
          assert.ok(disk.length <= maxBytes);
          calls.push("read");
          const bytes = modifyReadback(disk, calls.filter(call => call === "read").length);
          const signature = signReadback(Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256: sha256(bytes) })));
          return { bytes, signature };
        },
      },
    },
  });
  const { native } = openStoreCalibrationRetention({ storeId, publicKey, key: publicKey,
    async post(route, body, host, signal) {
      assert.equal(host, null);
      return (await routes[route](body, signal)).reply;
    },
  });
  return { options: { retention: native, publicKey: native.publicKey, storeId }, files, calls };
}

async function retainedRecoveryJoinFixture(t, modifyReadback) {
  const run = exportReviewFixture();
  const role = await issuedRoleFixture(run);
  const captureOriginal = openStoreCaProductExportCapture({ ...run.options,
    lifetimeId: run.options.auditBinding.lifetimeId, exchange: role.exchange });
  const custody = await fixtureRetention(t, modifyReadback);
  const join = openRetainedStoreCaRecoveryProof({ ...run.options,
    captureOriginal, nativeRetention: custody.options });
  return { run, custody, join, role, captureOriginal };
}

test("the named phase readback uses the stock retention write and reopen protocol", async t => {
  const { options, calls } = await fixtureRetention(t);
  const { retention: native, storeId } = options;
  const signal = new AbortController().signal;
  const bytes = Buffer.from("original phase evidence");
  const { receiptId } = await native.writeAndFlush({ bytes, contentSha256: sha256(bytes), signal });
  assert.deepEqual(await readNamedStorePhaseEvidence({ native, storeId, signal }, receiptId), bytes);
  assert.deepEqual(calls, ["write", "read"]);
});

test("recovery proof joins protected role exports to two signed rereads on the original lease", async t => {
  const { run, custody, join, role } = await retainedRecoveryJoinFixture(t);
  const before = await join.capture("before");
  assert.throws(() => join.complete(run.data.execution), /Two original CA recovery exports/);
  run.setTime(run.data.after.startedUnixMs - 1);
  const after = await join.capture("after");
  assert.deepEqual(join.complete(run.data.execution), { requestId: expected.requestId, before, after });
  assert.deepEqual(custody.calls, ["write", "read", "write", "read"]);
  assert.deepEqual(role.calls, ["hold", "before", "release", "hold", "after", "release"]);
  for (const [phase, reference] of [["before", before], ["after", after]]) {
    const frame = await fs.readFile(custody.files.get(reference.receiptId));
    assert.equal(sha256(frame), reference.contentSha256);
    const retained = readRetainedStoreCaRecoveryExport(frame);
    assert.deepEqual(retained.bytes, Buffer.from(JSON.stringify(run.data[phase])));
    assert.equal(typeof retained.envelope.signatureBase64, "string");
    assert.deepEqual(Object.keys(reference), ["receiptId", "contentSha256"]);
  }
});

test("proof-only uses the same admitted issued role and still requires both cuts", async t => {
  const { run, custody, captureOriginal } = await retainedRecoveryJoinFixture(t);
  const proof = openRetainedStoreCaRecoveryProof({ ...run.options, scenario: "proof-only", captureOriginal,
    nativeRetention: custody.options });
  await proof.capture("before");
  assert.throws(() => proof.complete(run.data.execution), /Two original CA recovery exports/);
  run.setTime(run.data.after.startedUnixMs - 1);
  await proof.capture("after");
  let captured;
  const completed = proof.complete(run.data.execution, { readCapturedCuts(cuts) { captured = cuts; } });
  assert.equal(completed.requestId, expected.requestId);
  const observed = verifyStoreControlledCaEvidence({ campaign: captured.campaign, scenario: "proof-only",
    expected: captured.expected, execution: captured.execution, before: captured.before, after: captured.after });
  assert.equal(observed.observedNewRequests, 0);
  assert.equal(observed.observedIssuances, 0);
  assert.deepEqual(custody.calls, ["write", "read", "write", "read"]);
});

async function retainedPendingJoinFixture(t, modifyReadback) {
  const run = exportReviewFixture();
  run.phases = ["before", "after-restart", "after"];
  run.data.before.rows = [inherited, pending];
  run.data["after-restart"] = snapshot("after", [pending], [{ recordId: "41", eventId: 4688 }]);
  run.data.after.startedUnixMs = 130000;
  run.data.after.observedUnixMs = 130200;
  Object.assign(run.data.after.audit, { afterRecordId: "41", throughRecordId: "42", records: [auditRequest(42, 4887)] });
  run.options.expected = { requestId: expected.requestId, csrSha256: expected.csrSha256, spkiSha256: expected.spkiSha256 };
  const local = await localExportProducerFixture(run, { scenario: "approve-pending" }, options => {
    const { reader, binding, signCut, signal, auditBinding, signerSpkiSha256, campaign, expected, snapshotSha256 } = options;
    const productRecovery = { scope: "certops-adcs-store-ca-product-export-port-v1", scenario: "approve-pending",
      manifestSha256: campaign.manifestSha256, campaign, expected, snapshotSha256 };
    return openStoreCaRoleWire({ config: { auditBinding, signerSpkiSha256, productRecovery }, reader, binding, signCut, signal,
      openProduct: selected => openOriginalCaProductExportCommand({ ...options, ...selected }),
    });
  });
  const custody = await fixtureRetention(t, modifyReadback);
  const transport = { ...run.options, lifetimeId: run.options.auditBinding.lifetimeId, scenario: "approve-pending" };
  const captureOriginal = openStoreCaProductExportCapture({ ...transport, exchange: local.producer });
  const join = openRetainedStoreCaPendingProof({ ...run.options, captureOriginal, nativeRetention: custody.options });
  return { run, local, custody, join, async capture(phase) {
    run.setTime(run.data[phase].startedUnixMs - 1);
    return join.capture(phase);
  } };
}

test("pending CA custody links the same request at dispositions 9, 9 and 20 through three original cuts", async t => {
  const { local, custody, join, capture } = await retainedPendingJoinFixture(t);
  const before = await capture("before");
  assert.throws(() => join.complete({ certificateSha256: expected.certificateSha256 }), /Three original CA pending exports/);
  await assert.rejects(join.capture("after"), /Unexpected CA recovery proof phase/);
  const afterRestart = await capture("after-restart");
  const after = await capture("after");
  assert.deepEqual(join.complete({ certificateSha256: expected.certificateSha256 }), { requestId: expected.requestId, before, afterRestart, after });
  assert.deepEqual(local.calls, ["hold", "before", "release", "hold", "after-restart", "release", "hold", "after", "release"]);
  assert.deepEqual(custody.calls, ["write", "read", "write", "read", "write", "read"]);
  const receipts = [];
  for (const reference of [before, afterRestart, after]) {
    const framed = await fs.readFile(custody.files.get(reference.receiptId));
    assert.equal(sha256(framed), reference.contentSha256);
    const cut = readRetainedStoreCaRecoveryExport(framed);
    receipts.push(JSON.parse(Buffer.from(cut.envelope.receiptBase64, "base64")));
  }
  assert.deepEqual(receipts.map(value => value.scenario), ["approve-pending", "approve-pending", "approve-pending"]);
  assert.deepEqual(receipts.map(value => value.previousExportSha256), [null, receipts[0].contentSha256, receipts[1].contentSha256]);
});

test("pending CA proof rejects a replacement, cursor gap, early issuance, and altered retained middle cut", async t => {
  for (const mutation of [
    cut => { cut.rows[1] = { ...pending, requestId: 3 }; },
    cut => { cut.audit.afterRecordId = "39"; cut.audit.records.unshift({ recordId: "40", eventId: 4688 }); },
    cut => { cut.rows[1] = owned; cut.audit.records[0] = auditRequest(41, 4887); },
  ]) {
    const { run, custody, capture } = await retainedPendingJoinFixture(t);
    mutation(run.data["after-restart"]);
    await capture("before");
    await assert.rejects(capture("after-restart"), /could not be verified and retained/);
    assert.deepEqual(custody.calls, ["write", "read"]);
  }
  const { capture, join } = await retainedPendingJoinFixture(t, (bytes, index) =>
    index === 2 ? Buffer.concat([bytes, Buffer.from(" ")]) : bytes);
  await capture("before");
  await assert.rejects(capture("after-restart"), /could not be verified and retained/);
  await assert.rejects(join.capture("after"));
});

test("the CA-only pending verdict still requires the independently observed installed leaf and exact request population", async t => {
  for (const newRequest of [true, false]) {
    const { run, join, capture } = await retainedPendingJoinFixture(t);
    if (newRequest) run.data.after.rows.push({ ...inherited, requestId: 3 });
    for (const phase of run.phases) await capture(phase);
    const certificateSha256 = newRequest ? expected.certificateSha256 : "8".repeat(64);
    assert.throws(() => join.complete({ certificateSha256 }), /did not verify the original pending request/);
  }
});

test("a bad CA retention readback cannot advance to the next recovery phase", async t => {
  const { custody, join } = await retainedRecoveryJoinFixture(t, bytes => Buffer.concat([bytes, Buffer.from(" ")]));
  await assert.rejects(join.capture("before"), /could not be verified and retained \(before\)/);
  await assert.rejects(join.capture("after"));
  assert.deepEqual(custody.calls, ["write", "read"]);
});

test("two correctly signed and retained CA exports cannot prove recovery after another issuance", async t => {
  const { run, join } = await retainedRecoveryJoinFixture(t);
  run.data.after.rows.push({ ...inherited, requestId: 3 });
  run.data.after.audit.records[0] = auditRequest(41, 4887, 3);
  await join.capture("before");
  run.setTime(run.data.after.startedUnixMs - 1);
  await join.capture("after");
  assert.throws(() => join.complete(run.data.execution), /did not verify the original issued recovery/);
});

test("native custody reopens both complete exports before they can support the result", async t => {
  const run = fixturePort("recover-issued");
  const custody = await fixtureRetention(t);
  const { result, ca } = await observeStoreControlledCaAction({
    campaign: run.context, scenario: "recover-issued", nativeRetention: custody.options, execFileImpl: run.execFileImpl,
    async perform() {
      assert.deepEqual(custody.calls, ["write", "read"]);
      return { result: { observedKeyPossession: true }, expected: run.data.expected };
    },
  });
  assert.deepEqual(custody.calls, ["write", "read", "write", "read"]);
  assert.deepEqual(await fs.readFile(custody.files.get(ca.beforeReceiptId)), run.nativeBytes.get("before"));
  assert.deepEqual(await fs.readFile(custody.files.get(ca.afterReceiptId)), run.nativeBytes.get("after"));
  assert.equal(ca.beforeSha256, sha256(run.nativeBytes.get("before")));
  assert.equal(ca.afterSha256, sha256(run.nativeBytes.get("after")));
  assert.equal(ca.requestId, expected.requestId);
  assert.equal(ca.observedNewRequests, 0);
  assert.equal(ca.observedIssuances, 0);
  assert.deepEqual(result, { observedKeyPossession: true });
});

test("even a valid custody signature does not accept changed bytes at either phase", async t => {
  for (const [phase, readNumber] of [["before", 1], ["after", 2]]) {
    const run = fixturePort("issue-pending");
    const custody = await fixtureRetention(t, (bytes, index) => index === readNumber ? Buffer.concat([bytes, Buffer.from(" ")]) : bytes);
    let performed = false;
    await assert.rejects(observeStoreControlledCaAction({
      campaign: run.context, scenario: "issue-pending", nativeRetention: custody.options, execFileImpl: run.execFileImpl,
      async perform() {
        performed = true;
        return { result: {}, expected: run.data.expected };
      },
    }), { message: `The original CA export could not be reopened through native retention (${phase})` });
    assert.equal(performed, phase === "after");
  }
});

test("native custody refuses an export above its own bound before performing the action", async t => {
  const run = fixturePort("issue-pending");
  const custody = await fixtureRetention(t);
  await assert.rejects(observeStoreControlledCaAction({
    campaign: run.context, scenario: "issue-pending", nativeRetention: custody.options,
    async execFileImpl() { return { stdout: Buffer.alloc((400 << 10) + 1, 0x20) }; },
    async perform() { assert.fail("Product action must remain gated"); },
  }), { message: "The original CA export could not be reopened through native retention (before)" });
  assert.deepEqual(custody.calls, []);
});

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
