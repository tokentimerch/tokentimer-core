"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { guardNativeExec } = require("../../../packages/agent/src/observation-admission");
const { createStoreAcceptanceSource, readStoreAcceptanceSource } = require("../../../packages/agent/src/store-acceptance-source");
const { acceptCertificateViaCng } = require("../../../packages/agent/src/windows-cert-store");
const { installStoreOnlyCertificate } = require("../../../packages/agent/src/windows-cert-store/store-only");
const { verifyOriginalStoreAcceptanceCheckpoint } = require("./certops-adcs-store-phase-evidence");

const certificatePem = fs.readFileSync(path.join(__dirname, "../../../packages/agent/src/verify/fixtures/leaf.crt.pem"), "utf8");
const certificate = new X509Certificate(certificatePem);
const enrollmentId = "a0000000-0000-0000-0000-000000000001";
const target = { jobId: "b0000000-0000-0000-0000-000000000002", claimId: "c0000000-0000-0000-0000-000000000003",
  enrollmentId, attempt: 1, containerName: "tokentimer-enr-" + enrollmentId, snapshotSha256: "d".repeat(64),
  csrSpkiSha256: "e".repeat(64), fingerprintSha256: certificate.fingerprint256.replaceAll(":", "").toLowerCase(), requestId: null };
const observation = { originalHostPid: 20, originalWorkerPid: 21, originalWorkerCreatedFileTime: "0000000000000031",
  observationRunId: "a".repeat(32), captureId: "b".repeat(32), candidateSha256: "c".repeat(64) };
const child = { certreqPid: 22, certreqArgvSha256: "f".repeat(64) };
const events = [
  { kind: "certreq-accept-start", sequence: 10, pid: child.certreqPid, createdFileTime: "0000000000000041",
    parentPid: observation.originalWorkerPid, parentCreatedFileTime: observation.originalWorkerCreatedFileTime,
    argvSha256: child.certreqArgvSha256, certificateSha256: target.fingerprintSha256 },
  { kind: "certreq-accept-exit", sequence: 11, pid: child.certreqPid, createdFileTime: "0000000000000041", exitCode: 0 },
];
const namedEvidence = { captureId: observation.captureId, candidateSha256: observation.candidateSha256,
  sourceLoss: { ca: 0, key: 0, process: 0 }, events };

function originFixture() {
  const { bytes: sourceBytes, nonce } = createStoreAcceptanceSource({ ...target, ...child, workerPid: observation.originalWorkerPid });
  const admission = { run: observation.observationRunId, hostPid: observation.originalHostPid, workerPid: observation.originalWorkerPid,
    sequence: 1, operation: "store-receipt", decision: "eligible", request: nonce.toString("hex"), utc: "2026-12-04T10:00:00Z" };
  return { sourceBytes, admission, target, observation, namedEvidence };
}

function verify({ admission, ...input }, rows = [admission]) {
  const journalBytes = Buffer.from(rows.map(row => JSON.stringify(row) + "\n").join(""));
  return verifyOriginalStoreAcceptanceCheckpoint({ ...input, journalBytes });
}

test("acceptance bytes use a fresh nonce bound to the exact original job and execution", () => {
  const input = originFixture();
  const proof = verify(input);
  assert.equal(proof.admissionSequence, 1);
  assert.equal(proof.certreqPid, child.certreqPid);
  assert.equal(proof.certreqCreatedFileTime, events[0].createdFileTime);
  const altered = originFixture();
  assert.notEqual(altered.admission.request, input.admission.request);
  assert.throws(() => verify({ ...input, sourceBytes: altered.sourceBytes }), /grant bound to these source bytes/);
  const forged = Buffer.from(input.sourceBytes.toString().replace(/^{/, '{"attempt":1,'));
  assert.throws(() => readStoreAcceptanceSource(forged), /Exact Store acceptance source encoding/);
  assert.throws(() => verify({ ...input, target: { ...target, claimId: enrollmentId } }), /claimId/);
});

test("the independent checkpoint rejects an admission replay and a foreign process lifetime", () => {
  const input = originFixture();
  assert.throws(() => verify(input, [input.admission, { ...input.admission, sequence: 2 }]), /replayed/);
  assert.throws(() => verify(input, [{ ...input.admission, operation: "store-accept" }]));
  assert.throws(() => verify(input, [{ ...input.admission, decision: "denied" }]));
  assert.throws(() => verify({ ...input, observation: { ...observation, originalWorkerCreatedFileTime: "0000000000000032" } }),
    /Original certreq launch does not match/);
  assert.throws(() => verify({ ...input, namedEvidence: { ...namedEvidence,
    events: [events[0], { ...events[1], createdFileTime: "0000000000000042" }] } }), /original certreq lifetime/);
  assert.throws(() => verify({ ...input, namedEvidence: { ...namedEvidence,
    events: [events[0], { ...events[1], exitCode: 1 }] } }), /did not complete acceptance/);
});

test("the certreq wrapper retains the exact successful original child without changing the invoked arguments", async t => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-post-accept-source-"));
  t.after(() => fs.rmdirSync(workDir));
  let originalArgv;
  const launch = (file, args, _options, callback) => {
    originalArgv = [file, ...args];
    const process = new EventEmitter();
    process.pid = child.certreqPid;
    setImmediate(() => callback(null, "", ""));
    return process;
  };
  const execFileImpl = guardNativeExec(async operation => assert.equal(operation, "store-accept"), new AbortController().signal, launch);
  const result = await acceptCertificateViaCng({ certificatePem, workDir, execFileImpl, collectCertreqEvidence: true });
  assert.equal(result.ok, true);
  assert.deepEqual(originalArgv.slice(0, 4), ["certreq.exe", "-q", "-machine", "-accept"]);
  assert.deepEqual(result.certreqEvidence, { certreqPid: child.certreqPid,
    certreqArgvSha256: createHash("sha256").update(JSON.stringify(originalArgv)).digest("hex") });
  const failedExec = (_file, _args, _options, callback) => {
    setImmediate(() => callback(Object.assign(new Error("certreq failed"), { code: 1 }), "", ""));
    return { pid: child.certreqPid };
  };
  const failed = await acceptCertificateViaCng({ certificatePem, workDir, execFileImpl: failedExec, collectCertreqEvidence: true });
  assert.equal(failed.ok, false);
  assert.equal(failed.certreqEvidence, undefined);
});

test("the source is available only after exact key verification and before writing the ownership receipt", async () => {
  const thumbprint = certificate.fingerprint.replaceAll(":", "");
  const complete = { status: "complete", thumbprint, fingerprintSha256: target.fingerprintSha256 };
  const calls = [];
  let acceptance;
  const options = { certificatePem, containerName: target.containerName, stateDir: "state", workDir: "work", mode: "initial",
    certificateValidated: true, onBeforeMutation() {}, onInstallStep() {},
    acquireLockImpl: () => ({ assertHeld() {}, run: run => run(new AbortController().signal), release() {} }),
    inspectImpl() { calls.push("inspect"); return calls.length === 1 ? { status: "absent" } : complete; },
    async acceptImpl({ collectCertreqEvidence }) {
      assert.equal(collectCertreqEvidence, true);
      calls.push("certreq");
      return { ok: true, thumbprint, certreqEvidence: child };
    },
    readReceiptImpl() { return null; }, markReceiptImpl() { calls.push("ownership"); return true; },
    async beforeReceiptWriteImpl(_signal, evidence) { acceptance = evidence; calls.push("source"); return true; },
  };
  assert.equal((await installStoreOnlyCertificate(options)).status, "succeeded");
  assert.deepEqual(calls, ["inspect", "certreq", "inspect", "source", "inspect", "ownership"]);
  assert.deepEqual(acceptance, { ...child, fingerprintSha256: target.fingerprintSha256 });
  calls.length = 0;
  const noAccept = await installStoreOnlyCertificate({ ...options, mode: "recovery", inspectImpl: () => complete });
  assert.equal(noAccept.status, "succeeded");
  assert.equal(acceptance, undefined);
});
