"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

const source = process.env.CERTOPS_PILOT_SOURCE_ROOT;
assert.ok(
  source && path.isAbsolute(source),
  "Run the Store pilot from run.ps1",
);
const agent = path.join(source, "packages/agent/src");
const { requireActiveObservationInterruption } = require(
  path.join(source, "tests/e2e/helpers/certops-adcs-store-native-driver"),
);
const { installStoreOnlyCertificate, inspectStoreOnlyCertificate } = require(
  path.join(agent, "windows-cert-store/store-only"),
);
const { executeAdcsProofOnly } = require(path.join(agent, "adcs-proof-only"));

const id = "11111111-1111-4111-8111-111111111111";
const containerName = `tokentimer-enr-${id}`;
const certificatePem = readFileSync(
  path.join(agent, "verify/fixtures/leaf.crt.pem"),
  "utf8",
);
const leaf = new X509Certificate(certificatePem);
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const fingerprintSha256 = sha256(leaf.raw);
const csrSpkiSha256 = sha256(
  leaf.publicKey.export({ type: "spki", format: "der" }),
);
const thumbprint = leaf.fingerprint.replaceAll(":", "");
const certificateTime =
  (Date.parse(leaf.validFrom) + Date.parse(leaf.validTo)) / 2;
const target = {
  type: "windows-cert-store",
  reference: "recovery.example.test",
  store: "My",
};
const destinationSha256 = sha256(JSON.stringify(target));
const snapshot = {
  kind: "adcs",
  destinationType: target.type,
  destinationSha256,
  predecessorFingerprintSha256: null,
  authorizedDnsNames: [target.reference],
};
const snapshotBytes = Buffer.from(JSON.stringify(snapshot));
const snapshotSha256 = sha256(snapshotBytes);

function createRecoveryFixture() {
  const events = [];
  const keyFacts = {
    present: true,
    fingerprintSha256,
    thumbprint,
    hasPrivateKey: true,
    machineKey: true,
    nonExportable: true,
    containerMatches: true,
    keyPossessionVerified: true,
    notBefore: leaf.validFrom,
    notAfter: leaf.validTo,
    serialNumber: leaf.serialNumber,
  };
  let machineStore = { present: false };
  let journalState;
  let receipt;

  function acquireLock() {
    let held = true;
    return {
      assertHeld() {
        assert.equal(held, true);
      },
      async run(operation) {
        return operation(new AbortController().signal);
      },
      release() {
        assert.equal(held, true);
        held = false;
      },
    };
  }

  const inspect = (options) =>
    inspectStoreOnlyCertificate({
      ...options,
      now: certificateTime,
      execFileImpl(program, _args, _opts, callback) {
        assert.equal(program, "powershell.exe");
        callback(null, JSON.stringify(machineStore), "");
        return {};
      },
    });

  const options = {
    certificatePem,
    containerName,
    stateDir: path.join(os.tmpdir(), "recovery-state"),
    workDir: path.join(os.tmpdir(), "recovery-work"),
    certificateValidated: true,
    onBeforeMutation: (event) => events.push(event),
    onInstallStep(step) {
      assert.equal(step, "accept");
      journalState = "installing";
    },
    acquireLockImpl: acquireLock,
    inspectImpl: inspect,
    async acceptImpl() {
      assert.equal(
        machineStore.present,
        false,
        "the installed leaf must never be accepted again",
      );
      assert.equal(journalState, "installing");
      machineStore = { ...keyFacts };
      events.push("accepted");
      return { ok: true, thumbprint };
    },
    readReceiptImpl: () => receipt,
    markReceiptImpl() {
      events.push("initial-receipt-unavailable");
      return false;
    },
  };

  return {
    events,
    async initial() {
      const result = await installStoreOnlyCertificate({
        ...options,
        mode: "initial",
      });
      assert.equal(result.status, "failed");
      assert.equal(result.retryableInterrupt, true);
      assert.match(
        result.errorMessage,
        /ownership receipt requires reconciliation/,
      );
      assert.deepEqual(events, [
        "store-accept",
        "accepted",
        "store-acceptance-receipt",
        "initial-receipt-unavailable",
      ]);
      assert.equal(receipt, undefined);
    },
    changeKeyProof() {
      machineStore.keyPossessionVerified = false;
    },
    async recover() {
      const result = await installStoreOnlyCertificate({
        ...options,
        mode: "recovery",
        markReceiptImpl({ acceptedThumbprint, store, containerName: name }) {
          receipt = {
            status: "enrolled_by_agent",
            acceptedThumbprint,
            store,
            containerName: name,
          };
          events.push("ownership-reconciled");
          return true;
        },
      });
      return { result, receipt };
    },
    async proof() {
      const evidence = [];
      const enrollment = {
        enrollmentId: id,
        attempt: 1,
        snapshotSha256,
        snapshotB64: snapshotBytes.toString("base64"),
      };
      const adcsProof = {
        receiptId: id,
        enrollmentId: id,
        agentId: id,
        originalJobId: id,
        originalClaimId: id,
        originalAttempt: 1,
        snapshotSha256,
        destinationSha256,
        fingerprintSha256,
        csrSpkiSha256,
      };
      const result = await executeAdcsProofOnly({
        job: {
          action: "adcs-installation-proof",
          issuerKind: "adcs",
          keyMode: "os-store-managed",
          target,
          enrollment,
          adcsProof,
        },
        jobId: "fixture-proof-job",
        claimId: "fixture-proof-claim",
        stateDir: path.join(os.tmpdir(), "recovery-state"),
        acquireEnrollment: acquireLock,
        acquireStore: acquireLock,
        inspect,
        readJournal: () => ({
          kind: "valid",
          journal: {
            state: journalState,
            snapshotSha256,
            csrSpkiSha256,
            containerName,
          },
          artifacts: { leafPem: certificatePem },
        }),
        async reportEvidence(_client, job, items, claim) {
          assert.equal(job, "fixture-proof-job");
          assert.equal(claim, "fixture-proof-claim");
          evidence.push(...items);
        },
      });
      return { result, evidence };
    },
  };
}

test("a failed receipt after synthetic acceptance is reconciled against the original leaf and key", async () => {
  const fixture = createRecoveryFixture();
  await fixture.initial();
  const { result, receipt } = await fixture.recover();
  assert.equal(result.status, "succeeded");
  assert.equal(result.storeProof.fingerprintSha256, fingerprintSha256);
  assert.deepEqual(receipt, {
    status: "enrolled_by_agent",
    acceptedThumbprint: thumbprint,
    store: "My",
    containerName,
  });
  assert.equal(
    fixture.events.filter((event) => event === "accepted").length,
    1,
  );

  const proof = await fixture.proof();
  assert.equal(proof.result.status, "succeeded");
  assert.equal(proof.evidence.length, 1);
  assert.equal(proof.evidence[0].fingerprintSha256, fingerprintSha256);
  assert.equal(
    proof.evidence[0].metadata.find((field) => field.name === "csrSpkiSha256")
      .value,
    csrSpkiSha256,
  );
});

test("recovery with unproven key possession leaves the receipt and evidence absent", async () => {
  const fixture = createRecoveryFixture();
  await fixture.initial();
  fixture.changeKeyProof();
  const { result, receipt } = await fixture.recover();
  assert.equal(result.status, "failed");
  assert.equal(receipt, undefined);
  assert.equal(
    fixture.events.filter((event) => event === "accepted").length,
    1,
  );

  const proof = await fixture.proof();
  assert.equal(proof.result.status, "failed");
  assert.deepEqual(proof.evidence, []);
});

test("the exact candidate refuses native recovery before the observation-loss guard is satisfied", () => {
  assert.throws(
    requireActiveObservationInterruption,
    /active observation-loss interruption is not implemented/,
  );
});
