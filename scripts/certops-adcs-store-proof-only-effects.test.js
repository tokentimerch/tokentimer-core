"use strict";

const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const test = require("node:test");
const { buildProofOnlyEffectCorrespondence, readReopenedHttpSysBindings, EFFECTS } = require("../tests/e2e/helpers/certops-adcs-store-proof-only-effects");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");
const { proofOnlyCaCuts, caIdentity, auditRequest } = require("./certops-adcs-store-proof-only-ca-fixture.cjs");

const id = suffix => `6e7fb01f-fabd-460f-b19d-${suffix.toString(16).padStart(12, "0")}`;
const digest = character => character.repeat(64);

function baseline(caCuts = proofOnlyCaCuts()) {
  const expected = { enrollmentId: id(1), fingerprintSha256: caIdentity.certificateSha256,
    csrSpkiSha256: caIdentity.spkiSha256 };
  const completed = {
    wire: { action: "adcs-installation-proof" },
    readbackSha256: Object.fromEntries(["ca", "cng", "etw", "security", "store", "transport"]
      .map((name, index) => [name, digest(String(index + 1))])),
    inspection: { store: "LocalMachine\\My", fingerprintSha256: expected.fingerprintSha256,
      csrSpkiSha256: expected.csrSpkiSha256, containerName: buildEnrollmentContainerName(expected.enrollmentId),
      machineKey: true, nonExportable: true, keyPossessionVerified: true },
    mutations: { keyCreations: 0, certificateAccepts: 0, storeMutations: 0, bindingMutations: 0 },
  };
  return { completed, expected, caCuts };
}

function httpSysSnapshot(bindings) {
  return { ok: true, bindings: bindings.map(binding => ({ ...binding })) };
}

const sameBindings = [{ ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20) }];

function reopenSnapshots(armedSnapshot, completeSnapshot, code = "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE") {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const seal = payload => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64") };
  };
  return readReopenedHttpSysBindings({
    armedReceipt: seal({ schema: "certops-adcs-proof-only-observation-v1", phase: "armed", httpSysBindings: armedSnapshot }),
    coverage: { incomplete: seal({ schema: "certops-adcs-proof-only-native-coverage-v2", code,
      httpSysBindings: { armed: armedSnapshot, complete: completeSnapshot } }) },
    publicKey: pem,
  });
}

function withReopened(inputs, armed = sameBindings, atComplete = sameBindings) {
  inputs.httpSysBindings = reopenSnapshots(httpSysSnapshot(armed), httpSysSnapshot(atComplete));
  return inputs;
}

test("quiet captured cuts do not return a receipt while bindings are unobserved", () => {
  assert.throws(() => buildProofOnlyEffectCorrespondence(baseline()), error => {
    assert.match(error.message, /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
    assert.equal(error.message.includes("caSubmissions"), false);
    assert.equal(error.message.includes("caRetrievals"), false);
    return true;
  });
});

test("identical reopened http.sys reads return the six-effect receipt", () => {
  const first = { ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20) };
  const second = { ipPort: "10.0.0.8:443", keyedBy: "ipport", thumbprint: "CD".repeat(20) };
  const inputs = withReopened(baseline(), [second, first], [first, second]);
  inputs.completed.httpSysBindings = { armed: httpSysSnapshot([first, second]), complete: httpSysSnapshot([first, second]) };
  const map = buildProofOnlyEffectCorrespondence(inputs);
  assert.deepEqual(Object.keys(map).sort(), [...EFFECTS].sort());
  for (const effect of EFFECTS) assert.ok(map[effect].coveredBy.length > 0, effect);
  assert.deepEqual(map.bindingMutations.coveredBy, ["listHttpSysBindings"]);
  assert.deepEqual(map.bindingMutations.observed.bindings, [second, first]);
  assert.equal(map.caSubmissions.observed.controlledNewRequests, 0);
  assert.equal(map.caRetrievals.observed.controlledIssuances, 0);
  assert.equal(map.keyCreations.observed.csrSpkiSha256, caIdentity.spkiSha256);
  assert.equal(map.certificateAccepts.observed.fingerprintSha256, caIdentity.certificateSha256);
  assert.equal(map.storeMutations.observed.store, "LocalMachine\\My");
  assert.throws(() => { map.bindingMutations.observed.bindings = []; });
});

test("a changed http.sys selector or thumbprint is not an unchanged binding set", () => {
  const changedThumbprint = [{ ...sameBindings[0], thumbprint: "CD".repeat(20) }];
  const addedSelector = [...sameBindings, { ipPort: "127.0.0.1:8443", keyedBy: "ipport", thumbprint: "AB".repeat(20) }];
  assert.throws(() => buildProofOnlyEffectCorrespondence(withReopened(baseline(), sameBindings, changedThumbprint)),
    /HTTP\.sys binding set changed/);
  assert.throws(() => buildProofOnlyEffectCorrespondence(withReopened(baseline(), sameBindings, addedSelector)),
    /HTTP\.sys binding set changed/);
});

test("a failed, aborted, incomplete, or caller-assigned http.sys read is not proof", () => {
  const assigned = baseline();
  assigned.completed.httpSysBindings = {
    armed: httpSysSnapshot(sameBindings), complete: httpSysSnapshot(sameBindings),
  };
  assert.throws(() => buildProofOnlyEffectCorrespondence(assigned),
    /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
  for (const row of [
    { keyedBy: "ipport", thumbprint: "AB".repeat(20) },
    { ipPort: "127.0.0.1:443", thumbprint: "AB".repeat(20) },
    { ipPort: "127.0.0.1:443", keyedBy: "ipport" },
    { ipPort: "127.0.0.1:443", keyedBy: "sslcert", thumbprint: "AB".repeat(20) },
  ]) {
    assert.throws(() => buildProofOnlyEffectCorrespondence(withReopened(baseline(), [row], [row])),
      /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
  }
  for (const [armedSnapshot, completeSnapshot] of [
    [{ ok: false, aborted: false }, httpSysSnapshot(sameBindings)],
    [httpSysSnapshot(sameBindings), { ok: false, aborted: true }],
    [httpSysSnapshot(sameBindings), { ok: true }],
  ]) {
    assert.throws(() => buildProofOnlyEffectCorrespondence({
      ...baseline(), httpSysBindings: reopenSnapshots(armedSnapshot, completeSnapshot),
    }), /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
  }
});

test("a handwritten requestEvents count is not a retrieval or submission observation", () => {
  const { caCuts: _cuts, ...withoutCuts } = baseline();
  const caCoverage = { kind: "contiguous-ca-audit-records", requestEvents: 0, range: { from: "100", to: "100" } };
  assert.throws(() => buildProofOnlyEffectCorrespondence({ ...withoutCuts, caCoverage }), error => {
    assert.match(error.message, /caSubmissions: Captured before and after/);
    assert.match(error.message, /caRetrievals: Captured before and after CA cuts are required to observe event 4887/);
    assert.equal(error.message.includes("controlledIssuances"), false);
    return true;
  });
});

test("a handwritten observedIssuances value is not accepted", () => {
  const inputs = baseline();
  inputs.caCuts = { scenario: "proof-only", observedNewRequests: 0, observedIssuances: 0 };
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /handwritten coverage summary/);
});

test("a captured 4887 event refuses the retrieval absence claim", () => {
  const inputs = baseline(proofOnlyCaCuts(data => {
    data.after.audit.records[0] = auditRequest(41, 4887);
  }));
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /Native request events do not match/);
});

test("an added CA request refuses the submission absence claim", () => {
  const inputs = baseline(proofOnlyCaCuts(data => {
    data.after.rows.push({ ...data.after.rows[0], requestId: 3 });
  }));
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /Unexpected added CA request/);
});

test("missing captured cuts do not return a correspondence", () => {
  const { caCuts: _ignored, ...inputs } = baseline();
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), error => {
    assert.match(error.message, /caSubmissions: Captured before and after CA cuts are required to observe submissions/);
    assert.match(error.message, /caRetrievals: Captured before and after CA cuts are required to observe event 4887/);
    assert.match(error.message, /bindingMutations: Signed proof-only observation has no binding-surface reader/);
    return true;
  });
  inputs.completed.inspection.store = "LocalMachine\\WebHosting";
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /another Store/);
});

test("proof-only effect correspondence refuses when the Store identity drifts from the original receipt", () => {
  for (const change of [
    inspection => { inspection.csrSpkiSha256 = digest("f"); },
    inspection => { inspection.fingerprintSha256 = digest("f"); },
    inspection => { inspection.store = "LocalMachine\\WebHosting"; },
    inspection => { inspection.machineKey = false; },
    inspection => { inspection.nonExportable = false; },
    inspection => { inspection.keyPossessionVerified = false; },
    inspection => { inspection.containerName = ""; },
  ]) {
    const inputs = baseline();
    change(inputs.completed.inspection);
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs));
  }
});

test("proof-only effect correspondence refuses when a covered probe disagrees with the native summary", () => {
  for (const effect of ["caSubmissions", "caRetrievals", "keyCreations", "certificateAccepts", "storeMutations"]) {
    const inputs = baseline();
    inputs.completed.mutations[effect] = 1;
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), new RegExp(effect));
  }
});

test("the proof-only wire action name does not prove that bindings were unchanged", () => {
  for (const action of ["adcs-installation-proof", "continue-enrollment"]) {
    const inputs = withReopened(baseline());
    inputs.completed.wire = { action };
    const map = buildProofOnlyEffectCorrespondence(inputs);
    assert.deepEqual(map.bindingMutations.coveredBy, ["listHttpSysBindings"]);
    assert.deepEqual(map.bindingMutations.observed.bindings, sameBindings);
  }
  const assigned = baseline();
  assigned.completed.wire = { action: "adcs-installation-proof" };
  assigned.completed.httpSysBindings = {
    armed: httpSysSnapshot(sameBindings), complete: httpSysSnapshot(sameBindings),
  };
  assert.throws(() => buildProofOnlyEffectCorrespondence(assigned),
    /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
});

test("a non-zero binding summary is not turned into a binding observation", () => {
  const missing = baseline();
  missing.completed.mutations.bindingMutations = 1;
  assert.throws(() => buildProofOnlyEffectCorrespondence(missing),
    /not proven: bindingMutations: Signed proof-only observation has no binding-surface reader/);
  const compared = withReopened(baseline());
  compared.completed.mutations.bindingMutations = 1;
  assert.throws(() => buildProofOnlyEffectCorrespondence(compared),
    /Native summary disagrees with effect correspondence for bindingMutations/);
});

test("captured cuts from another CA scenario are not a proof-only probe", () => {
  const inputs = baseline();
  inputs.caCuts = { ...inputs.caCuts, scenario: "approve-pending" };
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /proof-only CA scenario/);
});

test("proof-only effect correspondence refuses a malformed mutation summary", () => {
  const inputs = baseline();
  inputs.completed.mutations = { ...inputs.completed.mutations, caSubmissions: -1 };
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /caSubmissions/);
});
