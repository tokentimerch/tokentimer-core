"use strict";

const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const test = require("node:test");
const { buildProofOnlyEffectCorrespondence, readReopenedHttpSysBindings, retainProofOnlyHttpSysReads,
  httpSysRetentionLink, EFFECTS } = require("../tests/e2e/helpers/certops-adcs-store-proof-only-effects");
const { proofOnlyOperationRestriction } = require("../packages/agent/src/adcs-proof-only");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");
const { proofOnlyCaCuts, caIdentity, auditRequest } = require("./certops-adcs-store-proof-only-ca-fixture.cjs");

const id = suffix => `6e7fb01f-fabd-460f-b19d-${suffix.toString(16).padStart(12, "0")}`;
const digest = character => character.repeat(64);
const ARMED_AT = "2026-12-07T16:00:00.000Z";
const COMPLETED_AT = "2026-12-07T16:00:01.000Z";
const campaign = {
  approvalSha256: digest("a"), preparationSha256: digest("b"), candidateArchiveSha256: digest("c"),
  observationRunId: "d".repeat(32), captureId: "e".repeat(32),
};
const host = { pid: 30, createdFileTime: "01d8c0a1b2c3d4e0" };
const worker = { pid: 40, createdFileTime: "01d8c0a1b2c3d4e1" };
const RESTRICTION = ["adcs-installation-proof", "service", "certificate", "replay-window"];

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
    binding: { expectedIdentity: { ...expected } },
    host, worker, principalSid: "S-1-5-18", observationRunId: campaign.observationRunId, completedAt: COMPLETED_AT,
    operationRestriction: proofOnlyOperationRestriction({
      service: { host, worker, principalSid: "S-1-5-18" },
      certificate: { ...expected },
      window: { observationRunId: campaign.observationRunId, armedAt: ARMED_AT, completedAt: COMPLETED_AT },
    }),
  };
  return { completed, expected, caCuts };
}

function httpSysSnapshot(bindings) {
  return { ok: true, platform: "win32", bindings: bindings.map(binding => ({ ...binding })) };
}

const sameBindings = [{ ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20),
  storeName: "My", settings: { sslFlags: 1 } }];

async function reopenSnapshots(armedRead, completeRead, completed, code = "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE", scope = campaign) {
  const retained = await retainProofOnlyHttpSysReads(armedRead, completeRead);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const seal = payload => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64") };
  };
  const armedLink = httpSysRetentionLink(retained.armed, scope);
  const completeLink = httpSysRetentionLink(retained.complete, scope);
  return readReopenedHttpSysBindings({
    armedReceipt: seal({ schema: "certops-adcs-proof-only-observation-v1", phase: "armed", armedAt: ARMED_AT,
      host: completed.host, worker: completed.worker, principalSid: completed.principalSid,
      observationRunId: completed.observationRunId, protectedInstallation: true, proofOnlyCapability: true,
      binding: completed.binding, httpSysBindings: armedLink }),
    coverage: { incomplete: seal({ schema: "certops-adcs-proof-only-native-coverage-v2", code, scope,
      httpSysBindings: { armed: armedLink, complete: completeLink } }) },
    publicKey: pem, readbacks: retained,
  });
}

async function withReopened(inputs, armed = sameBindings, atComplete = sameBindings) {
  inputs.httpSysBindings = await reopenSnapshots(httpSysSnapshot(armed), httpSysSnapshot(atComplete), inputs.completed);
  return inputs;
}

test("quiet captured cuts do not return a receipt while bindings are unobserved", () => {
  assert.throws(() => buildProofOnlyEffectCorrespondence(baseline()), error => {
    assert.match(error.message, /bindingMutations: Signed proof-only observation has no binding-surface reader/);
    assert.match(error.message, /caRetrievals: Absence of event 4887 is not proof/);
    assert.equal(error.message.includes("caSubmissions:"), false);
    return true;
  });
});

test("absence of event 4887 is not proof of no retrieval", async () => {
  const inputs = await withReopened(baseline());
  delete inputs.completed.operationRestriction;
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), error => {
    assert.match(error.message, /caRetrievals: Absence of event 4887 is not proof/);
    assert.match(error.message, /bindingMutations: Identical HTTP\.sys bindings do not prove/);
    assert.equal(error.message.includes("caSubmissions"), false);
    assert.equal(error.message.includes("controlledIssuances"), false);
    return true;
  });
});

test("a different armed certificate or HTTP.sys campaign does not return the six-effect receipt", async () => {
  const inputs = baseline();
  const otherIdentity = { ...inputs.expected, enrollmentId: id(9) };
  const armedCompleted = { ...inputs.completed, binding: { expectedIdentity: otherIdentity } };
  inputs.httpSysBindings = await reopenSnapshots(httpSysSnapshot(sameBindings), httpSysSnapshot(sameBindings), armedCompleted);
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /Proof-only correspondence is not proven/);
  const foreignRun = { ...campaign, observationRunId: "f".repeat(32) };
  await assert.rejects(reopenSnapshots(httpSysSnapshot(sameBindings), httpSysSnapshot(sameBindings), inputs.completed,
    "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE", foreignRun),
    /Retained HTTP\.sys campaign is outside the armed replay window/);
});

test("identical reopened http.sys reads and the bound restriction return the six-effect receipt", async () => {
  const first = { ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20), settings: { sslFlags: 1 } };
  const second = { ipPort: "10.0.0.8:443", keyedBy: "ipport", thumbprint: "CD".repeat(20), settings: { sslFlags: 2 } };
  const inputs = await withReopened(baseline(), [second, first], [first, second]);
  const map = buildProofOnlyEffectCorrespondence(inputs);
  assert.deepEqual(Object.keys(map).sort(), [...EFFECTS].sort());
  for (const effect of EFFECTS) assert.ok(map[effect].coveredBy.length > 0, effect);
  assert.deepEqual(map.bindingMutations.coveredBy, ["listHttpSysBindings", ...RESTRICTION]);
  assert.deepEqual(map.bindingMutations.observed.bindings, [second, first]);
  assert.equal(map.bindingMutations.observed.prevented, true);
  assert.equal(map.bindingMutations.observed.bindings[0].settings.sslFlags, 2);
  assert.equal(map.caSubmissions.observed.controlledNewRequests, 0);
  assert.equal(map.caRetrievals.observed.prevented, true);
  assert.equal(map.caRetrievals.observed.controlledIssuances, undefined);
  assert.deepEqual(map.caRetrievals.coveredBy, RESTRICTION);
  assert.equal(map.keyCreations.observed.prevented, true);
  assert.equal(map.keyCreations.observed.csrSpkiSha256, caIdentity.spkiSha256);
  assert.equal(map.certificateAccepts.observed.fingerprintSha256, caIdentity.certificateSha256);
  assert.equal(map.storeMutations.observed.store, "LocalMachine\\My");
  assert.throws(() => { map.bindingMutations.observed.bindings = []; });
  inputs.completed.mutations = { bindingMutations: 0 };
  assert.equal(buildProofOnlyEffectCorrespondence(inputs).bindingMutations.observed.prevented, true);
});

test("a changed http.sys selector, thumbprint, or setting is not an unchanged binding set", async () => {
  const changedThumbprint = [{ ...sameBindings[0], thumbprint: "CD".repeat(20) }];
  const changedSetting = [{ ...sameBindings[0], settings: { sslFlags: 4 } }];
  const addedSelector = [...sameBindings, { ipPort: "127.0.0.1:8443", keyedBy: "ipport", thumbprint: "AB".repeat(20) }];
  for (const changed of [changedThumbprint, changedSetting, addedSelector]) {
    const inputs = await withReopened(baseline(), sameBindings, changed);
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), /HTTP\.sys binding set changed/);
  }
});

test("a failed, aborted, incomplete, or caller-assigned http.sys read is not proof", async () => {
  const assigned = baseline();
  assigned.completed.httpSysBindings = {
    armed: httpSysSnapshot(sameBindings), complete: httpSysSnapshot(sameBindings),
  };
  assert.throws(() => buildProofOnlyEffectCorrespondence(assigned),
    /bindingMutations: Signed proof-only observation has no binding-surface reader/);
  for (const row of [
    { keyedBy: "ipport", thumbprint: "AB".repeat(20) },
    { ipPort: "127.0.0.1:443", thumbprint: "AB".repeat(20) },
    { ipPort: "127.0.0.1:443", keyedBy: "ipport" },
    { ipPort: "127.0.0.1:443", keyedBy: "sslcert", thumbprint: "AB".repeat(20) },
  ]) {
    const inputs = await withReopened(baseline(), [row], [row]);
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs),
      /bindingMutations: Signed proof-only observation has no binding-surface reader/);
  }
  const unavailable = [
    [{ ok: false, reason: "failed", platform: "win32" }, httpSysSnapshot(sameBindings)],
    [httpSysSnapshot(sameBindings), { ok: false, reason: "aborted", aborted: true, platform: "win32" }],
    [{ ok: false, reason: "non-windows", platform: "linux" }, { ok: false, reason: "non-windows", platform: "linux" }],
    [{ ok: false, reason: "missing", platform: "win32" }, httpSysSnapshot(sameBindings)],
  ];
  for (const [armedRead, completeRead] of unavailable) {
    const inputs = baseline();
    inputs.httpSysBindings = await reopenSnapshots(armedRead, completeRead, inputs.completed);
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs),
      /bindingMutations: A failed, aborted, missing, or non-Windows HTTP\.sys read is not proof of no binding change/);
    for (const read of [armedRead, completeRead]) {
      if (read.ok !== true) assert.equal(Object.hasOwn(read, "bindings"), false);
    }
  }
  const incomplete = baseline();
  incomplete.httpSysBindings = await reopenSnapshots(httpSysSnapshot(sameBindings), { ok: true, platform: "win32" }, incomplete.completed);
  assert.throws(() => buildProofOnlyEffectCorrespondence(incomplete),
    /bindingMutations: Signed proof-only observation has no binding-surface reader/);
});

test("a handwritten requestEvents count is not a retrieval or submission observation", () => {
  const { caCuts: _cuts, ...withoutCuts } = baseline();
  delete withoutCuts.completed.operationRestriction;
  const caCoverage = { kind: "contiguous-ca-audit-records", requestEvents: 0, range: { from: "100", to: "100" } };
  assert.throws(() => buildProofOnlyEffectCorrespondence({ ...withoutCuts, caCoverage }), error => {
    assert.match(error.message, /caSubmissions: Captured before and after/);
    assert.match(error.message, /caRetrievals: Absence of event 4887 is not proof/);
    assert.equal(error.message.includes("controlledIssuances"), false);
    assert.equal(error.message.includes("requestEvents"), false);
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
  delete inputs.completed.operationRestriction;
  assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), error => {
    assert.match(error.message, /caSubmissions: Captured before and after CA cuts are required to observe submissions/);
    assert.match(error.message, /caRetrievals: Absence of event 4887 is not proof/);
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
    inputs.completed.mutations = { [effect]: 1 };
    assert.throws(() => buildProofOnlyEffectCorrespondence(inputs), new RegExp(effect));
  }
});

test("the proof-only wire action name does not prove that bindings were unchanged", async () => {
  for (const action of ["adcs-installation-proof", "continue-enrollment"]) {
    const inputs = await withReopened(baseline());
    inputs.completed.wire = { action };
    const map = buildProofOnlyEffectCorrespondence(inputs);
    assert.deepEqual(map.bindingMutations.coveredBy, ["listHttpSysBindings", ...RESTRICTION]);
    assert.deepEqual(map.bindingMutations.observed.bindings, sameBindings);
  }
  const assigned = baseline();
  assigned.completed.wire = { action: "adcs-installation-proof" };
  assigned.completed.httpSysBindings = {
    armed: httpSysSnapshot(sameBindings), complete: httpSysSnapshot(sameBindings),
  };
  assert.throws(() => buildProofOnlyEffectCorrespondence(assigned),
    /bindingMutations: Signed proof-only observation has no binding-surface reader/);
});

test("a non-zero binding summary is not turned into a binding observation", async () => {
  const missing = baseline();
  missing.completed.mutations = { bindingMutations: 1 };
  assert.throws(() => buildProofOnlyEffectCorrespondence(missing),
    /bindingMutations: Signed proof-only observation has no binding-surface reader/);
  const compared = await withReopened(baseline());
  compared.completed.mutations = { bindingMutations: 1 };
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
