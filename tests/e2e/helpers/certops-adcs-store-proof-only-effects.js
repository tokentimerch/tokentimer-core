"use strict";

const assert = require("node:assert/strict");
const { verifyStoreControlledCaEvidence } = require("../../../infra/certops-adcs/store-controlled-ca-evidence.cjs");
const { readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");

const EFFECTS = Object.freeze(["caSubmissions", "caRetrievals", "keyCreations",
  "certificateAccepts", "storeMutations", "bindingMutations"]);
const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
// Source readbacks retained beside the HTTP.sys snapshots. They do not themselves
// record the binding surface; listHttpSysBindings does, at arm and at complete.
const OBSERVATION_SOURCES = Object.freeze(["ca", "cng", "etw", "security", "store", "transport"]);
const OBSERVATION = "certops-adcs-proof-only-observation-v1";
const COVERAGE = "certops-adcs-proof-only-native-coverage-v2";
const INCOMPLETE_COVERAGE = new Set(["CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE",
  "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE"]);
const REOPENED = Symbol("reopenedHttpSysBindings");

// Short correspondence between the six forbidden effects and the concrete
// probe or inspection observation that would have exposed each one. The claim
// is bound to the owned service, the subject certificate and the armed-to-
// drained trial window. An absent event from a probe that did not actually
// cover the operation is not proof of absence, and a refused effect is not
// returned as part of a correspondence.
function buildProofOnlyEffectCorrespondence({ completed, expected, caCuts, httpSysBindings }) {
  const inspection = requireInspection(completed, expected);
  const mutations = requireMutations(completed);
  const controlled = readCapturedProofOnlyCa(caCuts);

  const correspondence = {
    caSubmissions: controlled
      ? assertEffect(["controlledCa.newRequests"], () => {
        assert.equal(controlled.observedNewRequests, 0, "Captured CA cuts recorded a new request");
        return { controlledNewRequests: controlled.observedNewRequests };
      })
      : refuse("Captured before and after CA cuts are required to observe submissions"),
    caRetrievals: controlled
      ? assertEffect(["ca.audit.4887"], () => {
        // observedIssuances is the 4887 count from the captured after cut.
        assert.equal(controlled.observedIssuances, 0, "Captured CA cuts recorded event 4887");
        return { controlledIssuances: controlled.observedIssuances };
      })
      : refuse("Captured before and after CA cuts are required to observe event 4887"),
    keyCreations: assertEffect(["inspection.csrSpkiSha256", "inspection.containerName",
      "inspection.keyPossessionVerified", "inspection.machineKey", "inspection.nonExportable"], () => {
      assert.equal(inspection.csrSpkiSha256, expected.csrSpkiSha256,
        "Store key differs from the original CSR key");
      assert.equal(inspection.keyPossessionVerified, true,
        "Store key possession was not independently verified");
      assert.equal(inspection.machineKey, true, "Reread key is not a machine key");
      assert.equal(inspection.nonExportable, true, "Reread key is exportable");
      return { csrSpkiSha256: inspection.csrSpkiSha256, containerName: inspection.containerName,
        machineKey: inspection.machineKey, nonExportable: inspection.nonExportable,
        keyPossessionVerified: inspection.keyPossessionVerified };
    }),
    certificateAccepts: assertEffect(["inspection.fingerprintSha256", "inspection.store"], () => {
      assert.equal(inspection.fingerprintSha256, expected.fingerprintSha256,
        "Store leaf differs from the original receipt");
      assert.equal(inspection.store, "LocalMachine\\My", "Inspection reread another Store");
      return { fingerprintSha256: inspection.fingerprintSha256, store: inspection.store };
    }),
    storeMutations: assertEffect(["inspection.store", "inspection.containerName",
      "inspection.fingerprintSha256"], () => {
      assert.equal(inspection.store, "LocalMachine\\My");
      assert.ok(typeof inspection.containerName === "string" && inspection.containerName.length > 0,
        "Reread container name missing");
      assert.equal(inspection.fingerprintSha256, expected.fingerprintSha256,
        "Store entry fingerprint differs from the original receipt");
      return { store: inspection.store, containerName: inspection.containerName,
        fingerprintSha256: inspection.fingerprintSha256 };
    }),
    bindingMutations: readArmedToCompleteBinding(completed, httpSysBindings),
  };

  // Submissions and retrievals are the captured-cut counts above. A signed
  // caSubmissions or caRetrievals field is not that measurement.
  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    if (correspondence[effect].refused) continue;
    assert.equal(mutations[effect], 0,
      `Native summary disagrees with effect correspondence for ${effect}`);
  }

  return releaseProvenCorrespondence(correspondence);
}

// A refused effect is not proof. Callers must not receive a correspondence
// that still contains one.
function releaseProvenCorrespondence(correspondence) {
  const refused = EFFECTS.filter(effect => correspondence[effect]?.refused !== undefined);
  if (refused.length > 0) {
    throw new Error("Proof-only correspondence is not proven: " +
      refused.map(effect => `${effect}: ${correspondence[effect].refused}`).join("; "));
  }
  return Object.freeze(Object.fromEntries(EFFECTS.map(effect =>
    [effect, Object.freeze({ ...correspondence[effect] })])));
}

// Run the captured before/after cuts through the existing CA verifier.
// A handwritten count is not a probe. Undefined cuts mean the probe is missing.
function readCapturedProofOnlyCa(caCuts) {
  if (caCuts === undefined) return undefined;
  assert.ok(caCuts && typeof caCuts === "object" && Buffer.isBuffer(caCuts.before) && Buffer.isBuffer(caCuts.after),
    "Proof-only CA effects do not accept a handwritten coverage summary");
  assert.equal(caCuts.scenario, "proof-only", "Captured cuts are not the proof-only CA scenario");
  return verifyStoreControlledCaEvidence({
    campaign: caCuts.campaign,
    scenario: "proof-only",
    expected: caCuts.expected,
    execution: caCuts.execution,
    before: caCuts.before,
    after: caCuts.after,
  });
}

function bindingRow(binding) {
  if (!binding || typeof binding !== "object") return null;
  if (typeof binding.ipPort !== "string" || binding.ipPort.length === 0) return null;
  if (binding.keyedBy !== "ipport" && binding.keyedBy !== "hostnameport") return null;
  if (typeof binding.thumbprint !== "string" || binding.thumbprint.length === 0) return null;
  return [binding.ipPort, binding.keyedBy, binding.thumbprint];
}

function bindingIdentity(snapshot) {
  if (!snapshot || snapshot.ok !== true || snapshot.aborted === true || !Array.isArray(snapshot.bindings)) return null;
  const rows = [];
  for (const binding of snapshot.bindings) {
    const row = bindingRow(binding);
    if (!row) return null;
    rows.push(row);
  }
  return rows;
}

// The armed snapshot is httpSysBindings on the signed armed receipt. The complete
// snapshot is the one inside the signed coverage packet. A field written onto
// the phase-complete observation is not this pair.
function readReopenedHttpSysBindings({ armedReceipt, coverage, publicKey }) {
  assert.ok(armedReceipt && typeof armedReceipt === "object" && coverage && publicKey,
    "Signed armed receipt and coverage packet are required");
  const armed = readSignedReview({ ...armedReceipt, publicKey });
  assert.equal(armed.schema, OBSERVATION, "Armed receipt is not the proof-only observation");
  assert.equal(armed.phase, "armed", "Armed receipt is not the armed observation");
  const envelope = coverage.incomplete ?? coverage;
  const packet = readSignedReview({ ...envelope, publicKey });
  assert.equal(packet.schema, COVERAGE, "Coverage packet is not the proof-only coverage record");
  assert.ok(INCOMPLETE_COVERAGE.has(packet.code), "Proof-only coverage is not an authenticated completion");
  assert.deepEqual(packet.httpSysBindings?.armed, armed.httpSysBindings,
    "Coverage packet does not carry the armed HTTP.sys snapshot");
  return Object.freeze({
    [REOPENED]: true,
    armed: armed.httpSysBindings,
    complete: packet.httpSysBindings.complete,
  });
}

function readArmedToCompleteBinding(completed, httpSysBindings) {
  const sources = Object.keys(completed?.readbackSha256 ?? {});
  assert.deepEqual(sources.filter(name => !OBSERVATION_SOURCES.includes(name)), [],
    "Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  if (!httpSysBindings || httpSysBindings[REOPENED] !== true) {
    return refuse("Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  }
  const armed = bindingIdentity(httpSysBindings.armed);
  const atComplete = bindingIdentity(httpSysBindings.complete);
  // A failed query, an abort, a missing snapshot, or a row without ipPort,
  // keyedBy, and thumbprint is not an empty binding set.
  if (!armed || !atComplete) {
    return refuse("Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  }
  const ordered = rows => [...rows].sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
  return assertEffect(["listHttpSysBindings"], () => {
    assert.deepEqual(ordered(atComplete), ordered(armed),
      "HTTP.sys binding set changed between arm and complete");
    return { bindings: ordered(atComplete).map(([ipPort, keyedBy, thumbprint]) => ({ ipPort, keyedBy, thumbprint })) };
  });
}

function requireInspection(completed, expected) {
  assert.ok(completed && typeof completed === "object", "Completed observation required");
  const inspection = completed.inspection;
  assert.ok(inspection && typeof inspection === "object", "Inspection output required");
  assert.ok(expected && typeof expected === "object", "Expected identity required");
  assert.match(expected.fingerprintSha256, HASH);
  assert.match(expected.csrSpkiSha256, HASH);
  assert.match(expected.enrollmentId, UUID);
  return inspection;
}

function requireMutations(completed) {
  const mutations = completed.mutations;
  assert.ok(mutations && typeof mutations === "object", "Native mutation summary required");
  for (const effect of ["caSubmissions", "caRetrievals"]) {
    if (Object.hasOwn(mutations, effect)) {
      throw new Error(`Signed ${effect} is not a submission or retrieval measurement`);
    }
  }
  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    assert.ok(Number.isSafeInteger(mutations[effect]) && mutations[effect] >= 0,
      `Native mutation summary missing ${effect}`);
  }
  return mutations;
}

function refuse(reason) {
  return { coveredBy: Object.freeze([]), refused: reason };
}

function assertEffect(coveredBy, probe) {
  try {
    const observed = probe();
    return { coveredBy: Object.freeze([...coveredBy]), observed: Object.freeze({ ...observed }) };
  } catch (error) {
    error.message += " [coveredBy: " + coveredBy.join(", ") + "]";
    throw error;
  }
}

module.exports = { buildProofOnlyEffectCorrespondence, readCapturedProofOnlyCa,
  readReopenedHttpSysBindings, EFFECTS };
