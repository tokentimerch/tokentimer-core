"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const { verifyStoreControlledCaEvidence } = require("../../../infra/certops-adcs/store-controlled-ca-evidence.cjs");
const { readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { retainCaExportBytes, verifyRetainedNativeBytes } = require("./certops-adcs-store-ca-exports");
const { buildEnrollmentContainerName } = require("../../../packages/agent/src/windows-cert-store");
const { proofOnlyOperationRestriction } = require("../../../packages/agent/src/adcs-proof-only");

const EFFECTS = Object.freeze(["caSubmissions", "caRetrievals", "keyCreations",
  "certificateAccepts", "storeMutations", "bindingMutations"]);
const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
// Source readbacks retained beside the HTTP.sys snapshots. They do not themselves
// record the binding surface; the retained listHttpSysBindings reads do.
const OBSERVATION_SOURCES = Object.freeze(["ca", "cng", "etw", "security", "store", "transport"]);
const OBSERVATION = "certops-adcs-proof-only-observation-v1";
const COVERAGE = "certops-adcs-proof-only-native-coverage-v2";
const INCOMPLETE_COVERAGE = new Set(["CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE",
  "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE"]);
const RESTRICTION_COVERAGE = Object.freeze(["adcs-installation-proof", "service", "certificate", "replay-window"]);
const REOPENED = Symbol("reopenedHttpSysBindings");
const sha = bytes => createHash("sha256").update(bytes).digest("hex");

// Short correspondence between the six forbidden effects and a check that
// would detect or prevent each one inside this service, certificate, and
// replay window. An unchanged ending key, certificate, or binding is identity
// evidence. It is not a count of zero intermediate operations.
function buildProofOnlyEffectCorrespondence({ completed, expected, caCuts, httpSysBindings }) {
  const inspection = requireInspection(completed, expected);
  const mutations = requireMutations(completed);
  const controlled = readCapturedProofOnlyCa(caCuts);
  const restriction = verifiedRestriction(completed, expected, httpSysBindings?.armedMeta);

  const correspondence = {
    caSubmissions: controlled
      ? assertEffect(["controlledCa.newRequests"], () => {
        assert.equal(controlled.observedNewRequests, 0, "Captured CA cuts recorded a new request");
        return { controlledNewRequests: controlled.observedNewRequests };
      })
      : refuse("Captured before and after CA cuts are required to observe submissions"),
    // A captured cut with no 4887 does not show that an already issued
    // certificate was not retrieved. The proof-only executor is the check
    // that prevents that retrieval for this certificate and window.
    caRetrievals: restriction
      ? assertEffect(RESTRICTION_COVERAGE, () => ({
        prevented: true, enrollmentId: expected.enrollmentId, fingerprintSha256: expected.fingerprintSha256,
      }))
      : refuse("Absence of event 4887 is not proof that an issued certificate was not retrieved"),
    keyCreations: provePrevented("keyCreations", restriction, ["inspection.csrSpkiSha256", "inspection.containerName",
      "inspection.keyPossessionVerified", "inspection.machineKey", "inspection.nonExportable"], () => {
      assert.equal(inspection.csrSpkiSha256, expected.csrSpkiSha256, "Store key differs from the original CSR key");
      assert.equal(inspection.containerName, buildEnrollmentContainerName(expected.enrollmentId),
        "Reread key is not the original container");
      assert.equal(inspection.keyPossessionVerified, true, "Store key possession was not independently verified");
      assert.equal(inspection.machineKey, true, "Reread key is not a machine key");
      assert.equal(inspection.nonExportable, true, "Reread key is exportable");
      return { csrSpkiSha256: inspection.csrSpkiSha256, containerName: inspection.containerName,
        machineKey: inspection.machineKey, nonExportable: inspection.nonExportable,
        keyPossessionVerified: inspection.keyPossessionVerified, prevented: true };
    }, "Identical key identity does not prove there were no intermediate key operations"),
    certificateAccepts: provePrevented("certificateAccepts", restriction, ["inspection.fingerprintSha256", "inspection.store"], () => {
      assert.equal(inspection.fingerprintSha256, expected.fingerprintSha256, "Store leaf differs from the original receipt");
      assert.equal(inspection.store, "LocalMachine\\My", "Inspection reread another Store");
      return { fingerprintSha256: inspection.fingerprintSha256, store: inspection.store, prevented: true };
    }, "Identical certificate identity does not prove there were no intermediate accepts"),
    storeMutations: provePrevented("storeMutations", restriction, ["inspection.store", "inspection.containerName",
      "inspection.fingerprintSha256"], () => {
      assert.equal(inspection.store, "LocalMachine\\My");
      assert.equal(inspection.containerName, buildEnrollmentContainerName(expected.enrollmentId),
        "Reread container name missing");
      assert.equal(inspection.fingerprintSha256, expected.fingerprintSha256,
        "Store entry fingerprint differs from the original receipt");
      return { store: inspection.store, containerName: inspection.containerName,
        fingerprintSha256: inspection.fingerprintSha256, prevented: true };
    }, "Identical Store identity does not prove there were no intermediate Store operations"),
    bindingMutations: readArmedToCompleteBinding(completed, httpSysBindings, restriction),
  };

  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    if (correspondence[effect].refused) continue;
    if (Object.hasOwn(mutations, effect)) {
      assert.equal(mutations[effect], 0, `Native summary disagrees with effect correspondence for ${effect}`);
    }
  }

  return releaseProvenCorrespondence(correspondence);
}

function provePrevented(effect, restriction, identityCoverage, probe, refusal) {
  let observed;
  try {
    observed = probe();
  } catch (error) {
    error.message += " [coveredBy: " + identityCoverage.join(", ") + "]";
    throw error;
  }
  if (!restriction || !restriction.prevented.includes(effect)) return refuse(refusal);
  return { coveredBy: Object.freeze([...identityCoverage, ...RESTRICTION_COVERAGE]), observed: Object.freeze(observed) };
}

function verifiedRestriction(completed, expected, armedMeta) {
  if (!armedMeta || !completed?.operationRestriction || !expected) return null;
  const identity = completed.binding?.expectedIdentity;
  if (!identity || identity.enrollmentId !== expected.enrollmentId ||
      identity.fingerprintSha256 !== expected.fingerprintSha256 ||
      identity.csrSpkiSha256 !== expected.csrSpkiSha256) return null;
  const armedCertificate = armedMeta.certificate;
  if (!armedCertificate || armedCertificate.enrollmentId !== expected.enrollmentId ||
      armedCertificate.fingerprintSha256 !== expected.fingerprintSha256 ||
      armedCertificate.csrSpkiSha256 !== expected.csrSpkiSha256) return null;
  if (completed.observationRunId !== armedMeta.observationRunId ||
      armedMeta.campaignObservationRunId !== armedMeta.observationRunId) return null;
  if (completed.principalSid !== "S-1-5-18" || armedMeta.principalSid !== "S-1-5-18") return null;
  if (armedMeta.protectedInstallation !== true || armedMeta.proofOnlyCapability !== true) return null;
  if (!isDeepStrictEqual(completed.host, armedMeta.host) || !isDeepStrictEqual(completed.worker, armedMeta.worker)) return null;
  const completedAt = completed.completedAt;
  if (typeof armedMeta.armedAt !== "string" || typeof completedAt !== "string" ||
      !(Date.parse(armedMeta.armedAt) < Date.parse(completedAt))) return null;
  const expectedRestriction = proofOnlyOperationRestriction({
    service: { host: armedMeta.host, worker: armedMeta.worker, principalSid: "S-1-5-18" },
    certificate: {
      enrollmentId: expected.enrollmentId,
      fingerprintSha256: expected.fingerprintSha256,
      csrSpkiSha256: expected.csrSpkiSha256,
    },
    window: {
      observationRunId: armedMeta.observationRunId,
      armedAt: armedMeta.armedAt,
      completedAt,
    },
  });
  return isDeepStrictEqual(completed.operationRestriction, expectedRestriction) ? expectedRestriction : null;
}

function releaseProvenCorrespondence(correspondence) {
  const refused = EFFECTS.filter(effect => correspondence[effect]?.refused !== undefined);
  if (refused.length > 0) {
    throw new Error("Proof-only correspondence is not proven: " +
      refused.map(effect => `${effect}: ${correspondence[effect].refused}`).join("; "));
  }
  return Object.freeze(Object.fromEntries(EFFECTS.map(effect =>
    [effect, Object.freeze({ ...correspondence[effect] })])));
}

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
  return binding;
}

function bindingSurface(snapshot) {
  if (!snapshot || snapshot.ok !== true || snapshot.aborted === true || snapshot.reason === "non-windows" ||
      snapshot.reason === "aborted" || snapshot.reason === "failed" || snapshot.reason === "missing" ||
      !Array.isArray(snapshot.bindings)) return null;
  const rows = [];
  for (const binding of snapshot.bindings) {
    const row = bindingRow(binding);
    if (!row) return null;
    rows.push(row);
  }
  return rows.sort((left, right) => `${left.keyedBy}\0${left.ipPort}\0${left.thumbprint}`
    .localeCompare(`${right.keyedBy}\0${right.ipPort}\0${right.thumbprint}`));
}

function httpSysLink(value) {
  if (!value || typeof value !== "object") return null;
  if (!isDeepStrictEqual(Object.keys(value).sort(), ["campaign", "contentSha256", "receiptId"])) return null;
  if (!HASH.test(value.receiptId || "") || !HASH.test(value.contentSha256 || "")) return null;
  const campaign = value.campaign;
  if (!campaign || typeof campaign !== "object") return null;
  if (!isDeepStrictEqual(Object.keys(campaign).sort(), ["approvalSha256", "candidateArchiveSha256", "captureId", "observationRunId", "preparationSha256"])) return null;
  for (const name of ["approvalSha256", "preparationSha256", "candidateArchiveSha256"]) {
    if (!HASH.test(campaign[name] || "")) return null;
  }
  if (!/^[a-f0-9]{32}$/.test(campaign.observationRunId || "") || !/^[a-f0-9]{32}$/.test(campaign.captureId || "")) return null;
  return value;
}

function parseRetainedRead(bytes, phase) {
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.equal(parsed.phase, phase, "Retained HTTP.sys snapshot is from another phase");
  assert.ok(parsed.read && typeof parsed.read === "object" && !Array.isArray(parsed.read),
    "Retained HTTP.sys snapshot is not the reader result");
  assert.equal(Object.hasOwn(parsed.read, "bindings") && parsed.read.ok !== true, false,
    "A failed HTTP.sys read must not carry a binding list");
  return parsed.read;
}

// The armed and complete snapshots stay in retention. The signed receipts
// carry the receipt id, content hash, and campaign. Those bytes are verified
// again here before a binding claim can use them.
function readReopenedHttpSysBindings({ armedReceipt, coverage, publicKey, readbacks }) {
  assert.ok(armedReceipt && typeof armedReceipt === "object" && coverage && publicKey && readbacks,
    "Signed armed receipt, coverage packet, and retained HTTP.sys readbacks are required");
  const armed = readSignedReview({ ...armedReceipt, publicKey });
  assert.equal(armed.schema, OBSERVATION, "Armed receipt is not the proof-only observation");
  assert.equal(armed.phase, "armed", "Armed receipt is not the armed observation");
  const envelope = coverage.incomplete ?? coverage;
  const packet = readSignedReview({ ...envelope, publicKey });
  assert.equal(packet.schema, COVERAGE, "Coverage packet is not the proof-only coverage record");
  assert.ok(INCOMPLETE_COVERAGE.has(packet.code), "Proof-only coverage is not an authenticated completion");
  const armedLink = httpSysLink(armed.httpSysBindings);
  const completeLink = httpSysLink(packet.httpSysBindings?.complete);
  assert.ok(armedLink && completeLink, "Signed proof-only observation has no retained HTTP.sys link");
  assert.deepEqual(packet.httpSysBindings.armed, armed.httpSysBindings,
    "Coverage packet does not carry the armed HTTP.sys link");
  assert.deepEqual(armedLink.campaign, packet.scope, "Armed HTTP.sys snapshot is from another campaign");
  assert.deepEqual(completeLink.campaign, packet.scope, "Complete HTTP.sys snapshot is from another campaign");
  assert.equal(armedLink.campaign.observationRunId, armed.observationRunId,
    "Retained HTTP.sys campaign is outside the armed replay window");
  assert.equal(completeLink.campaign.observationRunId, armed.observationRunId,
    "Retained HTTP.sys campaign is outside the armed replay window");
  for (const [phase, link, readback] of [["armed", armedLink, readbacks.armed], ["complete", completeLink, readbacks.complete]]) {
    assert.equal(readback?.receiptId, link.receiptId, "HTTP.sys readback does not match the signed link");
    verifyRetainedReadback(readback, readbacks);
    assert.equal(sha(readback.bytes), link.contentSha256, "Retained HTTP.sys bytes do not match the signed hash");
    parseRetainedRead(readback.bytes, phase);
  }
  const identity = armed.binding?.expectedIdentity ?? {};
  return Object.freeze({
    [REOPENED]: true,
    armed: parseRetainedRead(readbacks.armed.bytes, "armed"),
    complete: parseRetainedRead(readbacks.complete.bytes, "complete"),
    armedMeta: Object.freeze({
      armedAt: armed.armedAt,
      host: armed.host,
      worker: armed.worker,
      principalSid: armed.principalSid,
      observationRunId: armed.observationRunId,
      protectedInstallation: armed.protectedInstallation,
      proofOnlyCapability: armed.proofOnlyCapability,
      campaignObservationRunId: armedLink.campaign.observationRunId,
      certificate: Object.freeze({
        enrollmentId: identity.enrollmentId,
        fingerprintSha256: identity.fingerprintSha256,
        csrSpkiSha256: identity.csrSpkiSha256,
      }),
    }),
  });
}

function verifyRetainedReadback(readback, readbacks) {
  verifyRetainedNativeBytes(readback, { storeId: readbacks.storeId, publicKey: readbacks.publicKey });
}

function unavailableRead(snapshot) {
  return !snapshot || snapshot.ok !== true || snapshot.aborted === true ||
    snapshot.reason === "non-windows" || snapshot.reason === "aborted" ||
    snapshot.reason === "failed" || snapshot.reason === "missing";
}

function readArmedToCompleteBinding(completed, httpSysBindings, restriction) {
  const sources = Object.keys(completed?.readbackSha256 ?? {});
  assert.deepEqual(sources.filter(name => !OBSERVATION_SOURCES.includes(name)), [],
    "Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  if (!httpSysBindings || httpSysBindings[REOPENED] !== true) {
    return refuse("Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  }
  if (unavailableRead(httpSysBindings.armed) || unavailableRead(httpSysBindings.complete)) {
    return refuse("A failed, aborted, missing, or non-Windows HTTP.sys read is not proof of no binding change");
  }
  const armed = bindingSurface(httpSysBindings.armed);
  const atComplete = bindingSurface(httpSysBindings.complete);
  if (!armed || !atComplete) {
    return refuse("Signed proof-only observation has no binding-surface reader across the armed-to-complete window");
  }
  assert.deepEqual(atComplete, armed, "HTTP.sys binding set changed between arm and complete");
  if (!restriction || !restriction.prevented.includes("bindingMutations")) {
    return refuse("Identical HTTP.sys bindings do not prove there were no intermediate binding changes");
  }
  return {
    coveredBy: Object.freeze(["listHttpSysBindings", ...RESTRICTION_COVERAGE]),
    observed: Object.freeze({ bindings: Object.freeze(atComplete.map(binding => Object.freeze({ ...binding }))), prevented: true }),
  };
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
  const mutations = completed.mutations ?? {};
  if (completed.mutations !== undefined) {
    assert.ok(mutations && typeof mutations === "object" && !Array.isArray(mutations), "Native mutation summary required");
  }
  for (const effect of ["caSubmissions", "caRetrievals"]) {
    if (Object.hasOwn(mutations, effect)) {
      throw new Error(`Signed ${effect} is not a submission or retrieval measurement`);
    }
  }
  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    if (Object.hasOwn(mutations, effect) &&
        !(Number.isSafeInteger(mutations[effect]) && mutations[effect] >= 0)) {
      throw new Error(`Native mutation summary missing ${effect}`);
    }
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

async function retainProofOnlyHttpSysReads(armedRead, completeRead) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const storeId = sha(publicKey.export({ type: "spki", format: "der" }));
  const records = new Map();
  const retention = {
    publicKey,
    async writeAndFlush({ bytes, contentSha256 }) {
      const receiptId = sha(Buffer.from(JSON.stringify({ storeId, contentSha256 })));
      records.set(receiptId, Buffer.from(bytes));
      return { receiptId, contentSha256, storeId, flushCompleted: true };
    },
    async readBack({ receiptId, nonce }) {
      const bytes = records.get(receiptId);
      const contentSha256 = sha(bytes);
      const signature = sign(null, Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256 })), privateKey);
      return { bytes, signature };
    },
  };
  const signal = AbortSignal.timeout(5000);
  const retain = (phase, read) => retainCaExportBytes({
    bytes: Buffer.from(JSON.stringify({ phase, read })), retention, storeId, publicKey, signal,
  });
  return {
    storeId, publicKey,
    armed: await retain("armed", armedRead),
    complete: await retain("complete", completeRead),
  };
}

function httpSysRetentionLink(readback, campaign) {
  return { receiptId: readback.receiptId, contentSha256: sha(readback.bytes), campaign: { ...campaign } };
}

module.exports = { buildProofOnlyEffectCorrespondence, readCapturedProofOnlyCa,
  readReopenedHttpSysBindings, retainProofOnlyHttpSysReads, httpSysRetentionLink, EFFECTS };
