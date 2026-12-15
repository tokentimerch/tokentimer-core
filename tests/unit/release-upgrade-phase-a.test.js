"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const plan = require("../fixtures/release-upgrade-phase-a.json");
const { verifyEvidence } = require("../../scripts/verify-release-upgrade-phase-a.cjs");

function report(schemaVersion = 1) {
  const expanded = schemaVersion >= 2;
  const final = schemaVersion === 3;
  const outside = structuredClone(plan.outsideSourceReceipt);
  if (schemaVersion === 2) outside.unshift({
    id: "saml-login-continuity", status: "NOT RUN", reason: "requires-a-separate-signed-saml-browser-rehearsal",
  });
  return {
    schemaVersion,
    ...(expanded ? { status: "PASS", outsideSourceReceipt: outside } : {}),
    paths: structuredClone(plan.paths).map(path => ({
      id: path.id,
      baseline: path.baseline,
      candidate: final ? path.candidate : path.historicalCandidate,
      postgresMajor: path.postgresMajor,
      postgresImage: path.postgresImage,
      ...(final ? { postgresVersion: path.postgresVersion, samlIdpImage: path.samlIdpImage } : {}),
      scope: "core-source-and-logical-restore",
      scenarios: [...path.scenarios, ...(expanded ? path.continuityScenarios : []), ...(final ? path.samlScenarios : [])].map(id => ({
        id, status: expanded ? "PASS" : "passed",
      })),
    })),
  };
}

test("accepts final and historically scoped receipts without confusing their scope", () => {
  verifyEvidence(report());
  verifyEvidence(report(2));
  verifyEvidence(report(3), plan, { requireFinal: true });
  for (const version of [1, 2]) {
    assert.throws(() => verifyEvidence(report(version), plan, { requireFinal: true }), /requires a SAML continuity receipt/);
  }
});

test("expanded receipts require continuity results and keep other qualification explicit", () => {
  const incomplete = report(3);
  incomplete.paths[0].scenarios.pop();
  assert.throws(() => verifyEvidence(incomplete), /scenario/);
  const failed = report(3);
  failed.status = "FAIL";
  assert.throws(() => verifyEvidence(failed), /did not pass/);
  for (const status of ["FAIL", "BLOCKED", "NOT RUN"]) {
    const result = report(3);
    result.paths[0].scenarios.at(-1).status = status;
    assert.throws(() => verifyEvidence(result), /Unsuccessful scenario/);
  }
  const crossedScope = report(3);
  crossedScope.outsideSourceReceipt[0].status = "PASS";
  assert.throws(() => verifyEvidence(crossedScope), /outside the source receipt/);
});

test("rejects final evidence with stale runtime identities or unapproved payload data", () => {
  const wrongIdp = report(3);
  wrongIdp.paths[0].samlIdpImage = "quay.io/keycloak/keycloak:latest";
  assert.throws(() => verifyEvidence(wrongIdp), /SAML IdP identity differs/);
  const wrongPostgres = report(3);
  wrongPostgres.paths[0].postgresVersion = "16.1";
  assert.throws(() => verifyEvidence(wrongPostgres), /PostgreSQL version differs/);
  const oldCandidate = report(3);
  oldCandidate.paths[0].candidate = plan.paths[0].historicalCandidate;
  assert.throws(() => verifyEvidence(oldCandidate), /Candidate source identity differs/);
  const unexpected = report(3);
  unexpected.paths[0].scenarios.at(-1).session = "synthetic forbidden field";
  assert.throws(() => verifyEvidence(unexpected), /Unexpected final scenario fields/);
});

test("rejects missing or duplicated path and scenario evidence", () => {
  const missing = report();
  missing.paths.pop();
  assert.throws(() => verifyEvidence(missing), /path evidence/);
  const duplicate = report();
  duplicate.paths.push(duplicate.paths[0]);
  assert.throws(() => verifyEvidence(duplicate), /path evidence/);
  const incomplete = report();
  incomplete.paths[0].scenarios.pop();
  assert.throws(() => verifyEvidence(incomplete), /scenario/);
  const repeated = report();
  repeated.paths[0].scenarios[0] = repeated.paths[0].scenarios[1];
  assert.throws(() => verifyEvidence(repeated), /scenario/);
});

test("rejects unsuccessful scenarios and stale source identities", () => {
  for (const status of ["failed", "skipped", "cancelled", "not_run"]) {
    const unsuccessful = report();
    unsuccessful.paths[0].scenarios[0].status = status;
    assert.throws(() => verifyEvidence(unsuccessful), /Unsuccessful scenario/);
  }
  for (const source of ["baseline", "candidate"]) {
    const stale = report();
    stale.paths[0][source].commit = "1".repeat(40);
    assert.throws(() => verifyEvidence(stale), /identity differs/);
  }
  const image = report();
  image.paths[0].postgresImage = `sha256:${"1".repeat(64)}`;
  assert.throws(() => verifyEvidence(image), /PostgreSQL image identity differs/);
});
