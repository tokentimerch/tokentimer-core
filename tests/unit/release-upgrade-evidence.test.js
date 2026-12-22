"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const plan = require("../fixtures/release-upgrade-qualification.json");
const { currentSchemaVersion, qualificationFingerprint, verifyEvidence } = require("../../scripts/verify-release-upgrade-evidence.cjs");
const { assertMcpInitialization } = require("../helpers/release-upgrade-machine.cjs");

function report(schemaVersion = 1, pathIndex = 0) {
  const expanded = schemaVersion >= 2;
  const withSaml = schemaVersion >= 3;
  const outside = structuredClone(plan.outsideSourceReceipt);
  if (schemaVersion === 2) outside.unshift({
    id: "saml-login-continuity", status: "NOT RUN", reason: "requires-a-separate-signed-saml-browser-rehearsal",
  });
  return {
    schemaVersion,
    ...(schemaVersion === currentSchemaVersion ? { harnessSha256: qualificationFingerprint() } : {}),
    ...(schemaVersion === 4 ? { harnessSha256: "sha256:597c52b1b4ca5f08a754ab3da93e8bbe0876d5e4c96fc2ba691f8e10cbc0560f" } : {}),
    ...(expanded ? { status: "PASS", outsideSourceReceipt: outside } : {}),
    paths: [structuredClone(plan.paths[pathIndex])].map(path => ({
      id: path.id,
      baseline: path.baseline,
      candidate: withSaml ? path.candidate : path.historicalCandidate,
      postgresMajor: path.postgresMajor,
      postgresImage: path.postgresImage,
      ...(withSaml ? { postgresVersion: path.postgresVersion, samlIdpImage: path.samlIdpImage } : {}),
      scope: "core-source-and-logical-restore",
      scenarios: [...path.scenarios, ...(expanded ? path.continuityScenarios : []), ...(withSaml ? path.samlScenarios : [])].map(id => ({
        id, status: expanded ? "PASS" : "passed",
      })),
    })),
  };
}

test("accepts final and historically scoped receipts without confusing their scope", () => {
  verifyEvidence(report(currentSchemaVersion), plan, { requireFinal: true });
  verifyEvidence(report(currentSchemaVersion, 1), plan, { requireFinal: true });
  for (const version of [1, 2, 3, 4]) {
    verifyEvidence(report(version));
    assert.throws(() => verifyEvidence(report(version), plan, { requireFinal: true }), /current qualification harness/);
  }
});

test("keeps the published-source probe and the historical v4 receipt separate", () => {
  const probe = report(currentSchemaVersion, 1);
  probe.paths[0].candidate = plan.paths[0].candidate;
  assert.throws(() => verifyEvidence(probe), /Candidate source identity differs/);
  assert.throws(() => verifyEvidence(report(4, 1)), /Unexpected path evidence/);
  const historical = report(4);
  historical.harnessSha256 = qualificationFingerprint();
  assert.throws(() => verifyEvidence(historical), /Historical qualification harness fingerprint differs/);
});

test("requires the current harness fingerprint and rejects relabeled historical receipts", () => {
  const historical = report(3);
  historical.schemaVersion = currentSchemaVersion;
  assert.throws(() => verifyEvidence(historical), /Unexpected final receipt fields/);
  const current = report(currentSchemaVersion);
  assert.match(current.harnessSha256, /^sha256:[a-f0-9]{64}$/);
  assert.equal(current.harnessSha256, report(currentSchemaVersion).harnessSha256);
  for (const wrongFingerprint of ["sha256:invalid", `sha256:${"0".repeat(64)}`]) {
    current.harnessSha256 = wrongFingerprint;
    assert.throws(() => verifyEvidence(current), /Qualification harness fingerprint differs/);
  }
});

test("expanded receipts require continuity results and keep other qualification explicit", () => {
  const incomplete = report(currentSchemaVersion);
  incomplete.paths[0].scenarios.pop();
  assert.throws(() => verifyEvidence(incomplete), /scenario/);
  const failed = report(currentSchemaVersion);
  failed.status = "FAIL";
  assert.throws(() => verifyEvidence(failed), /did not pass/);
  for (const status of ["FAIL", "BLOCKED", "NOT RUN"]) {
    const result = report(currentSchemaVersion);
    result.paths[0].scenarios.at(-1).status = status;
    assert.throws(() => verifyEvidence(result), /Unsuccessful scenario/);
  }
  const crossedScope = report(currentSchemaVersion);
  crossedScope.outsideSourceReceipt[0].status = "PASS";
  assert.throws(() => verifyEvidence(crossedScope), /outside the source receipt/);
});

test("rejects final evidence with stale runtime identities or unapproved payload data", () => {
  const wrongIdp = report(currentSchemaVersion);
  wrongIdp.paths[0].samlIdpImage = "quay.io/keycloak/keycloak:latest";
  assert.throws(() => verifyEvidence(wrongIdp), /SAML IdP identity differs/);
  const wrongPostgres = report(currentSchemaVersion);
  wrongPostgres.paths[0].postgresVersion = "16.1";
  assert.throws(() => verifyEvidence(wrongPostgres), /PostgreSQL version differs/);
  const oldCandidate = report(currentSchemaVersion);
  oldCandidate.paths[0].candidate = plan.paths[0].historicalCandidate;
  assert.throws(() => verifyEvidence(oldCandidate), /Candidate source identity differs/);
  const unexpected = report(currentSchemaVersion);
  unexpected.paths[0].scenarios.at(-1).session = "synthetic forbidden field";
  assert.throws(() => verifyEvidence(unexpected), /Unexpected final scenario fields/);
});

test("MCP initialization requires a correlated protocol result even when HTTP succeeds", () => {
  const body = {
    jsonrpc: "2.0", id: 1,
    result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "tokentimer", version: "1" } },
  };
  assertMcpInitialization({ status: 200, body }, 1);
  const asEvent = value => ({
    status: 200, headers: new Headers({ "content-type": "text/event-stream" }),
    text: `event: message\r\ndata: ${JSON.stringify(value)}\r\n\r\n`,
  });
  assertMcpInitialization(asEvent(body), 1);
  const failed = { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "Invalid params" } };
  for (const response of [{ status: 200, body: failed }, asEvent(failed)]) {
    assert.throws(() => assertMcpInitialization(response, 1), /JSON-RPC returned an error/);
  }
  assert.throws(() => assertMcpInitialization({ status: 200, body: { ...body, id: 2 } }, 1), /response ID/);
  assert.throws(() => assertMcpInitialization({
    status: 200, body: { ...body, result: { ...body.result, protocolVersion: "unsupported" } },
  }, 1), /negotiate/);
  assert.throws(() => assertMcpInitialization({ status: 200, body: { ...body, result: {} } }, 1), /negotiate/);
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
