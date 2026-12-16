"use strict";
/** Pure adverse proof contracts; never executes native Windows operations. */
const assert = require("node:assert/strict"), test = require("node:test");
const fixture = require("../tests/e2e/helpers/certops-windows-certificate-dry-run");
test("IIS deploy import must match the trusted peer and issued identity", () => {
  const { X509Certificate } = require("node:crypto");
  const leaf = new X509Certificate(require("node:fs").readFileSync(
    require("node:path").join(__dirname, "../tests/wildcard-vault/renewed-public.crt.pem")));
  const input = { raw: leaf.raw, domain: "valid.example.com",
    thumbprint: leaf.fingerprint.replace(/:/g, ""), fingerprint: leaf.fingerprint256.replace(/:/g, "").toLowerCase() };
  assert.deepEqual(fixture.verifiedLeaf(input).raw, leaf.raw);
  for (const change of [
    { domain: "different.example.test" }, { thumbprint: "0".repeat(40) }, { fingerprint: "0".repeat(64) },
    { raw: Buffer.concat([leaf.raw, leaf.raw]) }, { raw: Buffer.from(leaf.toString()) },
  ]) assert.throws(() => fixture.verifiedLeaf({ ...input, ...change }));
});
test("installed IIS dry runs satisfy the service contract for each operation", () => {
  const { randomUUID } = require("node:crypto");
  const { buildPublicWindowsIssue } = require("../tests/e2e/helpers/certops-windows-public-issuance");
  const { deriveRenewalProfileFromIssuedCertificate } = require("../apps/api/services/certops/renewalProfileDerivation");
  const { validateJobPayloadForOperation } = require("../apps/api/services/certops/jobs");
  const domain = "web.example.test", certificateId = randomUUID(), agentId = randomUUID();
  const { body: { payload: issuePayload } } = buildPublicWindowsIssue({
    workspaceId: randomUUID(), domain, site: "Qualification", port: 443,
    keyProfile: { keyAlgorithm: "rsa", keySize: 2048 }, caEndpoint: "https://ca.example.test/dir",
  });
  const profile = deriveRenewalProfileFromIssuedCertificate({
    payload: { ...issuePayload, certificateId, keyMode: "os-store-managed" },
    certificate: { commonName: domain, subjectAltNames: [domain] },
  });
  const input = { issuePayload, certificateId, agentId, profile };
  const deploy = fixture.buildDryRunPayload("deploy", input);
  assert.deepEqual(deploy, { certificateId, agentId, target: issuePayload.target });
  validateJobPayloadForOperation(deploy, "deploy");
  for (const extra of [{ commandRef: issuePayload.commandRef }, { keyMode: "os-store-managed" }]) {
    assert.throws(() => validateJobPayloadForOperation({ ...deploy, ...extra }, "deploy"),
      { code: "CERTOPS_JOB_EXECUTION_FIELD_INVALID" });
  }

  const renew = fixture.buildDryRunPayload("renew", input);
  assert.deepEqual(renew, { ...issuePayload, certificateId, agentId, keyMode: "os-store-managed", renewalProfile: profile });
  validateJobPayloadForOperation(renew, "renew");
  assert.throws(() => fixture.buildDryRunPayload("issue", input));
});
const proof = () => ({ scope: fixture.scope, admission: "production-service-explicit-mode", deployPlanSteps: 3, renewPlanSteps: 6, ...Object.fromEntries(fixture.fields.map(field => [field, true])) });
test("Windows certificate dry-run proof rejects every missing or false native observation", () => {
  assert.equal(fixture.verifyProof(proof()), true);
  for (const field of fixture.fields) { const missing = proof(); delete missing[field]; assert.throws(() => fixture.verifyProof(missing)); assert.throws(() => fixture.verifyProof({ ...proof(), [field]: false })); }
  for (const change of [{ privateKey: "forbidden" }, { scope: "full-native-execution" }, { admission: "public-route" }, { renewPlanSteps: 0 }]) assert.throws(() => fixture.verifyProof({ ...proof(), ...change }));
});
test("persisted Windows dry-run plan requires authentic mode, action and unique complete step set", () => {
  const rows = () => Array.from({ length: 3 }, (_, index) => ({ evidence_type: "policy.checked", summary: "Dry run plan for deploy fixture", metadata: { dryRun: true, jobMode: "dry_run", action: "deploy", planStep: index + 1 } }));
  const terminal = { claim_id: "claim", claimed_by_agent_id: "agent" };
  const plans = rows().map(row => ({ ...row, claim_id: "claim", created_by_agent_id: "agent" }));
  fixture.verifyPlan(plans, "deploy", 3, terminal);
  for (const field of ["claim_id", "created_by_agent_id"]) {
    assert.throws(() => fixture.verifyPlan([{ ...plans[0], [field]: "other" }, ...plans.slice(1)], "deploy", 3, terminal));
  }
  const arrayMetadata = rows().map(row => ({ ...row, metadata: Object.entries(row.metadata).map(([name, value]) => ({ name, value })) })); fixture.verifyPlan(arrayMetadata, "deploy", 3);
  assert.throws(() => fixture.verifyPlan(rows().slice(1), "deploy", 3));
  for (const [field, value] of [["dryRun", false], ["jobMode", "real"], ["action", "renew"], ["planStep", 3]]) { const changed = rows(); changed[0].metadata[field] = value; assert.throws(() => fixture.verifyPlan(changed, "deploy", 3)); }
  assert.throws(() => fixture.verifyPlan([...rows(), { evidence_type: "deployment.updated" }], "deploy", 3));
});
