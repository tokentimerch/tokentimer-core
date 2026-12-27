"use strict";

// A renewal records the Certbot account that the agent's local mapping selects.
// Unusable evidence may cost CA revocation, never the renewal itself.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { createWorkspace, issuerPem, pool, query } = require("./issuer-revocation-fixture");
const { ensureActiveSigningKey } = require("../../apps/api/services/certops/jobSigning");
const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
const { claimJobs } = require("../../apps/api/services/certops/agentDispatch");
const { validateSignedJob } = require("../../packages/contracts/certops/validate-signed-job.cjs");

const renewedPem = new X509Certificate(fs.readFileSync(path.resolve(__dirname, "../../packages/agent/src/verify/fixtures/wrong-san.crt.pem"))).toString();
const digest = pem => createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");
const renewed = digest(renewedPem);
const DIRECTORY = "https://ca.example/directory";
const RENEWAL_CAPABILITIES = ["issuer-acme-revocation-v1", "evidence-claim-binding-v1", "certbot-account-evidence-v1"];

before(() => ensureActiveSigningKey());
after(() => pool.end());

async function renewal({ capabilities = RENEWAL_CAPABILITIES, env = {} } = {}) {
  const f = await createWorkspace({ approval: false, receipt: false });
  Object.assign(f.env, env);
  await query(`UPDATE certops_agents SET declared_capabilities = $2, declared_target_selectors = '["valid.example.com"]' WHERE id = $1`, [f.agentRowId, JSON.stringify(capabilities)]);
  const { id } = await createCertificateJob({ client: pool, env: f.env, workspaceId: f.workspaceId, operation: "renew", source: "api",
    subjectType: "managed_certificate", subjectId: f.registrationId,
    payload: { caEndpoint: DIRECTORY, acmeKind: "certbot", target: { type: "domain", reference: "valid.example.com" }, sans: ["valid.example.com"],
      certPath: "/etc/tls/valid.pem" } });
  const { jobs: [signed] } = await claimJobs({ agent: f.agent, envelope: f.envelope(), env: f.env, deps: f.deps, body: { supportedActions: ["renew"], maxJobs: 1 } });
  assert.equal(signed.jobId, id);
  await f.start(signed);
  await query(`INSERT INTO certificate_evidence(workspace_id, job_id, claim_id, attempt_count, created_by_agent_id, evidence_type, subject_type, subject_id, metadata)
    VALUES ($1, $2, $3, 1, $4, 'validation.passed', 'managed_certificate', $5, $6)`, [f.workspaceId, id, signed.claimId, f.agentRowId, f.registrationId,
    { step: "verify", fingerprintSha256: renewed, validTo: new X509Certificate(renewedPem).validToDate.toISOString() }]);
  const receipt = (changes = {}) => ({ operationId: id, accountId: "a".repeat(32), accountUri: "https://ca.example/acct/1", directoryUrl: DIRECTORY,
    certificatePem: renewedPem, certificateSha256: renewed, issuerPem, issuerSha256: digest(issuerPem), ...changes });
  const finish = async fileAcmeIssuanceReceipt => {
    await f.report(signed, { status: "succeeded", ...(fileAcmeIssuanceReceipt ? { fileAcmeIssuanceReceipt } : {}) });
    const [certificate] = await query("SELECT fingerprint_sha256 AS fingerprint FROM managed_certificates WHERE id = $1", [f.registrationId]);
    return { status: (await f.job(id)).status, fingerprint: certificate.fingerprint, reasons: (await f.read()).eligibility.reasons.map(reason => reason.code) };
  };
  return { f, id, signed, receipt, finish };
}

test("a renewal with a mapped account makes its new certificate revocable", async () => {
  const { f, signed, receipt, finish } = await renewal();
  assert.equal(signed.certbotAccountEvidence, true);
  // This manual payload omits two fields that the job schema requires.
  assert.equal(validateSignedJob({ schemaVersion: 1, keyMode: "agent-local", ...signed }).valid, true);
  assert.equal(validateSignedJob({ schemaVersion: 1, keyMode: "agent-local", ...signed, certbotAccountEvidence: false }).valid, false);
  assert.deepEqual((await f.read()).eligibility.reasons.map(reason => reason.code), ["receipt_missing"]);
  assert.deepEqual(await finish(receipt()), { status: "succeeded", fingerprint: renewed, reasons: [] });
  const { job } = await f.request({ expectedFingerprintSha256: renewed });
  const [revocation] = await f.claim();
  assert.equal(revocation.jobId, job.id);
  assert.equal(revocation.payload.issuerRevocation.certificateSha256, renewed);
  assert.equal(revocation.payload.issuerRevocation.accountUri, "https://ca.example/acct/1");
});

test("missing or unusable evidence never changes the renewal result", async () => {
  for (const change of [null, { certificateSha256: "c".repeat(64) }, { directoryUrl: "https://other.example/directory" }, { operationId: "other" },
    { accountUri: "https://other.example/acct/1" }, { issuerPem: renewedPem }]) {
    const { f, signed, receipt, finish } = await renewal();
    const sent = change && receipt(change);
    assert.deepEqual(await finish(sent), { status: "succeeded", fingerprint: renewed, reasons: ["receipt_missing"] });
    // The agent repeats its result when the acknowledgement was lost.
    await f.report(signed, { status: "succeeded", ...(sent ? { fileAcmeIssuanceReceipt: sent } : {}) });
  }
});

test("Core asks for evidence only from a capable agent of a self-hosted Core", async () => {
  for (const options of [{ capabilities: ["evidence-claim-binding-v1"] }, { env: { TT_DEPLOYMENT: "hosted" } }]) {
    const { f, id, signed, receipt } = await renewal(options);
    assert.equal(signed.certbotAccountEvidence, undefined);
    await f.report(signed, { status: "succeeded", fileAcmeIssuanceReceipt: receipt() });
    assert.equal((await f.job(id)).status, "succeeded");
    // Unrequested evidence is valid on a self-hosted Core and ignored elsewhere.
    const stored = await query("SELECT job_id FROM certops_acme_file_issuance_receipts WHERE workspace_id = $1", [f.workspaceId]);
    assert.equal(stored.length, options.env ? 0 : 1);
  }
});
