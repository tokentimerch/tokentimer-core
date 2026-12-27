"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { X509Certificate, createHash } = require("node:crypto");
const path = require("node:path");
const { admitAcmeFileIssuanceReceipt } = require("../../apps/api/services/certops/acmeFileIssuanceReceipts");
const fixtures = path.resolve(__dirname, "../../packages/agent/src/verify/fixtures");
// The form that the agent sends.
const pem = name => new X509Certificate(fs.readFileSync(path.join(fixtures, name))).toString();
const receipt = { operationId: "job", accountId: "account-1", directoryUrl: "https://ca.example/directory", accountUri: "https://ca.example/account/1", certificatePem: pem("selfsigned.crt.pem"), issuerPem: pem("selfsigned.crt.pem") };
receipt.certificateSha256 = createHash("sha256").update(new X509Certificate(receipt.certificatePem).raw).digest("hex");
receipt.issuerSha256 = receipt.certificateSha256;
const args = { agent: { id: "agent", workspaceId: "workspace" }, jobId: "job", claimId: "claim", attemptCount: 1, receipt };
test("rejects receipts without a matching live claim and verified certificate", async () => {
  let calls = 0;
  await assert.rejects(admitAcmeFileIssuanceReceipt({ ...args, client: { query: async () => { calls++; return { rows: [] }; } } }), /Invalid ACME/);
  assert.equal(calls, 1);
});
test("rejects an operation ID other than the signed job ID", async () => {
  await assert.rejects(admitAcmeFileIssuanceReceipt({ ...args, receipt: { ...receipt, operationId: "other-job" }, client: { query: async () => { throw new Error("unexpected query"); } } }), /Invalid ACME/);
});
test("rejects a directory/account origin mismatch before querying", async () => {
  await assert.rejects(admitAcmeFileIssuanceReceipt({ ...args, receipt: { ...receipt, accountUri: "https://other.example/account/1" }, client: { query: async () => { throw new Error("unexpected query"); } } }), /Invalid ACME/);
});
test("rejects any text around either certificate before querying", async () => {
  const extra = `${receipt.certificatePem}-----BEGIN NOTE-----\nAAAA\n-----END NOTE-----\n`;
  for (const field of ["certificatePem", "issuerPem"]) {
    for (const value of [extra, receipt[field].trim(), `note\n${receipt[field]}`, receipt[field].replaceAll("\n", "\r\n")]) {
      await assert.rejects(admitAcmeFileIssuanceReceipt({ ...args, receipt: { ...receipt, [field]: value }, client: { query: async () => { throw new Error("unexpected query"); } } }), /Invalid ACME/);
    }
  }
});
test("inserts the certificate and issuer fingerprints after claim evidence matches", async () => {
  const calls = [];
  const result = await admitAcmeFileIssuanceReceipt({ ...args, client: { query: async (sql, params) => { calls.push({ sql, params }); return { rows: calls.length === 1 ? [{ id: "job", managed_certificate_id: "managed" }] : calls.length === 2 ? [{ id: "identity" }] : [] }; } } });
  assert.equal(calls.length, 4);
  assert.match(result.fingerprintSha256, /^[a-f0-9]{64}$/);
  assert.equal(calls[3].params[6], result.fingerprintSha256);
  assert.equal(calls[3].params[7], result.issuerFingerprintSha256);
});
