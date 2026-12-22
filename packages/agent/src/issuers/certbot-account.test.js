"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { mappedAccount, resolveAccount, receiptFor } = require("./certbot-account");
test("legacy account absence remains compatible", () => {
  assert.equal(resolveAccount({ job: {} }), null);
});
test("account selection fails closed without protected mapping", () => {
  assert.throws(() => resolveAccount({ job: { action: "renew", certbotAccount: { accountId: "a".repeat(32), accountUri: "https://ca.example/acct/1", directoryUrl: "https://ca.example/directory" }, caEndpoint: "https://ca.example/directory" }, mappings: [], stateDir: "/tmp/state", policyEngine: { checkCaEndpoint: () => ({ allowed: true }) } }));
});
test("receipt is omitted without authoritative registration and certificate proof", () => {
  assert.equal(receiptFor({ account: { accountDirectory: "/nonexistent" }, certificatePem: "", operationId: "job-1" }), null);
});

// skip-reason: platform
test("first issuance maps local account without certificate ID and creates a proven receipt", { skip: process.platform !== "linux" }, (t) => {
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const { X509Certificate, createHash } = require("node:crypto");
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "certbot-account-"));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
  const accountId = "a".repeat(32), directoryUrl = "https://ca.example/directory", accountUri = "https://ca.example/acct/1";
  const accountDirectory = path.join(stateDir, "acme", "certbot", "config", "accounts", "ca.example", "directory", accountId);
  fs.mkdirSync(accountDirectory, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(accountDirectory, "regr.json"), JSON.stringify({ uri: accountUri }), { mode: 0o600 });
  const job = { action: "renew", workspaceId: "workspace-1", agentId: "agent-1", caEndpoint: directoryUrl, certbotAccount: { accountId, accountUri, directoryUrl } };
  const mappings = [{ workspaceId: job.workspaceId, agentId: job.agentId, accountId, accountUri, directoryUrl, approvedOrigin: "https://ca.example", accountDirectory }];
  const account = resolveAccount({ job, mappings, stateDir, policyEngine: { checkCaEndpoint: () => ({ allowed: true }) } });
  const select = (entries) => resolveAccount({ job, mappings: entries, stateDir, policyEngine: { checkCaEndpoint: () => ({ allowed: true }) } });
  // Two registrations may share the account; two directories stay ambiguous.
  assert.equal(select([{ ...mappings[0], registrationId: "one" }, { ...mappings[0], registrationId: "two" }]).accountDirectory, accountDirectory);
  assert.throws(() => select([mappings[0], { ...mappings[0], accountDirectory: `${accountDirectory}-other` }]), /policy unavailable/);
  // A renewal uses the account mapped to its own registration, or none at all.
  let unusable = 0;
  const renewal = (changes = {}, entries = [{ ...mappings[0], registrationId: "one" }]) => mappedAccount({
    job: { ...job, certbotAccount: undefined, certbotAccountEvidence: true, certificateId: "one", ...changes }, mappings: entries, stateDir,
    policyEngine: { checkCaEndpoint: () => ({ allowed: true }) }, onUnusable: () => { unusable++; },
  });
  assert.deepEqual(renewal(), { accountId, accountUri, directoryUrl, accountDirectory });
  for (const changes of [{ certbotAccountEvidence: undefined }, { certificateId: "two" }, { workspaceId: "other" }, { caEndpoint: "https://other.example/directory" }]) {
    assert.equal(renewal(changes), null);
  }
  assert.equal(renewal({}, undefined)?.accountId, accountId);
  assert.equal(renewal({}, null), null);
  assert.equal(unusable, 3, "A mapping that matches nothing is reported");
  const duplicate = { ...mappings[0], registrationId: "one" };
  assert.equal(renewal({}, [duplicate, duplicate]), null);
  assert.equal(renewal({}, [{ ...duplicate, accountUri: "https://ca.example/acct/other" }]), null);
  assert.equal(unusable, 5);
  const chain = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf-fullchain.crt.pem"), "utf8");
  const blocks = chain.match(/-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g);
  const [leafPem, issuerPem] = blocks;
  const receipt = receiptFor({ account, certificatePem: leafPem + issuerPem, operationId: "first-job" });
  assert.equal(receipt.operationId, "first-job");
  assert.equal(receipt.accountUri, accountUri);
  assert.equal(receipt.certificateSha256, createHash("sha256").update(new X509Certificate(leafPem).raw).digest("hex"));
  assert.equal(receipt.issuerSha256, createHash("sha256").update(new X509Certificate(issuerPem).raw).digest("hex"));
  fs.writeFileSync(path.join(accountDirectory, "regr.json"), JSON.stringify({ uri: "https://ca.example/acct/other" }));
  assert.equal(receiptFor({ account, certificatePem: leafPem + issuerPem, operationId: "first-job" }), null);
});
