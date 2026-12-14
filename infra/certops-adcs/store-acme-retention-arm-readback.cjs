"use strict";

const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { buildAcmeRetentionBinding, verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { openAcmeStoreRetentionHttpsClient } = require("./store-cut-custody-https.cjs");
const { probeAcmeStorePrivateRetention, retainAcmeStoreOriginalBootstrap, verifyAcmeStoreBootstrapPrivateReadback } =
  require("./store-acme-receiver-private-readback.cjs");
const { readAcmeStoreReceiverRequest } = require("./store-acme-receiver-request.cjs");

const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration";
const ORIGIN = "https://10.64.0.6:3444";

function planAcmeRetentionArmReads({ preflight, subscriptionId, observedMemberVmId, observedControllerVmId }) {
  assert.ok(preflight.request.retention, "The approved ACME request does not authorize retention-only custody");
  const binding = buildAcmeRetentionBinding({ preflight, subscriptionId, observedMemberVmId, observedControllerVmId,
    originalControllerVmId: preflight.request.retention.controllerVmId });
  assert.ok(Date.now() < binding.expiresUnixMs, "Original ACME retention lease expired");
  return { nonce: randomBytes(32).toString("hex"), expectedOrigin: ORIGIN,
    bindingBase64: Buffer.from(JSON.stringify(binding)).toString("base64") };
}

function readRoleFile(name) {
  const pathname = path.win32.join(ROLE_ROOT, name);
  const item = fs.lstatSync(pathname);
  assert.ok(item.isFile() && item.nlink === 1 && item.size > 0 && item.size <= 16384 &&
    fs.realpathSync(pathname).toLowerCase() === pathname.toLowerCase(), "Original bounded ACME custody role file required");
  return fs.readFileSync(pathname);
}

function readOriginalMemberRetention(admission, now = Date.now()) {
  const approved = verifyAcmeRetentionAdmission({ ...admission, now });
  const { preflight, subscriptionId } = admission;
  const request = readAcmeStoreReceiverRequest(Buffer.from(preflight.requestBase64, "base64"),
    preflight.approval.manifestSha256, preflight.prepared, now);
  const receiver = { expiresAt: preflight.prepared.expiresAt, preparationSha256: preflight.prepared.preparationDigest,
    memberVmId: preflight.prepared.memberVmId, workflowCommit: preflight.workflowCommit, resourceGroup: preflight.prepared.resourceGroup };
  return { approved, reviewed: { receiver, approval: preflight.approval, request, subscriptionId } };
}

function openOriginalMemberRetention(admission, signal) {
  assert.equal(process.platform, "win32");
  signal.throwIfAborted();
  const now = Date.now();
  const { approved, reviewed } = readOriginalMemberRetention(admission, now);
  const tlsIdentity = { ca: readRoleFile("controller.pem"), cert: readRoleFile("custody-relay.pem"),
    key: readRoleFile("custody-relay-key.pem") };
  const custody = openAcmeStoreRetentionHttpsClient({ admission: { ...admission, now }, signal, tlsIdentity,
    publicKey: approved.signerPublicKey });
  return Object.freeze({ reviewed, signal: custody.signal, [Symbol.dispose]: custody.close,
    privateRetention: Object.freeze({ retentionBinding: custody.binding, native: custody.native,
      approvedSignerSha256: approved.signerSpkiSha256 }) });
}

async function probeOriginalMember(admission) {
  using custody = openOriginalMemberRetention(admission, AbortSignal.timeout(15000));
  await probeAcmeStorePrivateRetention({ ...custody.privateRetention, reviewed: custody.reviewed, signal: custody.signal });
}

async function main(mode) {
  const input = fs.readFileSync(0, "utf8").trim();
  assert.ok(input.length > 0 && input.length <= 131072);
  if (mode === "--probe") {
    const bytes = Buffer.from(input, "base64");
    assert.equal(bytes.toString("base64"), input);
    await probeOriginalMember(JSON.parse(bytes.toString("utf8")));
    return "ACME_RETENTION_MTLS_PROBE_VERIFIED";
  }
  const data = JSON.parse(input);
  if (mode === "--retain-bootstrap") {
    const { admission, bootstrap } = data;
    using custody = openOriginalMemberRetention(admission, AbortSignal.timeout(30000));
    const options = { ...custody.privateRetention, reviewed: custody.reviewed, signal: custody.signal };
    const { projection, originalFlush } = await retainAcmeStoreOriginalBootstrap({
      ...options, bootstrapBytes: Buffer.from(JSON.stringify(bootstrap)),
    });
    await verifyAcmeStoreBootstrapPrivateReadback({ ...options, projection, originalFlush });
    const receiptPath = path.win32.join(bootstrap.runDirectory, "acme-store-original-bootstrap-receipt.json");
    fs.writeFileSync(receiptPath, JSON.stringify(originalFlush), { flag: "wx", flush: true });
    return projection.bootstrapSha256;
  }
  if (mode === "--plan") return JSON.stringify(planAcmeRetentionArmReads(data));
  assert.equal(mode, "--verify");
  verifyAcmeRetentionAdmission(data);
  return "ACME_RETENTION_ARM_PEERS_VERIFIED";
}

if (require.main === module) {
  main(process.argv[2]).then(result => process.stdout.write(result + "\n")).catch(() => {
    console.error("Original ACME retention readiness could not be verified");
    process.exitCode = 1;
  });
}

module.exports = { planAcmeRetentionArmReads, readOriginalMemberRetention, openOriginalMemberRetention };
