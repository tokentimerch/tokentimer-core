"use strict";

const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { buildAcmeRetentionBinding, verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { openAcmeStoreRetentionHttpsClient } = require("./store-cut-custody-https.cjs");
const { probeAcmeStorePrivateRetention } = require("./store-acme-receiver-private-readback.cjs");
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

async function probeOriginalMember(admission) {
  assert.equal(process.platform, "win32");
  const approved = verifyAcmeRetentionAdmission(admission);
  const tlsIdentity = { ca: readRoleFile("controller.pem"), cert: readRoleFile("custody-relay.pem"),
    key: readRoleFile("custody-relay-key.pem") };
  const { preflight, subscriptionId } = admission;
  const request = readAcmeStoreReceiverRequest(Buffer.from(preflight.requestBase64, "base64"),
    preflight.approval.manifestSha256, preflight.prepared, Date.now());
  const signal = AbortSignal.timeout(15000);
  const custody = openAcmeStoreRetentionHttpsClient({ admission, signal, tlsIdentity, publicKey: approved.signerPublicKey });
  try {
    const receiver = { expiresAt: preflight.prepared.expiresAt, preparationSha256: preflight.prepared.preparationDigest,
      memberVmId: preflight.prepared.memberVmId, workflowCommit: preflight.workflowCommit, resourceGroup: preflight.prepared.resourceGroup };
    const reviewed = { receiver, approval: preflight.approval, request, subscriptionId };
    await probeAcmeStorePrivateRetention({ reviewed, retentionBinding: approved.binding, native: custody.native,
      approvedSignerSha256: approved.signerSpkiSha256, signal });
  } finally {
    custody.close();
  }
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

module.exports = { planAcmeRetentionArmReads };
