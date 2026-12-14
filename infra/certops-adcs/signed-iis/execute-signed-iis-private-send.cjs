"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { planSignedIisPrivateSend } = require("./plan-signed-iis-private-send.cjs");
const { verifySignedIisWriterAbsence } = require("./verify-signed-iis-member-handoff.cjs");

const SHA = /^[a-f0-9]{64}$/;
const WRITER_PROPAGATION_MS = 10 * 60 * 1000;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const sameId = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();

function writeOnce(directory, name, document) {
  const fd = fs.openSync(path.join(directory, name), "wx", 0o600);
  try {
    fs.writeFileSync(fd, wire(document));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

function assertRemaining(plan, clock, minutes) {
  const now = clock();
  assert.ok(Number.isSafeInteger(now) && Date.parse(plan.leaseCreatedAt) <= now &&
    Date.parse(plan.expiresAt) - now > minutes * 60000, "The original IIS send lease is too short or expired");
}

function assertLiveRoute(route, plan) {
  assert.ok(route?.privateRouteVerified === true && route.expiresAt === plan.expiresAt &&
    sameId(route.endpointResourceId, plan.senderEndpointResourceId) && sameId(route.subnetResourceId, plan.senderSubnetResourceId) &&
    route.blobHostname === plan.blobHostname && route.privateAddress === plan.senderPrivateAddress && route.route === plan.senderRoute,
  "The live IIS sender route differs from the reviewed single-host route");
}

function isExactWriter(readback, writer) {
  if (readback?.status === 404) {
    assert.ok(readback.code === "RoleAssignmentNotFound" && sameId(readback.roleId, writer.roleId), "The exact IIS Writer absence is uncertain");
    return false;
  }
  assert.ok(readback?.status === 200 && sameId(readback.roleId, writer.roleId) &&
    sameId(readback.scope, writer.containerResourceId), "The exact IIS Writer readback differs");
  for (const [key, value] of Object.entries(writer.properties)) {
    const actual = readback.properties?.[key];
    const matches = key === "principalId" || key === "roleDefinitionId" ? sameId(actual, value) : actual === value;
    assert.ok(matches, "The IIS Writer does not have the exact approved one-object condition");
  }
  return true;
}

// The protected caller supplies the dedicated IIS transport callbacks. This
// adapter has no Azure, VPN or HTTP client and cannot provision a route.
async function executeSignedIisPrivateSend({ approvedPlan, claimDirectory }, transport, clock = Date.now) {
  assert.match(approvedPlan.sha256, SHA);
  assert.ok(Buffer.isBuffer(approvedPlan.bytes) && approvedPlan.bytes.length > 0 && approvedPlan.bytes.length <= 8192 &&
    sha(approvedPlan.bytes) === approvedPlan.sha256, "Expected the exact approved IIS private send plan");
  const approvedBytes = Buffer.from(approvedPlan.bytes);
  const planSha256 = approvedPlan.sha256;
  assert.ok(path.isAbsolute(claimDirectory) && fs.lstatSync(claimDirectory).isDirectory() &&
    sameId(fs.realpathSync(claimDirectory), claimDirectory), "Expected the original canonical IIS send directory");
  const claimPath = path.join(claimDirectory, "send-attempt.claim.json");
  assert.ok(!fs.existsSync(claimPath), "The original IIS send was already claimed");
  const fresh = planSignedIisPrivateSend(await transport.readInputs(), clock());
  assert.ok(fresh.bytes.equals(approvedBytes), "Fresh IIS sender inputs differ from the approved plan");
  const plan = JSON.parse(fresh.bytes);
  assert.ok(sameId(plan.claimDirectory, claimDirectory), "The IIS send claim directory differs from the approved plan");
  Object.freeze(plan.writer.properties);
  Object.freeze(plan.writer);
  Object.freeze(plan);
  const { writer } = plan;
  assertRemaining(plan, clock, 29);
  assertLiveRoute(await transport.readLiveRoute(plan), plan);
  const held = await transport.holdCiphertext(plan.ciphertextSha256, plan.ciphertextBytes);
  try {
    assert.ok(held?.canonical === true && held.sha256 === plan.ciphertextSha256 && held.bytes === plan.ciphertextBytes &&
      typeof held.release === "function", "The held IIS ciphertext differs from the approved envelope");
    assert.equal(isExactWriter(await transport.readWriter(writer.roleId), writer), false,
      "The IIS Writer already exists and must be reconciled separately");
    assertRemaining(plan, clock, 29);
    writeOnce(claimDirectory, "send-attempt.claim.json", { scope: "signed-iis-private-send-attempt-v1",
      sendPlanSha256: planSha256, receiverRunId: plan.receiverRunId, roleId: writer.roleId,
      blobName: plan.blobName, startedUtc: new Date(clock()).toISOString() });
    let put, absence;
    try {
      await transport.createWriter(writer);
      assert.equal(isExactWriter(await transport.readWriter(writer.roleId), writer), true, "The exact IIS Writer is not visible");
      const observedWriterAt = clock();
      await transport.waitForPropagation(WRITER_PROPAGATION_MS);
      assert.ok(clock() - observedWriterAt >= WRITER_PROPAGATION_MS, "The exact IIS Writer propagation window did not elapse");
      assertLiveRoute(await transport.readLiveRoute(plan), plan);
      assertRemaining(plan, clock, 19);
      assert.equal(isExactWriter(await transport.readWriter(writer.roleId), writer), true, "The exact IIS Writer is absent before PUT");
      put = await transport.putOne(Object.freeze({ method: "PUT", ifNoneMatch: "*", blobType: "BlockBlob", attempts: 1,
        redirect: "error", blobHostname: plan.blobHostname, blobName: plan.blobName, privateAddress: plan.senderPrivateAddress,
        sendPlanSha256: planSha256, ciphertextSha256: plan.ciphertextSha256, ciphertextBytes: plan.ciphertextBytes,
        expiresAt: plan.expiresAt }), held);
      assert.ok(put?.httpStatus === 201 && put.sendPlanSha256 === planSha256 && put.blobName === plan.blobName &&
        put.handoffCiphertextSha256 === plan.ciphertextSha256 && put.ciphertextBytes === plan.ciphertextBytes,
      "The one create-only IIS PUT result differs from its original request");
      writeOnce(claimDirectory, "blob-put-receipt.json", { scope: "signed-iis-ciphertext-create-only-v1", httpStatus: 201,
        sendPlanSha256: planSha256, blobName: plan.blobName, receiverRunId: plan.receiverRunId,
        manifestSha256: plan.manifestSha256, handoffCiphertextSha256: plan.ciphertextSha256, ciphertextBytes: plan.ciphertextBytes });
    } finally {
      if (isExactWriter(await transport.readWriter(writer.roleId), writer)) await transport.revokeWriter(writer.roleId);
      absence = await transport.readIndependentWriterAbsence(writer.roleId, planSha256);
      verifySignedIisWriterAbsence({ writer, readback: absence, containerResourceId: writer.containerResourceId,
        sendPlanSha256: planSha256, leaseCreatedAt: plan.leaseCreatedAt, expiresAt: plan.expiresAt }, clock());
      writeOnce(claimDirectory, "writer-absence-receipt.json", { scope: absence.scope, absent: true,
        roleId: writer.roleId, sendPlanSha256: planSha256, utc: absence.utc, armCode: absence.armCode });
    }
    return { scope: "signed-iis-private-send-complete-v1", httpStatus: put.httpStatus, blobName: plan.blobName,
      writerAbsent: absence.absent, sendPlanSha256: planSha256 };
  } finally {
    if (typeof held?.release === "function") await held.release();
  }
}

module.exports = { executeSignedIisPrivateSend };
