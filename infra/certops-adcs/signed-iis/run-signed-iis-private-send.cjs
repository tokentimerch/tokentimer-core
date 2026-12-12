"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, randomUUID } = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const { isIPv4 } = require("node:net");
const path = require("node:path");
const { createInterface } = require("node:readline");
const { setTimeout: delay } = require("node:timers/promises");
const { executeSignedIisPrivateSend } = require("./execute-signed-iis-private-send.cjs");

const SHA = /^[a-f0-9]{64}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HOST = /^(ttstore[a-z0-9]{13})\.blob\.core\.windows\.net$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const sameId = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();
const wire = value => Buffer.from(JSON.stringify(value));

function readApprovedRecord(file, digest, limit) {
  assert.match(digest, SHA);
  const stat = fs.lstatSync(file);
  assert.ok(stat.isFile() && stat.size > 0 && stat.size <= limit, "The approved IIS transport file is unavailable");
  const bytes = fs.readFileSync(file);
  assert.equal(sha256(bytes), digest, "The approved IIS transport file changed");
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(wire(value).equals(bytes), "Expected exact compact IIS transport JSON");
  return { bytes, sha256: digest, value };
}

function decodeRecord(value, limit) {
  assert.match(value.sha256, SHA);
  assert.ok(typeof value.base64 === "string" && value.base64.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value.base64, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= limit && bytes.toString("base64") === value.base64 &&
    sha256(bytes) === value.sha256, "An original IIS transport record was substituted");
  return { bytes, sha256: value.sha256 };
}

function requireApprovedDestination(plan) {
  const host = HOST.exec(plan.blobHostname);
  assert.ok(host && GUID.test(plan.subscriptionId) && isIPv4(plan.senderPrivateAddress) &&
    /^(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(plan.senderPrivateAddress) &&
    plan.senderRoute === plan.senderPrivateAddress + "/32", "The IIS destination must be the reviewed private Blob /32");
  assert.match(plan.resourceGroupId, new RegExp("^/subscriptions/" + plan.subscriptionId +
    "/resourceGroups/tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$"));
  assert.match(plan.senderEndpointResourceId, new RegExp("^" + plan.resourceGroupId +
    "/providers/Microsoft\\.Network/privateEndpoints/[a-z0-9][a-z0-9_.-]{0,79}$", "i"));
  assert.match(plan.senderSubnetResourceId, new RegExp("^" + plan.resourceGroupId +
    "/providers/Microsoft\\.Network/virtualNetworks/[a-z0-9][a-z0-9_.-]{0,79}/subnets/[a-z0-9][a-z0-9_.-]{0,79}$", "i"));
  assert.ok(SHA.test(plan.ciphertextSha256) && Number.isSafeInteger(plan.ciphertextBytes) &&
    plan.ciphertextBytes > 0 && plan.ciphertextBytes <= 256 * 1024 * 1024 &&
    plan.blobName === "store-calibration-" + plan.ciphertextSha256 + ".age");
  const container = plan.resourceGroupId + "/providers/Microsoft.Storage/storageAccounts/" + host[1] +
    "/blobServices/default/containers/store-media";
  const rolePrefix = container + "/providers/Microsoft.Authorization/roleAssignments/";
  assert.ok(plan.writer?.containerResourceId === container && plan.writer.roleId.startsWith(rolePrefix) &&
    GUID.test(plan.writer.roleId.slice(rolePrefix.length)) && GUID.test(plan.writer.properties?.principalId),
  "Exact IIS Writer coordinates differ from the approved container");
  assert.deepEqual(plan.writer.properties, {
    principalId: plan.writer.properties.principalId, principalType: "User", conditionVersion: "2.0",
    roleDefinitionId: "/subscriptions/" + plan.subscriptionId + "/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    condition: "(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'} AND " +
      "@Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringEquals '" + plan.blobName + "')",
    description: "One-object signed IIS Writer for " + plan.resourceGroupId.split("/").at(-1),
  }, "The IIS Writer must preserve the exact one-object condition");
}

function assertRouteProof(route, plan) {
  const group = /\/resourceGroups\/tt-certops-([1-9][0-9]{0,15}-[1-9][0-9]{0,15})$/.exec(plan.resourceGroupId);
  assert.ok(group && route?.scope === "signed-iis-p2s-route-v1" && route.senderReviewSha256 === plan.senderReviewSha256 &&
    route.senderProbeSha256 === plan.senderProbeSha256 && route.privateAddress === plan.senderPrivateAddress &&
    route.destination === plan.senderRoute && route.profile === "TT-Store-P2S-" + group[1] &&
    /^[a-z0-9][a-z0-9-]{0,62}\.(?:vpn\.azure\.com|cloudapp\.net|[a-z0-9-]+\.cloudapp\.azure\.com)$/.test(route.server) &&
    isIPv4(route.gatewayAddress), "The approved IIS VPN proof does not bind the sender route");
}

// Construct a review input only from the original registration and the exact
// plan already produced by the transfer preflight. This grants no access.
function buildSignedIisPrivateCallerInput({ approvedPlan, registration, sealed, reviewedSender, probe,
  route, fileGuardSha256, memberReaderAssignmentId }) {
  const plan = JSON.parse(approvedPlan.bytes);
  assert.ok(sha256(approvedPlan.bytes) === approvedPlan.sha256 && plan.scope === "signed-iis-private-send-plan-v1" &&
    plan.receiverReadbackSha256 === registration.receiverSha256 && plan.subscriptionId === registration.subscriptionId &&
    plan.sealReceiptSha256 === sealed.sha256 && plan.senderReviewSha256 === reviewedSender.sha256 && plan.senderProbeSha256 === probe.sha256 &&
    SHA.test(fileGuardSha256) && GUID.test(memberReaderAssignmentId), "The IIS caller must use the exact reviewed transfer inputs");
  requireApprovedDestination(plan);
  assertRouteProof(route, plan);
  const encode = bytes => ({ base64: bytes.toString("base64"), sha256: sha256(bytes) });
  const bytes = wire({
    scope: "signed-iis-private-send-caller-v1", sendPlanSha256: approvedPlan.sha256, fileGuardSha256, memberReaderAssignmentId, route,
    provisionClientId: registration.provisionClientId, janitorWorkflow: registration.janitorWorkflow, janitorRun: registration.janitorRun,
    receiver: encode(registration.receiverBytes), preparation: encode(registration.preparationBytes),
    sealed: encode(sealed.bytes), reviewedSender: encode(reviewedSender.bytes), probe: encode(probe.bytes),
  });
  assert.ok(bytes.length <= 65536, "The IIS private caller inputs exceed their reviewed bound");
  return { bytes, sha256: sha256(bytes) };
}

function blobOptions(plan, method, headers) {
  return {
    hostname: plan.senderPrivateAddress, port: 443, servername: plan.blobHostname,
    method, path: "/store-media/" + plan.blobName, headers: { Host: plan.blobHostname, ...headers },
    agent: false, rejectUnauthorized: true, minVersion: "TLSv1.2",
  };
}

// One direct HTTPS request to the proven address. No redirect, retry, proxy,
// certificate override or credential is used by the unauthenticated HEAD.
function requestBlob(plan, method, headers, file) {
  return new Promise((resolve, reject) => {
    const request = https.request(blobOptions(plan, method, headers), response => {
      if (response.socket.remoteAddress !== plan.senderPrivateAddress || response.socket.authorized !== true) {
        response.destroy();
        reject(new Error("IIS Blob TLS did not reach the reviewed private address"));
        return;
      }
      response.resume();
      response.once("error", reject);
      response.once("end", () => resolve(response.statusCode));
    });
    const timeout = setTimeout(() => request.destroy(new Error("The exact IIS Blob request timed out")), method === "PUT" ? 235000 : 15000);
    request.once("close", () => clearTimeout(timeout));
    request.once("error", reject);
    if (file) {
      const stream = fs.createReadStream(file);
      stream.once("error", error => request.destroy(error));
      request.once("close", () => stream.destroy());
      stream.pipe(request);
    } else request.end();
  });
}

function openDriver(initialization) {
  const driver = spawn("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "Invoke-SignedIisTransport.ps1")],
    { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  const lines = createInterface({ input: driver.stdout })[Symbol.asyncIterator]();
  let stopped = false;
  let spawnError;
  driver.on("error", error => { spawnError = error; });
  driver.stdin.on("error", error => { spawnError = error; });
  const call = async (operation, body) => {
    assert.ok(!stopped && !spawnError, "The protected IIS transport is no longer available");
    driver.stdin.write(JSON.stringify({ operation, body }) + "\n");
    let timeout;
    try {
      const reply = await Promise.race([lines.next(), new Promise((resolve, reject) => {
        timeout = setTimeout(() => {
          stopped = true;
          reject(new Error("The protected IIS transport operation timed out"));
        }, 120000);
      })]);
      if (!reply.done) {
        assert.ok(reply.value.length < 1024 * 1024, "The IIS transport output is not bounded");
        const result = JSON.parse(reply.value);
        assert.ok(result.ok === true, "The protected IIS transport refused " + operation);
        return result.value;
      }
      throw new Error("The protected IIS transport ended");
    } finally {
      clearTimeout(timeout);
    }
  };
  const close = () => { stopped = true; driver.stdin.end(); };
  return { call, close, initialize: () => call("initialize", initialization) };
}

function createTransport({ driver, plan, input, ciphertextPath, sendPlanSha256, request = requestBlob, clock = Date.now, wait = delay }) {
  const registration = {
    receiverBytes: decodeRecord(input.receiver, 4096).bytes, receiverSha256: input.receiver.sha256,
    preparationBytes: decodeRecord(input.preparation, 16384).bytes, subscriptionId: plan.subscriptionId,
    provisionClientId: input.provisionClientId, janitorWorkflow: input.janitorWorkflow, janitorRun: input.janitorRun,
  };
  const sealed = decodeRecord(input.sealed, 8192);
  const reviewedSender = decodeRecord(input.reviewedSender, 8192);
  const probe = decodeRecord(input.probe, 8192);
  const principalId = plan.writer.properties.principalId;
  const assignmentId = plan.writer.roleId.split("/").at(-1);
  let held;
  let attempted = false;
  return {
    async readInputs() {
      const { registered, senderArm, principal } = await driver.call("read-inputs");
      assert.ok(sameId(principal, principalId), "The actual IIS sender principal differs");
      const measurement = await driver.call("hold");
      assert.ok(measurement.canonical === true && measurement.sha256 === plan.ciphertextSha256 &&
        measurement.bytes === plan.ciphertextBytes, "The native IIS file guard did not hold the reviewed ciphertext");
      return { registered: { ...registered, registration }, sealed, ciphertext: measurement, reviewedSender, senderArm,
        probe, principalId, assignmentId, claimDirectory: plan.claimDirectory };
    },
    async readLiveRoute() {
      const live = await driver.call("read-route");
      assert.ok(live.privateRouteVerified === true && live.privateAddress === plan.senderPrivateAddress &&
        live.route === plan.senderRoute, "The live IIS VPN /32 differs");
      assert.equal(await request(plan, "HEAD", { "x-ms-version": "2023-11-03" }), 401,
        "The private IIS Blob HEAD did not return the expected credential-free 401");
      return live;
    },
    async holdCiphertext(sha256, bytes) {
      assert.equal(sha256, plan.ciphertextSha256);
      assert.equal(bytes, plan.ciphertextBytes);
      held = Object.freeze({ canonical: true, sha256, bytes, release: () => driver.call("release") });
      return held;
    },
    readWriter: roleId => { assert.equal(roleId, plan.writer.roleId); return driver.call("read-writer"); },
    createWriter: writer => { assert.deepEqual(writer, plan.writer); return driver.call("create-writer"); },
    revokeWriter: roleId => { assert.equal(roleId, plan.writer.roleId); return driver.call("revoke-writer"); },
    async readIndependentWriterAbsence(roleId, digest) {
      assert.equal(roleId, plan.writer.roleId);
      assert.equal(digest, sendPlanSha256);
      // This is a separate ARM GET after revocation. The delete response
      // cannot establish absence, and other 404 codes stay ambiguous.
      const result = await driver.call("read-writer");
      assert.ok(result.status === 404 && result.code === "RoleAssignmentNotFound" && sameId(result.roleId, roleId));
      return { scope: "store-calibration-writer-absence-independent-v1", absent: true, roleId, sendPlanSha256: digest,
        utc: new Date(clock()).toISOString(), armCode: result.code };
    },
    waitForPropagation: wait,
    async putOne(options, file) {
      assert.ok(file === held && !attempted && options.method === "PUT" && options.ifNoneMatch === "*" &&
        options.blobType === "BlockBlob" && options.attempts === 1 && options.redirect === "error" &&
        options.blobHostname === plan.blobHostname && options.privateAddress === plan.senderPrivateAddress &&
        options.blobName === plan.blobName && options.sendPlanSha256 === sendPlanSha256 &&
        options.ciphertextSha256 === plan.ciphertextSha256 && options.ciphertextBytes === plan.ciphertextBytes &&
        options.expiresAt === plan.expiresAt, "The protected PUT differs from the one approved IIS request");
      attempted = true;
      const token = await driver.call("storage-token");
      assert.match(token, /^[a-zA-Z0-9_.-]{100,16000}$/);
      const claims = JSON.parse(Buffer.from(token.split(".")[1], "base64url"));
      assert.ok(sameId(claims.oid, principalId) && ["https://storage.azure.com", "https://storage.azure.com/"].includes(claims.aud),
        "IIS Blob authorization is not for the approved sender");
      const httpStatus = await request(plan, "PUT", {
        Authorization: "Bearer " + token, "Content-Length": String(plan.ciphertextBytes),
        "x-ms-version": "2023-11-03", "x-ms-date": new Date(clock()).toUTCString(), "x-ms-blob-type": "BlockBlob",
        "If-None-Match": "*", "x-ms-meta-envelope_sha256": plan.ciphertextSha256, "x-ms-client-request-id": randomUUID(),
      }, ciphertextPath);
      return { httpStatus, sendPlanSha256, blobName: plan.blobName, handoffCiphertextSha256: plan.ciphertextSha256,
        ciphertextBytes: plan.ciphertextBytes };
    },
  };
}

async function reconcileWriter(approvedPlan, driver) {
  const plan = approvedPlan.value;
  const result = await driver.call("revoke-writer");
  assert.equal(result, null);
  const absence = await driver.call("read-writer");
  assert.ok(absence.status === 404 && absence.code === "RoleAssignmentNotFound" &&
    sameId(absence.roleId, plan.writer.roleId), "Independent ARM did not confirm the exact IIS Writer absence");
  const receipt = { scope: "signed-iis-writer-reconciliation-v1", absent: true, armCode: absence.code, roleId: plan.writer.roleId,
    sendPlanSha256: approvedPlan.sha256, utc: new Date().toISOString() };
  // Reconciliation can run after the lease and cannot admit continuation.
  const fd = fs.openSync(path.join(plan.claimDirectory, "writer-reconciliation.json"), "wx", 0o600);
  try {
    fs.writeFileSync(fd, wire(receipt));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  return receipt;
}

async function run([operation, planFile, planSha256, inputFile, inputSha256, ciphertextPath]) {
  assert.ok(process.platform === "win32", "Use the reviewed Windows sender for the original IIS route");
  assert.ok(operation === "send" || operation === "reconcile", "Expected an explicit IIS send or Writer-only reconciliation");
  const approvedPlan = readApprovedRecord(planFile, planSha256, 8192);
  const plan = approvedPlan.value;
  assert.equal(plan.scope, "signed-iis-private-send-plan-v1");
  requireApprovedDestination(plan);
  assert.ok(path.isAbsolute(plan.claimDirectory) && fs.lstatSync(plan.claimDirectory).isDirectory() &&
    sameId(fs.realpathSync(plan.claimDirectory), plan.claimDirectory), "The approved IIS claim directory is not canonical");
  if (operation === "reconcile") {
    assert.ok(inputFile === undefined, "Writer-only reconciliation takes no route or ciphertext input");
    const driver = openDriver({ plan, planSha256, mode: operation });
    try {
      await driver.initialize();
      return await reconcileWriter(approvedPlan, driver);
    } finally { driver.close(); }
  }
  const input = readApprovedRecord(inputFile, inputSha256, 65536).value;
  assert.ok(input.scope === "signed-iis-private-send-caller-v1" && input.sendPlanSha256 === planSha256 &&
    SHA.test(input.fileGuardSha256) && GUID.test(input.provisionClientId) && GUID.test(input.memberReaderAssignmentId) &&
    path.isAbsolute(ciphertextPath) &&
    path.normalize(ciphertextPath) === ciphertextPath, "The approved IIS caller inputs differ");
  assertRouteProof(input.route, plan);
  const preparation = JSON.parse(decodeRecord(input.preparation, 16384).bytes);
  assert.ok(/^[a-f0-9]{40}$/.test(preparation.candidateSha) && /^[a-z0-9]+$/.test(preparation.location));
  const driver = openDriver({ plan, planSha256, mode: operation, route: input.route, ciphertextPath,
    fileGuardSha256: input.fileGuardSha256, candidateSha: preparation.candidateSha, location: preparation.location,
    memberReaderAssignmentId: input.memberReaderAssignmentId });
  try {
    await driver.initialize();
    return await executeSignedIisPrivateSend({ approvedPlan, claimDirectory: plan.claimDirectory },
      createTransport({ driver, plan, input, ciphertextPath, sendPlanSha256: planSha256 }));
  } finally { driver.close(); }
}

if (require.main === module) {
  run(process.argv.slice(2)).then(result => process.stdout.write(JSON.stringify(result) + "\n")).catch(() => {
    process.stderr.write("The signed IIS private send did not complete. Retain the claim and reconcile the exact Writer.\n");
    process.exitCode = 1;
  });
}
module.exports = { assertRouteProof, blobOptions, buildSignedIisPrivateCallerInput, createTransport, requireApprovedDestination };
