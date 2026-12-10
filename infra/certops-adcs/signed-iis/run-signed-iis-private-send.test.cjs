"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { assertRouteProof, blobOptions, buildSignedIisPrivateCallerInput, createTransport, requireApprovedDestination } =
  require("./run-signed-iis-private-send.cjs");

const pair = "f".repeat(64);
const principalId = "10000000-0000-4000-8000-000000000002";
const subscriptionId = "10000000-0000-4000-8000-000000000003";
const roleGuid = "10000000-0000-4000-8000-000000000004";
const group = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-42-1";
const blobName = "store-calibration-" + pair + ".age";
const hostname = "ttstore0123456789abc.blob.core.windows.net";
const receiverIp = "10.74.16.39";
const container = group + "/providers/Microsoft.Storage/storageAccounts/" + hostname.split(".")[0] +
  "/blobServices/default/containers/store-media";
const roleId = container + "/providers/Microsoft.Authorization/roleAssignments/" + roleGuid;
const createPlan = () => ({
  scope: "signed-iis-private-send-plan-v1", receiverRunId: "73", subscriptionId, resourceGroupId: group,
  senderEndpointResourceId: group + "/providers/Microsoft.Network/privateEndpoints/iis-blob",
  senderSubnetResourceId: group + "/providers/Microsoft.Network/virtualNetworks/iis-sender/subnets/media",
  senderPrivateAddress: receiverIp, senderRoute: receiverIp + "/32", senderReviewSha256: "1".repeat(64),
  senderProbeSha256: "2".repeat(64), blobHostname: hostname, blobName, ciphertextSha256: pair, ciphertextBytes: 8128,
  expiresAt: "2026-12-04T04:00:00.0000000+00:00",
  writer: { roleId, containerResourceId: container, properties: { principalId, principalType: "User", conditionVersion: "2.0",
    roleDefinitionId: "/subscriptions/" + subscriptionId + "/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    condition: "(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'} AND " +
      "@Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringEquals '" + blobName + "')",
    description: "One-object signed IIS Writer for tt-certops-42-1" } },
});
const makeRoute = plan => ({ scope: "signed-iis-p2s-route-v1", senderReviewSha256: plan.senderReviewSha256,
  senderProbeSha256: plan.senderProbeSha256, privateAddress: receiverIp, destination: receiverIp + "/32", profile: "TT-Store-P2S-42-1",
  server: "example.vpn.azure.com", gatewayAddress: "203.0.113.10" });
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const record = bytes => ({ base64: bytes.toString("base64"), sha256: hash(bytes) });
const token = (oid = principalId, aud = "https://storage.azure.com") => ["e30",
  Buffer.from(JSON.stringify({ oid, aud, unique_name: "fixture-without-network" })).toString("base64url"),
  "d".repeat(32)].join(".");
const approvedRequest = plan => ({ method: "PUT", ifNoneMatch: "*", blobType: "BlockBlob", attempts: 1, redirect: "error",
  blobHostname: plan.blobHostname, privateAddress: plan.senderPrivateAddress, blobName: plan.blobName, sendPlanSha256: pair,
  ciphertextSha256: plan.ciphertextSha256, ciphertextBytes: plan.ciphertextBytes, expiresAt: plan.expiresAt });

test("the IIS adapter derives its private /32 and exact Writer rather than reusing the no-IIS route", () => {
  const plan = createPlan();
  requireApprovedDestination(plan);
  assertRouteProof(makeRoute(plan), plan);
  for (const route of [{ destination: receiverIp + "/24" }, { senderProbeSha256: pair },
    { destination: "10.65.32.68/32", privateAddress: "10.65.32.68" }, { profile: "TT-Store-P2S-43-1" }]) {
    assert.throws(() => assertRouteProof({ ...makeRoute(plan), ...route }, plan));
  }
  assert.throws(() => requireApprovedDestination({ ...plan, senderPrivateAddress: "203.0.113.10", senderRoute: "203.0.113.10/32" }));
  assert.throws(() => requireApprovedDestination({ ...plan, senderEndpointResourceId: "/providers/other" }));
  plan.writer.properties.condition = "true";
  assert.throws(() => requireApprovedDestination(plan), /one-object condition/);
});

test("the HTTPS request uses the approved private IP and TLS hostname for the only approved object", () => {
  const plan = createPlan();
  const head = blobOptions(plan, "HEAD", { "x-ms-version": "2023-11-03" });
  assert.equal(head.hostname, receiverIp);
  assert.equal(head.servername, hostname);
  assert.equal(head.path, "/store-media/" + blobName);
  assert.equal(head.method, "HEAD");
  assert.equal(head.agent, false);
  assert.equal(head.rejectUnauthorized, true);
  assert.equal(head.headers.Host, hostname);
  assert.equal(Object.hasOwn(head.headers, "Authorization"), false);
});

test("the review input comes from the exact preflight records and approved Reader", () => {
  const raw = Buffer.from("{}");
  const sha256 = hash(raw);
  const plan = { ...createPlan(), receiverReadbackSha256: sha256, sealReceiptSha256: sha256,
    senderReviewSha256: sha256, senderProbeSha256: sha256 };
  const bytes = Buffer.from(JSON.stringify(plan));
  const input = { approvedPlan: { bytes, sha256: hash(bytes) },
    registration: { receiverBytes: raw, receiverSha256: sha256, preparationBytes: raw, subscriptionId },
    sealed: { bytes: raw, sha256 }, reviewedSender: { bytes: raw, sha256 }, probe: { bytes: raw, sha256 },
    fileGuardSha256: pair, route: makeRoute(plan), memberReaderAssignmentId: roleGuid };
  const caller = buildSignedIisPrivateCallerInput(input);
  assert.equal(caller.sha256, hash(caller.bytes));
  assert.equal(JSON.parse(caller.bytes).sendPlanSha256, input.approvedPlan.sha256);
  assert.equal(JSON.parse(caller.bytes).memberReaderAssignmentId, roleGuid);
  assert.throws(() => buildSignedIisPrivateCallerInput({ ...input, memberReaderAssignmentId: undefined }), /exact reviewed transfer inputs/);
  assert.throws(() => buildSignedIisPrivateCallerInput({ ...input, probe: { bytes: raw, sha256: pair } }), /exact reviewed transfer inputs/);
});

function caller({ status = 401, oid = principalId, writerCode = "RoleAssignmentNotFound" } = {}) {
  const plan = createPlan();
  const initial = record(Buffer.from("{}"));
  const ops = [];
  const requests = [];
  const driver = { call: async operation => {
    ops.push(operation);
    switch (operation) {
      case "read-inputs": return { registered: {}, senderArm: {}, principal: principalId };
      case "hold": return { canonical: true, sha256: plan.ciphertextSha256, bytes: plan.ciphertextBytes };
      case "read-route": return { privateRouteVerified: true, privateAddress: receiverIp, route: receiverIp + "/32" };
      case "storage-token": return token(oid);
      case "read-writer": return { status: 404, code: writerCode, roleId };
      case "revoke-writer":
      case "release": return null;
      default: throw new Error("Unexpected mock operation");
    }
  } };
  const actual = createTransport({ driver, plan, ciphertextPath: "/fixture/example.age", sendPlanSha256: pair,
    input: { receiver: initial, preparation: initial, sealed: initial, reviewedSender: initial, probe: initial },
    clock: () => Date.parse("2026-12-04T01:00:00Z"),
    request: async (record, method, headers, file) => {
      assert.equal(record, plan);
      requests.push({ method, headers, file });
      return method === "HEAD" ? status : 201;
    } });
  return { plan, actual, requests, ops };
}

test("a dry transport requests credential-free HEAD, one create-only PUT, and a separate ARM absence", async () => {
  const { plan, actual, requests, ops } = caller();
  await actual.readInputs();
  await actual.readLiveRoute();
  assert.equal(requests[0].headers.Authorization, undefined);
  const file = await actual.holdCiphertext(plan.ciphertextSha256, plan.ciphertextBytes);
  await assert.rejects(actual.putOne({ ...approvedRequest(plan), attempts: 2 }, file), /one approved IIS request/);
  const put = await actual.putOne(approvedRequest(plan), file);
  assert.equal(put.httpStatus, 201);
  assert.equal(requests[1].headers["If-None-Match"], "*");
  assert.equal(requests[1].headers["x-ms-blob-type"], "BlockBlob");
  await assert.rejects(actual.putOne(approvedRequest(plan), file), /one approved IIS request/);
  await actual.revokeWriter(roleId);
  assert.deepEqual(await actual.readIndependentWriterAbsence(roleId, pair), {
    scope: "store-calibration-writer-absence-independent-v1", absent: true, armCode: "RoleAssignmentNotFound",
    roleId, sendPlanSha256: pair, utc: "2026-12-04T01:00:00.000Z",
  });
  assert.deepEqual(ops, ["read-inputs", "hold", "read-route", "storage-token", "revoke-writer", "read-writer"]);
  assert.deepEqual(requests.map(request => request.method), ["HEAD", "PUT"]);
});

test("uncertain access, substituted token or generic 404 never provides an IIS success receipt", async () => {
  await assert.rejects(caller({ status: 403 }).actual.readLiveRoute(), /credential-free 401/);
  const wrong = caller({ oid: roleGuid });
  const held = await wrong.actual.holdCiphertext(wrong.plan.ciphertextSha256, wrong.plan.ciphertextBytes);
  await assert.rejects(wrong.actual.putOne(approvedRequest(wrong.plan), held), /approved sender/);
  assert.equal(wrong.requests.length, 0);
  await assert.rejects(caller({ writerCode: "ResourceNotFound" }).actual.readIndependentWriterAbsence(roleId, pair));
});

test("the Windows bridge holds and releases the actual local guard without invoking Azure", { skip: process.platform !== "win32" }, () => {
  const root = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "signed-iis-guard-"));
  try {
    const ciphertextPath = path.join(root, "sealed.age");
    const bytes = Buffer.from("ordinary test data");
    fs.writeFileSync(ciphertextPath, bytes);
    const plan = { ...createPlan(), ciphertextSha256: hash(bytes) };
    const fileGuardSha256 = hash(fs.readFileSync(path.join(__dirname, "../store-calibration-file-guard.ps1")));
    const driver = path.join(__dirname, "Invoke-SignedIisTransport.ps1");
    const call = (mode, operations, digest = fileGuardSha256) => {
      const input = [{ operation: "initialize", body: { plan, planSha256: pair, mode, route: makeRoute(plan), ciphertextPath,
        fileGuardSha256: digest } }, ...operations.map(operation => ({ operation }))].map(entry => JSON.stringify(entry)).join("\n") + "\n";
      return spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", driver], { input, encoding: "utf8", timeout: 30000, windowsHide: true });
    };
    const send = call("send", ["hold", "hold", "release", "storage-token"]);
    assert.equal(send.status, 0, send.stderr);
    const replies = send.stdout.trim().split(/\r?\n/).map(JSON.parse);
    assert.deepEqual(replies, [{ ok: true }, { ok: true, value: { canonical: true, sha256: plan.ciphertextSha256, bytes: bytes.length } },
      { ok: false }, { ok: true, value: null }, { ok: false }]);
    const reconcile = call("reconcile", ["hold", "storage-token"]);
    assert.equal(reconcile.status, 0, reconcile.stderr);
    assert.deepEqual(reconcile.stdout.trim().split(/\r?\n/).map(JSON.parse), [{ ok: true }, { ok: false }, { ok: false }]);
    const wrongGuard = call("send", ["hold"], pair);
    assert.notEqual(wrongGuard.status, 0);
    assert.equal(wrongGuard.stdout.trim(), "");
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
