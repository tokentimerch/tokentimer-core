"use strict";

const assert = require("node:assert/strict");
const { X509Certificate } = require("node:crypto");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");
const { connectAcmeResultRole, fields, hash, listenAcmeResultRole } = require("./store-acme-result-role-wire.cjs");

const ORIGIN = "https://10.64.0.6";
const HOST = "10.64.0.6";
const PORT = 3445;
const PHASE = "after-save-upload-lost";
const SHA = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const nativeMemberHandles = new WeakSet();
const spki = pem => hash(readReviewKey(pem).export({ format: "der", type: "spki" }));
const leafPin = pem => hash(new X509Certificate(pem).raw);

function readAcmeResultRoleReview({ review, reviewerPublicKey, reviewerSpkiSha256 }) {
  assert.match(reviewerSpkiSha256, SHA);
  assert.equal(spki(reviewerPublicKey), reviewerSpkiSha256, "ACME result role reviewer pin changed");
  const value = readSignedReview({ ...review, publicKey: reviewerPublicKey });
  fields(value, "schema", "endpoint", "memberAddress", "memberLeafSha256", "preparedIdentity", "ingressApprovalSha256",
    "claimRoute", "phase", "faultMode");
  assert.equal(value.schema, "certops-acme-store-result-role-v1");
  assert.equal(value.endpoint, `tls://${HOST}:${PORT}`);
  assert.equal(value.phase, PHASE);
  assert.ok(["pre-send", "committed-ack-loss"].includes(value.faultMode));
  assert.match(value.memberAddress, /^10\.64\.0\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/);
  assert.notEqual(value.memberAddress, HOST);
  assert.match(value.memberLeafSha256, SHA);
  assert.match(value.ingressApprovalSha256, SHA);
  const { preparedIdentity, claimRoute } = value;
  fields(preparedIdentity, "origin", "memberVmId", "preparationSha256", "controllerTlsCertificateSha256", "expiresUnixMs");
  assert.equal(preparedIdentity.origin, ORIGIN);
  assert.match(preparedIdentity.memberVmId, UUID);
  assert.match(preparedIdentity.preparationSha256, SHA);
  assert.match(preparedIdentity.controllerTlsCertificateSha256, SHA);
  assert.notEqual(preparedIdentity.controllerTlsCertificateSha256, value.memberLeafSha256);
  storeOperationDeadline(preparedIdentity.expiresUnixMs);
  fields(claimRoute, "dnsName", "caDirectory");
  assert.match(claimRoute.dnsName, /^tt-acme-[a-f0-9]{24}(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.test$/);
  assert.match(claimRoute.caDirectory, /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/dir$/);
  const directory = new URL(claimRoute.caDirectory);
  assert.equal(directory.href, claimRoute.caDirectory);
  assert.ok(Number(directory.port) >= 1024, "ACME result role needs a dedicated member CA proxy port");
  return { ...value, preparedIdentity: Object.freeze(preparedIdentity), claimRoute: Object.freeze(claimRoute),
    binding: hash(Buffer.from(review.receiptBase64, "base64")) };
}

function resultRoleInfo(role) {
  return { agentUrl: ORIGIN, preparedIdentity: role.preparedIdentity, faultMode: role.faultMode };
}

function bindAcmeResultRole(results, review) {
  assert.deepEqual({ agentUrl: results.agentUrl, preparedIdentity: results.preparedIdentity, faultMode: results.faultMode },
    resultRoleInfo(review), "Original ACME result handle differs from the reviewed role");
  let expected = false, continuation = false, restored = false;
  return Object.freeze({
    info: resultRoleInfo(review), signal: results.claimSignal, close: () => results.close(),
    invoke(operation, body) {
      results.claimSignal.throwIfAborted();
      switch (operation) {
        case "expectClaim":
          fields(body, "agentId", "agentRowId", "workspaceId", "jobId", "enrollmentId", "requestSha256", "publicKeyPem", "signingKeyId");
          assert.equal(expected, false);
          results.expectClaim(body);
          expected = true;
          return null;
        case "observation":
          assert.equal(body, null);
          return results.observation();
        case "readOriginalClaim":
          assert.equal(body, null);
          return results.readOriginalClaim();
        case "readFault":
          assert.equal(body, null);
          return { originalClaim: results.readOriginalClaim(), transport: { ...results.observation(), faultMode: review.faultMode,
            ...(review.faultMode === "committed-ack-loss" ?
              results.readFirstAcknowledgementLoss() : results.readFirstIssuedRefusal()) } };
        case "expectContinuation":
          fields(body, "jobId");
          assert.ok(expected && !continuation);
          results.expectContinuation(body);
          continuation = true;
          return null;
        case "restoreDelivery":
          assert.equal(body, null);
          assert.ok(continuation && !restored);
          results.restoreDelivery();
          restored = true;
          return null;
        case "readContinuationClaim":
          assert.equal(body, null);
          assert.ok(restored);
          return results.readContinuationClaim();
        default:
          throw new Error("Operation is outside the ACME result role");
      }
    },
  });
}

function verifyAcmeResultRoleControllerBinding(role, controller) {
  const { readAcmeResultApproval } = require("./store-acme-result-controller.cjs");
  const review = readAcmeResultRoleReview(role);
  const { phase, faultMode, claimRoute } = review;
  assert.ok([controller.approvalPublicKey, controller.nativePublicKey].every(pem => spki(pem) !== role.reviewerSpkiSha256),
    "The ACME transport reviewer must be independent");
  const { approved, prepared, approvalSha256 } = readAcmeResultApproval({ ...controller, phase, faultMode, claimRoute });
  assert.equal(approvalSha256, review.ingressApprovalSha256, "ACME result role binds another ingress approval");
  assert.equal(approved.acmeMemberAddress, review.memberAddress, "ACME result role binds another member address");
  assert.notEqual(approved.upstreamPort, PORT, "ACME role port cannot be the API backend");
  assert.deepEqual(review.preparedIdentity, { origin: ORIGIN, memberVmId: prepared.memberVmId,
    preparationSha256: prepared.preparationDigest, controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
    expiresUnixMs: Date.parse(prepared.expiresAt) });
  assert.equal(leafPin(role.identity.cert), review.preparedIdentity.controllerTlsCertificateSha256, "ACME role controller certificate changed");
  return review;
}

// Await done before releasing the independent drainage witness.
async function openAcmeResultControllerRole({ role, controller }) {
  assert.ok(process.platform === "linux" && process.geteuid() === 0 &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable ACME controller required");
  const { createOpenProtectedAcmeResults } = require("./store-acme-result-controller.cjs");
  const review = verifyAcmeResultRoleControllerBinding(role, controller);
  const { phase, faultMode, claimRoute } = review;
  const open = createOpenProtectedAcmeResults(controller);
  const remaining = storeOperationDeadline(review.preparedIdentity.expiresUnixMs) - Date.now();
  assert.ok(remaining > 30000, "ACME result role needs a cleanup reserve");
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(remaining - 30000)]);
  return listenAcmeResultRole({ host: HOST, port: PORT, memberAddress: review.memberAddress, memberPin: review.memberLeafSha256,
    identity: role.identity, binding: review.binding, signal, async open(signal) {
      const results = await open({ phase, faultMode, claimRoute, signal });
      try { return bindAcmeResultRole(results, review); }
      catch (failure) {
        try { await results.close(); }
        catch (cleanup) { throw new AggregateError([failure, cleanup], "ACME role startup and restoration failed"); }
        throw failure;
      }
    } });
}

function createAcmeResultMemberRole(role, { phase, faultMode, dnsName }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1", "Original disposable Windows member required");
  const review = readAcmeResultRoleReview(role);
  assert.equal(review.phase, phase);
  assert.equal(review.faultMode, faultMode);
  assert.equal(review.claimRoute.dnsName, dnsName);
  assert.equal(leafPin(role.identity.cert), review.memberLeafSha256);
  const port = Number(new URL(review.claimRoute.caDirectory).port);
  let used = false;
  return Object.freeze({
    port,
    async open({ claimRoute, signal }) {
      assert.deepEqual(claimRoute, review.claimRoute);
      assert.equal(used, false, "Original ACME member result role is single-use");
      used = true;
      const remaining = storeOperationDeadline(review.preparedIdentity.expiresUnixMs) - Date.now();
      assert.ok(remaining > 30000, "ACME member result role needs a cleanup reserve");
      const channel = await connectAcmeResultRole({ host: HOST, port: PORT, localAddress: review.memberAddress,
        controllerPin: review.preparedIdentity.controllerTlsCertificateSha256, identity: role.identity, binding: review.binding,
        signal: AbortSignal.any([signal, AbortSignal.timeout(remaining - 30000)]) });
      try {
        const info = resultRoleInfo(review);
        assert.deepEqual(channel.info, info, "Original ACME controller returned a different result role");
        const results = Object.freeze({ ...info, claimSignal: channel.signal, close: channel.close,
          expectClaim: claim => channel.invoke("expectClaim", claim),
          observation: () => channel.invoke("observation"), readFault: () => channel.invoke("readFault"),
          readOriginalClaim: () => channel.invoke("readOriginalClaim"),
          expectContinuation: selection => channel.invoke("expectContinuation", selection),
          restoreDelivery: () => channel.invoke("restoreDelivery"), readContinuationClaim: () => channel.invoke("readContinuationClaim"),
        });
        nativeMemberHandles.add(results);
        return results;
      } catch (failure) {
        try { await channel.close(); }
        catch (cleanup) { throw new AggregateError([failure, cleanup], "ACME member startup and controller restoration failed"); }
        throw failure;
      }
    },
  });
}

module.exports = { bindAcmeResultRole, createAcmeResultMemberRole, openAcmeResultControllerRole, readAcmeResultRoleReview,
  verifyAcmeResultRoleControllerBinding, isAcmeResultMemberHandle: handle => nativeMemberHandles.has(handle) };
