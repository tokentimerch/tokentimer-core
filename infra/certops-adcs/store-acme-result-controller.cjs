"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, X509Certificate } = require("node:crypto");
const { createRequire } = require("node:module");
const path = require("node:path");
const { openProofOnlyAdmissionFence, proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");
const { openAcmeIssuedCommitReader } = require("./store-acme-restart-readbacks.cjs");
const { openOriginalProofOnlyNginx, renderProofOnlyIngress, requirePort, verifyProofOnlyQuiescence } =
  require("../../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");
const { startAcmeStoreIssuedEvidenceOutage } = require("../../tests/e2e/helpers/certops-acme-store-native-qualification");

const ORIGIN = "https://10.64.0.6";
const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const CLEANUP_MS = 30_000;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");

function readAcmeResultApproval({ approval, approvalPublicKey, preparedBytes, controllerCertificate, nativePublicKey,
  originalDrainage, expectedReplay, claimRoute, phase, faultMode }) {
  assert.equal(phase, "after-save-upload-lost");
  assert.ok(["pre-send", "committed-ack-loss"].includes(faultMode), "An exact ACME transport fault mode is required");
  const approved = readSignedReview({ ...approval, publicKey: approvalPublicKey });
  const nativeKey = readReviewKey(nativePublicKey);
  assert.ok(!nativeKey.equals(readReviewKey(approvalPublicKey)), "ACME ingress and native drainage approval must be independent");
  assert.ok(Buffer.isBuffer(preparedBytes) && preparedBytes.length > 0 && preparedBytes.length <= 16384);
  const prepared = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(preparedBytes));
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.match(prepared.memberVmId, UUID);
  assert.match(prepared.preparationDigest, HASH);
  assert.match(prepared.registrationDigest, HASH);
  assert.match(prepared.prepareWorkflowSha, /^[a-f0-9]{40}$/);
  const leaf = new X509Certificate(controllerCertificate);
  assert.equal(leaf.checkIP("10.64.0.6"), "10.64.0.6");
  assert.equal(sha(leaf.raw), prepared.controllerTlsCertificateSha256, "Original ACME nginx TLS pin changed");
  const replay = Object.freeze({ workspaceId: expectedReplay.workspaceId, wireAgentId: expectedReplay.wireAgentId,
    agentRowId: expectedReplay.agentRowId, candidateArchiveSha256: expectedReplay.candidateArchiveSha256 });
  for (const id of [replay.workspaceId, replay.agentRowId]) assert.match(id, UUID);
  assert.match(replay.wireAgentId, /^[A-Za-z0-9_.:-]{1,128}$/);
  assert.match(replay.candidateArchiveSha256, HASH);
  assert.match(approved.claimFence?.databaseSha256, HASH);
  assert.ok(Number.isSafeInteger(approved.claimFence.actorUserId) && approved.claimFence.actorUserId > 0);
  assert.match(approved.signingKeySpkiSha256, HASH);
  assert.match(approved.stockConfigurationSha256, HASH);
  assert.match(approved.acmeMemberAddress, /^10\.64\.0\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/);
  assert.notEqual(approved.acmeMemberAddress, "10.64.0.6");
  requirePort(approved.upstreamPort);
  assert.ok(originalDrainage?.approvalBinding && typeof originalDrainage.readQuiesced === "function",
    "Independent original ACME drainage custody is required");
  assert.deepEqual(approved, {
    schema: "certops-acme-store-result-ingress-v1", apiOrigin: ORIGIN, phase, faultMode, claimRoute,
    memberVmId: prepared.memberVmId, preparationSha256: prepared.preparationDigest, preparedBytesSha256: sha(preparedBytes),
    controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256, expiresAt: prepared.expiresAt,
    replay, claimFence: { databaseSha256: approved.claimFence.databaseSha256, actorUserId: approved.claimFence.actorUserId },
    nativeDrainageSpkiSha256: sha(nativeKey.export({ format: "der", type: "spki" })),
    originalDrainage: originalDrainage.approvalBinding, acmeMemberAddress: approved.acmeMemberAddress,
    signingKeySpkiSha256: approved.signingKeySpkiSha256, stockConfigurationSha256: approved.stockConfigurationSha256,
    upstreamPort: approved.upstreamPort,
  }, "ACME result ingress approval does not bind the original run");
  return { approved, prepared, approvalSha256: sha(Buffer.from(approval.receiptBase64, "base64")) };
}

function createAcmeReadOnlyPool(database) {
  assert.equal(database?.name, "tokentimer");
  assert.match(database.user, /^[a-z][a-z0-9_]{0,62}$/);
  assert.ok(typeof database.password === "string" && database.password.length > 0);
  const { Pool } = createRequire(path.resolve(__dirname, "../../apps/api/package.json"))("pg");
  return new Pool({ host: "127.0.0.1", port: 5432, database: database.name, user: database.user, password: database.password,
    options: "-c default_transaction_read_only=on -c statement_timeout=3000", max: 1,
    connectionTimeoutMillis: 3000, query_timeout: 5000 });
}

// In-process port for the original controller role. Never bind a second public TLS listener.
function createOpenProtectedAcmeResults(config) {
  let used = false;
  return async function openProtectedResults({ phase, faultMode, claimRoute, signal }) {
    assert.ok(process.platform === "linux" && process.geteuid() === 0 &&
      process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable ACME controller required");
    assert.ok(!used, "Original ACME ingress is single-use");
    used = true;
    assert.ok(signal instanceof AbortSignal && config.signal instanceof AbortSignal);
    assert.equal(typeof config.request, "function", "Original controller operator is required");
    assert.equal(typeof config.drainOriginal, "function", "Original signed ACME process drainage is required");
    const { approved, prepared, approvalSha256 } = readAcmeResultApproval({ ...config, phase, faultMode, claimRoute });
    const deadline = storeOperationDeadline(Date.parse(prepared.expiresAt));
    assert.ok(deadline - Date.now() > CLEANUP_MS, "Original ACME lease needs a cleanup reserve");
    const stop = new AbortController();
    const active = AbortSignal.any([signal, config.signal, stop.signal, AbortSignal.timeout(deadline - Date.now() - CLEANUP_MS)]);
    active.throwIfAborted();
    const pool = createAcmeReadOnlyPool(config.database);
    const { replay, claimFence, acmeMemberAddress, upstreamPort } = approved;
    const fence = openProofOnlyAdmissionFence({ binding: claimFence, workspaceId: replay.workspaceId, readOnlyPool: pool,
      request: config.request, acme: true });
    const { nativePublicKey, originalDrainage, controllerCertificate } = config;
    let nginx, gateway, stock, rendered, changeAttempted = false, closing;

    async function cleanup() {
      let gatewayError;
      try { await gateway?.close(); }
      catch (error) { gatewayError = error; }
      if (!changeAttempted) {
        if (gatewayError) throw gatewayError;
        return;
      }
      const cleanupSignal = AbortSignal.timeout(CLEANUP_MS);
      try {
        await nginx.quiesce({ approvalSha256, prepared, replay, nonce: randomBytes(32).toString("hex") }, cleanupSignal);
      } catch (error) {
        if (gatewayError) throw new AggregateError([gatewayError, error], "ACME gateway and admission cleanup failed");
        throw error;
      }
      if (gatewayError) throw gatewayError;
      const current = await nginx.read(cleanupSignal);
      assert.ok(current.equals(stock) || current.equals(rendered), "Foreign ACME ingress config");
      if (current.equals(rendered)) await nginx.replace(rendered, stock, cleanupSignal);
      await nginx.validateAndReload(cleanupSignal);
      await nginx.verifyStock({ apiOrigin: ORIGIN, controllerTlsCertificateSha256: approved.controllerTlsCertificateSha256,
        configurationSha256: approved.stockConfigurationSha256 }, cleanupSignal);
    }

    function close() {
      if (closing) return closing;
      closing = Promise.resolve().then(async () => {
        gateway?.claimSignal.removeEventListener("abort", onAbort);
        stop.abort();
        const errors = [];
        for (const release of [cleanup, () => nginx?.close(), () => pool.end()]) {
          try { await release(); } catch (error) { errors.push(error); }
        }
        if (errors.length) throw new AggregateError(errors, "Safe ACME controller restoration was not verified");
      });
      return closing;
    }
    const onAbort = () => { void close().catch(() => {}); };
    try {
      await fence.verifyOpen(active);
      nginx = await openOriginalProofOnlyNginx({ approved, approvalSha256, deadline, controllerCertificate,
        nativePublicKey, originalDrainage, verifyClaimFence: fence.verifyClosed, signal: active,
        async quiesceOriginal(challenge, cleanupSignal) {
          const fenceReceipt = await fence.close(challenge, cleanupSignal);
          const proof = await config.drainOriginal({ ...challenge, fenceReceipt, claimFenceSha256: proofOnlyFenceSha256(fenceReceipt) },
            cleanupSignal);
          cleanupSignal.throwIfAborted();
          const result = verifyProofOnlyQuiescence(proof, { ...challenge, acmeMemberAddress, nativePublicKey, preparation: prepared });
          assert.equal(result.claimFenceSha256, proofOnlyFenceSha256(fenceReceipt), "ACME process drain did not bind the admission fence");
          return proof;
        },
      });
      stock = await nginx.read(active);
      gateway = await startAcmeStoreIssuedEvidenceOutage({
        upstreamUrl: `${ORIGIN}:${upstreamPort}`, phase, faultMode, claimRoute,
        upstreamTls: { preparedBytes: config.preparedBytes, preparedSha256: approved.preparedBytesSha256,
          memberVmId: prepared.memberVmId, controllerCertificatePem: controllerCertificate },
        ingress: { nginx: true, origin: ORIGIN, memberAddress: acmeMemberAddress, certificatePem: controllerCertificate,
          signingKeySpkiSha256: approved.signingKeySpkiSha256, approvalSha256, signal: active },
        ...(faultMode === "committed-ack-loss" && { readIssuedCommit: openAcmeIssuedCommitReader(pool, claimFence.databaseSha256) }),
      });
      const { gatewayPort } = gateway;
      rendered = renderProofOnlyIngress(stock, { gatewayPort, upstreamPort, approvalSha256, acmeMemberAddress });
      changeAttempted = true;
      await nginx.replace(stock, rendered, active, { gatewayPort });
      await nginx.validateAndReload(active);
      await nginx.verifyActive({ apiOrigin: ORIGIN, controllerTlsCertificateSha256: approved.controllerTlsCertificateSha256,
        configurationSha256: sha(rendered), upstreamPort }, active);
      gateway.claimSignal.throwIfAborted();
      gateway.claimSignal.addEventListener("abort", onAbort, { once: true });
      return Object.freeze({
        agentUrl: gateway.agentUrl, preparedIdentity: gateway.preparedIdentity, claimSignal: gateway.claimSignal, faultMode,
        expectClaim(claim) {
          assert.equal(claim.workspaceId, replay.workspaceId);
          assert.equal(claim.agentId, replay.wireAgentId);
          assert.equal(claim.agentRowId, replay.agentRowId);
          gateway.expectClaim(claim);
        },
        readOriginalClaim: gateway.readOriginalClaim, expectContinuation: gateway.expectContinuation,
        readContinuationClaim: gateway.readContinuationClaim, restoreDelivery: gateway.restoreDelivery,
        observation: gateway.observation, readFirstIssuedRefusal: gateway.readFirstIssuedRefusal,
        readFirstAcknowledgementLoss: gateway.readFirstAcknowledgementLoss, close,
      });
    } catch (failure) {
      try { await close(); }
      catch (error) { throw new AggregateError([failure, error], "ACME ingress startup and safe restoration failed"); }
      throw failure;
    }
  };
}

module.exports = { createOpenProtectedAcmeResults, readAcmeResultApproval };
