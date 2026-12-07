"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, X509Certificate } = require("node:crypto");
const { readReviewKey, readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { storeOperationDeadline } = require("../../../infra/certops-adcs/store-lease.cjs");
const { beforeAbort } = require("../../../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { startOwnedResultGateway } = require("./certops-adcs-result-gateway");
const { openOriginalProofOnlyNginx, renderProofOnlyIngress, requirePort, verifyProofOnlyQuiescence } =
  require("./certops-adcs-proof-only-nginx-controller");
const { openProtectedProofReplay, qualifyAdcsStoreProofOnly } = require("./certops-adcs-store-proof-only");
const { openOriginalProofDrainage } = require("./certops-adcs-proof-only-drainage");

const CONTROLLER_IP = "10.64.0.6";
const ORIGIN = "https://" + CONTROLLER_IP;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,18}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const AGENT = /^[A-Za-z0-9_.:-]{1,128}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// This approval is separate from the no-issuance calibration. The protected
// product caller supplies the independently approved binding and original
// controller preparation, never a request from a member or a transport peer.
function validateApproval(approval, publicKey, prepared, replay, certificateBytes, originalDrainage, claimFence) {
  for (const field of ["prepareRunId", "prepareAttempt"]) assert.match(prepared[field], ID);
  assert.equal(prepared.resourceGroup, "tt-certops-" + prepared.prepareRunId + "-" + prepared.prepareAttempt);
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.match(prepared.prepareWorkflowSha, COMMIT);
  assert.match(prepared.memberVmId, UUID);
  for (const field of ["registrationDigest", "preparationDigest", "controllerTlsCertificateSha256"]) {
    assert.match(prepared[field], SHA256);
  }
  for (const field of ["workspaceId", "enrollmentId", "originalJobId", "originalClaimId"]) assert.match(replay[field], UUID);
  assert.match(replay.wireAgentId, AGENT);
  assert.match(replay.candidateArchiveSha256, SHA256);
  assert.ok(Number.isSafeInteger(replay.originalAttempt) && replay.originalAttempt > 0);
  assert.ok(Buffer.isBuffer(certificateBytes) && certificateBytes.length <= 65536);
  const cert = new X509Certificate(certificateBytes);
  assert.equal(cert.checkIP(CONTROLLER_IP), CONTROLLER_IP, "Original controller IP SAN is required");
  assert.equal(hash(cert.raw), prepared.controllerTlsCertificateSha256, "Original controller TLS pin changed");
  const approved = readSignedReview({ receiptBase64: approval?.receiptBase64,
    signatureBase64: approval?.signatureBase64, publicKey });
  assert.deepEqual(approved, {
    schema: "certops-adcs-store-proof-only-ingress-v1",
    scope: "original-controller-transport-after-proof-admission",
    resourceGroup: prepared.resourceGroup,
    prepareWorkflowSha: prepared.prepareWorkflowSha,
    registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest,
    memberVmId: prepared.memberVmId,
    expiresAt: prepared.expiresAt,
    apiOrigin: ORIGIN,
    controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
    replay,
    ...(originalDrainage && { originalDrainage: originalDrainage.approvalBinding }),
    ...(claimFence && { claimFence }),
    stockConfigurationSha256: approved.stockConfigurationSha256,
    upstreamPort: approved.upstreamPort,
  }, "Proof-only ingress approval identifies another live campaign");
  assert.match(approved.stockConfigurationSha256, SHA256);
  requirePort(approved.upstreamPort);
  return { approved, approvalSha256: hash(Buffer.from(approval.receiptBase64, "base64")),
    deadline: storeOperationDeadline(Date.parse(prepared.expiresAt)) };
}

// The admitted controller owns an exclusive config transaction. replace
// atomically compares the original bytes before exchanging the config;
// verifyActive and verifyStock read back the running ingress and TLS identity.
async function withProofOnlyIngress({ enabled, approval, approvalPublicKey, prepared,
  replay, controllerCertificate, controllerConfig, quiesceOriginal, nativePublicKey, signal,
  originalDrainage, claimFence, verifyClaimFence }, perform) {
  assert.equal(enabled, true, "Proof-only ingress is disabled");
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  assert.equal(typeof perform, "function");
  const ownsController = controllerConfig === undefined;
  if (ownsController) {
    assert.ok(originalDrainage, "Native ingress requires signed original process drainage");
    assert.ok(claimFence, "Native ingress requires the approved workspace admission fence");
  }
  const { approved, approvalSha256, deadline } = validateApproval(approval, approvalPublicKey, prepared, replay,
    controllerCertificate, originalDrainage, claimFence);
  if (claimFence) {
    assert.ok(ownsController, "Protected proof-only entry requires the original nginx controller");
    assert.equal(typeof verifyClaimFence, "function");
  }
  assert.equal(readReviewKey(nativePublicKey).equals(readReviewKey(approvalPublicKey)), false,
    "The original native drainage reviewer must be independent of ingress approval");
  const stop = new AbortController();
  const active = AbortSignal.any([signal, stop.signal, AbortSignal.timeout(Math.max(1, deadline - Date.now()))]);
  if (ownsController) {
    controllerConfig = await openOriginalProofOnlyNginx({
      approved, approvalSha256, deadline, controllerCertificate, quiesceOriginal, nativePublicKey,
      originalDrainage, verifyClaimFence, signal: active,
    });
  }
  let original, gateway, rendered, changeAttempted = false;
  let operationError;
  try {
    for (const field of ["read", "replace", "validateAndReload", "verifyActive", "quiesce", "verifyStock"]) {
      assert.equal(typeof controllerConfig?.[field], "function", "An original controller configuration transaction is required");
    }
    original = await controllerConfig.read(active);
    assert.ok(Buffer.isBuffer(original));
    assert.equal(hash(original), approved.stockConfigurationSha256, "The approved stock nginx configuration changed");
    active.throwIfAborted();
    let registeredGateway;
    gateway = await startOwnedResultGateway({
      upstreamUrl: ORIGIN + ":" + approved.upstreamPort + "/",
      upstreamCertificate: controllerCertificate,
      onCreated(resource) { registeredGateway = resource; },
      proofIngress: { workspace: replay.workspaceId, wireAgentId: replay.wireAgentId, signal: active },
    });
    assert.equal(registeredGateway, gateway, "The original gateway owner did not register before listening");
    const gatewayPort = Number(new URL(gateway.agentUrl).port);
    rendered = renderProofOnlyIngress(original, {
      gatewayPort,
      upstreamPort: approved.upstreamPort,
      approvalSha256,
    });
    active.throwIfAborted();
    changeAttempted = true;
    await controllerConfig.replace(original, rendered, active, { gatewayPort });
    await controllerConfig.validateAndReload(active);
    await controllerConfig.verifyActive({
      apiOrigin: ORIGIN, controllerTlsCertificateSha256: approved.controllerTlsCertificateSha256,
      configurationSha256: hash(rendered), upstreamPort: approved.upstreamPort,
    }, active);
    return await beforeAbort(active, () => perform({ resultGateway: gateway, signal: active }));
  } catch (error) {
    operationError = error;
    throw error;
  } finally {
    stop.abort(new Error("Original proof-only ingress lifetime ended"));
    try {
      let closeError;
      try { await gateway?.close(); }
      catch (error) { closeError = error; }
      if (changeAttempted) {
        const cleanup = AbortSignal.timeout(30_000);
        const quiesce = async () => {
          const nonce = randomBytes(32).toString("hex");
          const proof = await beforeAbort(cleanup, () =>
            controllerConfig.quiesce({ approvalSha256, prepared, replay, nonce }, cleanup));
          if (!ownsController) {
            const quiesced = verifyProofOnlyQuiescence(proof, { nativePublicKey, approvalSha256, preparation: prepared, replay, nonce });
            if (originalDrainage) await originalDrainage.readQuiesced(quiesced, replay.candidateArchiveSha256, cleanup);
          }
        };
        if (claimFence) {
          try { await quiesce(); }
          catch (error) {
            if (closeError) throw new AggregateError([closeError, error], "Proof-only gateway and admission cleanup failed");
            throw error;
          }
        }
        if (closeError) throw closeError;
        const current = await controllerConfig.read(cleanup);
        assert.ok(Buffer.isBuffer(current));
        assert.ok(current.equals(rendered) || current.equals(original), "Controller configuration changed outside the approved ingress");
        if (current.equals(rendered)) {
          if (!claimFence) await quiesce();
          await controllerConfig.replace(rendered, original, cleanup);
        }
        await controllerConfig.validateAndReload(cleanup);
        const restored = await controllerConfig.read(cleanup);
        assert.ok(Buffer.isBuffer(restored) && restored.equals(original), "Original controller configuration was not restored");
        await controllerConfig.verifyStock({
          apiOrigin: ORIGIN, controllerTlsCertificateSha256: approved.controllerTlsCertificateSha256,
          configurationSha256: approved.stockConfigurationSha256,
        }, cleanup);
      }
      if (closeError) throw closeError;
    } catch (cleanupError) {
      if (operationError) throw new AggregateError([operationError, cleanupError],
        "Proof-only run failed and safe ingress restoration was not verified");
      throw cleanupError;
    } finally {
      if (ownsController) await controllerConfig.close();
    }
  }
}

// The stock proof entry does its own calibration, original receipt, and CA
// checks before it calls this protected replay adapter.
function runProtectedAdcsStoreProofOnly({ ingress, readOnlyPool, nativeRetention, withOriginalObserver,
  originalDrainage, verifyAdmissionOpen, ...qualification }) {
  assert.equal(ingress?.enabled, true, "Protected proof-only ingress must be explicitly enabled");
  assert.equal(typeof withOriginalObserver, "function", "Original signed proof-only observer required");
  assert.equal(typeof nativeRetention?.readBack, "function", "Original protected native custody required");
  assert.equal(typeof qualification.controlledCa?.originalCaExport?.captureOriginal, "function",
    "Original independently retained CertSvc request exports required");
  assert.ok(readOnlyPool !== qualification.fixture.pool && typeof readOnlyPool?.query === "function",
    "Independent proof-only database reader required");
  assert.deepEqual(ingress.prepared, qualification.campaign.prepared, "Proof-only entry mixed controller preparations");
  assert.ok(originalDrainage, "Original signed proof-only process drainage required");
  const drainage = openOriginalProofDrainage(originalDrainage, ingress);
  if (ingress.controllerConfig === undefined) {
    assert.ok(ingress.claimFence, "Native ingress requires the approved workspace admission fence");
    assert.equal(typeof ingress.quiesceOriginal, "function", "Original signed claim fence and drainage reader required");
  }
  validateApproval(ingress.approval, ingress.approvalPublicKey, ingress.prepared, ingress.replay,
    ingress.controllerCertificate, drainage, ingress.claimFence);
  return qualifyAdcsStoreProofOnly({
    ...qualification,
    async withProtectedReplay(binding, perform) {
      const { workspaceId, candidateArchiveSha256, expectedIdentity } = binding;
      const { enrollmentId, originalJobId, originalClaimId, originalAttempt, agentId } = expectedIdentity;
      assert.deepEqual(ingress.replay, {
        workspaceId, candidateArchiveSha256, enrollmentId, originalJobId, originalClaimId, originalAttempt,
        wireAgentId: ingress.replay.wireAgentId,
      }, "Protected ingress does not bind the original proof-only attempt");
      const { rows: mode } = await readOnlyPool.query({ text: "SHOW transaction_read_only", query_timeout: 5_000 });
      assert.deepEqual(mode, [{ transaction_read_only: "on" }]);
      const { rows } = await readOnlyPool.query({
        text: "SELECT agent_id FROM certops_agents WHERE workspace_id=$1 AND id=$2",
        values: [workspaceId, agentId], query_timeout: 5_000,
      });
      assert.deepEqual(rows, [{ agent_id: ingress.replay.wireAgentId }], "Original agent wire identity changed");
      const caSignal = qualification.controlledCa.signal;
      const signal = caSignal ? AbortSignal.any([caSignal, ingress.signal]) : ingress.signal;
      if (ingress.claimFence) {
        assert.equal(typeof verifyAdmissionOpen, "function", "Original workspace admission readback required");
        await verifyAdmissionOpen(signal);
      }
      return withProofOnlyIngress({ ...ingress, signal, originalDrainage: drainage }, ({ resultGateway, signal }) =>
        openProtectedProofReplay({ resultGateway, readOnlyPool, nativeRetention, withOriginalObserver, signal })(binding,
          replayInput => perform({ ...replayInput, verifyOriginalService: drainage.verifyArmed })));
    },
  });
}

module.exports = { renderProofOnlyIngress, withProofOnlyIngress, runProtectedAdcsStoreProofOnly };
