"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, randomBytes, X509Certificate } = require("node:crypto");
const { isAbsolute } = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const { verifyCalibrationCollectorSubmission } = require("../../../infra/certops-adcs/store-collector-review.cjs");
const { verifyCollectorCalibration } = require("../../../infra/certops-adcs/store-collector-native-review.cjs");
const { readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { beforeAbort, checkpointHost } = require("../../../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { buildEnrollmentContainerName } = require("../../../packages/agent/src/windows-cert-store");
const { readEnrollmentJournal } = require("../../../packages/agent/src/issuers/adcs-enrollment-journal");
const { extractSpkiFromCsr, pemToDer } = require("../../../packages/agent/src/issuers/der-extensions");
const { observeStoreControlledCaAction, openRetainedStoreCaRecoveryProof } = require("./certops-adcs-store-controlled-ca");
const { ProofOnlyCoverageError } = require("../../../infra/certops-adcs/store-proof-only-runner-ports.cjs");
const { verifyRetainedNativeBytes } = require("./certops-adcs-store-ca-exports");
const { buildProofOnlyEffectCorrespondence, readReopenedHttpSysBindings, EFFECTS } = require("./certops-adcs-store-proof-only-effects");
const { verifyProofOnlyResumeAfterAcceptance, verifyProofOnlyResumeAfterPending } = require("./certops-adcs-store-proof-only-resume");

const OPERATION = "adcs-installation-proof";
const SCHEMA = "certops-adcs-proof-only-observation-v1";
const RETAINED_SOURCES = Object.freeze(["ca", "cng", "etw", "security", "store", "transport"]);
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function time(value) {
  const millis = value instanceof Date ? value.getTime() : Date.parse(value);
  assert.ok(Number.isFinite(millis), "Invalid observation timestamp");
  return millis;
}

// All reads are from a snapshot separate from the authenticated sender, and
// remain read-only even when the transaction observes failure or a replay.
async function readProofState(pool, workspaceId, { enrollmentId, originalJobId }) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    const { rows: originals } = await client.query(`SELECT e.agent_id, e.certificate_id, m.deployed_agent_id,
        e.current_job_id, e.snapshot_sha256, e.deploy_target, e.state AS enrollment_state, j.status AS original_status,
        j.assigned_agent_id AS original_agent_id, j.attempt_count, j.claim_id, j.lease_expires_at, j.completed_at,
        j.needs_operator_reconciliation,
        j.reconciliation_reason AS original_reason, m.status AS certificate_status,
        m.fingerprint_sha256, m.reconciliation_reason, e.request_id::text AS request_id,
        EXISTS (SELECT 1 FROM certificate_job_log l WHERE l.workspace_id=j.workspace_id AND l.job_id=j.id
          AND l.event_type='job.failed' AND l.status='orphaned_unknown_effect'
          AND l.created_by_user_id IS NULL AND l.created_by_api_token_id IS NULL
          AND NOT (l.metadata ? 'jobStatusTransitionApplied') AND l.metadata->>'sweep'='lease-reaper'
          AND l.metadata->'attemptCount'=to_jsonb(j.attempt_count)) AS reaped,
        (SELECT count(*)::int FROM audit_events a WHERE a.workspace_id=e.workspace_id
          AND a.action='CERTOPS_CERTIFICATE_ISSUED' AND a.metadata->>'managedCertificateId'=e.certificate_id::text) AS promotions,
        (SELECT count(*)::int FROM audit_events a WHERE a.workspace_id=e.workspace_id
          AND a.action='CERTOPS_ADCS_INSTALLATION_PROOF_RECONCILED' AND a.metadata->>'enrollmentId'=e.id::text) AS reconciliations
      FROM certificate_enrollments e
      JOIN certificate_jobs j ON j.workspace_id=e.workspace_id AND j.enrollment_id=e.id AND j.id=$3
      JOIN managed_certificates m ON m.workspace_id=e.workspace_id AND m.id=e.certificate_id
      WHERE e.workspace_id=$1 AND e.id=$2`, [workspaceId, enrollmentId, originalJobId]);
    assert.equal(originals.length, 1, "Expected one original enrollment in the owned workspace");
    const { rows: receipts } = await client.query(`SELECT r.id, r.agent_id, r.original_claim_id, r.original_attempt,
        r.snapshot_sha256, r.destination_sha256, r.fingerprint_sha256, r.csr_spki_sha256,
        r.receipt_claim_expires_at::text, r.committed_seen_at,
        txid_visible_in_snapshot(r.origin_xid, txid_current_snapshot()) AS origin_visible,
        (r.created_at <= r.committed_seen_at AND r.committed_seen_at < r.receipt_claim_expires_at) AS witnessed_in_time,
        (ce.job_id=r.original_job_id AND ce.claim_id=r.original_claim_id AND ce.attempt_count=r.original_attempt
          AND ce.created_by_agent_id=r.agent_id AND ce.evidence_type='validation.passed'
          AND ce.metadata->>'step'='adcs.expected-identity' AND ce.metadata->>'enrollmentId'=r.enrollment_id::text
          AND ce.metadata->>'destinationSha256'=r.destination_sha256 AND ce.metadata->>'fingerprintSha256'=r.fingerprint_sha256
          AND ce.metadata->>'csrSpkiSha256'=r.csr_spki_sha256 AND ce.metadata->>'leafSpkiSha256'=r.csr_spki_sha256) AS authenticated_identity
      FROM certops_adcs_expected_identity_receipts r
      JOIN certificate_evidence ce ON ce.workspace_id=r.workspace_id AND ce.id=r.evidence_id
      WHERE r.workspace_id=$1 AND r.enrollment_id=$2 AND r.original_job_id=$3`, [workspaceId, enrollmentId, originalJobId]);
    const { rows: jobs } = await client.query(`SELECT id, assigned_agent_id, subject_id, status, attempt_count, mode,
        payload->>'keyMode' AS key_mode, payload->'target' AS target FROM certificate_jobs
      WHERE workspace_id=$1 AND enrollment_id=$2 AND operation='adcs-installation-proof'`, [workspaceId, enrollmentId]);
    const { rows: evidence } = await client.query(`SELECT e.id, e.job_id, e.claim_id, e.attempt_count, e.created_by_agent_id,
        e.evidence_type, e.metadata FROM certificate_evidence e
      JOIN certificate_jobs j ON j.workspace_id=e.workspace_id AND j.id=e.job_id AND j.operation='adcs-installation-proof'
      WHERE e.workspace_id=$1 AND j.enrollment_id=$2 AND e.metadata->>'step'='adcs-proof-only'`, [workspaceId, enrollmentId]);
    await client.query("COMMIT");
    return { original: originals[0], receipts, jobs, evidence };
  } catch (error) {
    try { await client.query("ROLLBACK"); }
    catch (rollbackError) { throw new AggregateError([error, rollbackError], "Proof-state read and rollback failed"); }
    throw error;
  } finally {
    client.release();
  }
}

function verifyReapedOriginal({ original, jobs, evidence }, owned) {
  assert.equal(original.current_job_id, owned.originalJobId);
  for (const field of ["agent_id", "original_agent_id", "deployed_agent_id"]) assert.equal(original[field], owned.agentId);
  assert.equal(original.attempt_count, owned.originalAttempt);
  assert.equal(original.original_status, "orphaned_unknown_effect");
  assert.equal(original.original_reason, "lease_expired_after_side_effect_window_agent_unresponsive");
  assert.equal(original.needs_operator_reconciliation, true);
  assert.equal(original.reaped, true);
  assert.equal(original.claim_id, null);
  assert.equal(original.lease_expires_at, null);
  assert.ok(time(owned.originalClaimDeadline) <= time(original.completed_at), "Reaper ran before the original claim deadline");
  assert.deepEqual(jobs, []);
  assert.deepEqual(evidence, []);
  assert.equal(original.promotions, 0);
  assert.equal(original.reconciliations, 0);
}

function verifyOriginalReceipt({ original, receipts }, owned) {
  assert.equal(receipts.length, 1, "Expected one committed original identity receipt");
  const receipt = receipts[0];
  for (const fact of ["origin_visible", "witnessed_in_time", "authenticated_identity"]) assert.equal(receipt[fact], true, fact);
  // The protected reader records the original PostgreSQL deadline as text so
  // its precision survives the JavaScript timestamp conversion.
  assert.equal(receipt.receipt_claim_expires_at, owned.originalClaimDeadline, "Receipt deadline differs from the original claim");
  assert.match(receipt.id, UUID);
  assert.equal(receipt.agent_id, owned.agentId);
  assert.equal(receipt.original_claim_id, owned.originalClaimId);
  assert.equal(receipt.original_attempt, owned.originalAttempt);
  assert.equal(receipt.snapshot_sha256, original.snapshot_sha256);
  const { type, reference, store } = original.deploy_target;
  assert.equal(type, "windows-cert-store");
  assert.equal(store, "My");
  assert.equal(receipt.destination_sha256, hash(JSON.stringify({ type, reference, store })));
  for (const value of [receipt.snapshot_sha256, receipt.destination_sha256, receipt.fingerprint_sha256, receipt.csr_spki_sha256]) assert.match(value, SHA256);
  return Object.freeze({
    receiptId: receipt.id, enrollmentId: owned.enrollmentId, agentId: owned.agentId,
    originalJobId: owned.originalJobId, originalClaimId: owned.originalClaimId, originalAttempt: owned.originalAttempt,
    snapshotSha256: receipt.snapshot_sha256, destinationSha256: receipt.destination_sha256,
    fingerprintSha256: receipt.fingerprint_sha256, csrSpkiSha256: receipt.csr_spki_sha256,
  });
}

function readControlledProofCaManifest({ manifest, approvedManifestSha256 }, { campaign, calibration, workspaceId, owned, missingIdentity }) {
  assert.match(approvedManifestSha256, SHA256);
  assert.ok(Buffer.isBuffer(manifest) && manifest.length > 0 && manifest.length <= 8192,
    "An exact proof-only campaign manifest is required");
  assert.equal(hash(manifest), approvedManifestSha256, "Approved proof-only manifest bytes changed");
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifest));
  assert.match(campaign.prepared.memberVmId, UUID);
  assert.deepEqual(parsed, {
    schema: "certops-adcs-store-proof-only-controlled-ca-v1",
    workflowCommit: campaign.workflowCommit,
    candidateArchiveSha256: campaign.candidateArchiveSha256,
    calibrationSha256: calibration.sha256,
    memberVmId: campaign.prepared.memberVmId,
    workspaceId,
    enrollmentId: owned.enrollmentId,
    missingIdentityEnrollmentId: missingIdentity.enrollmentId,
    expiresAt: calibration.expiresAt,
    notBeforeUnixMs: parsed.notBeforeUnixMs,
    subject: parsed.subject,
    caVmId: parsed.caVmId,
    caCertificateSha256: parsed.caCertificateSha256,
  }, "Manifest differs from the original proof-only campaign");
  assert.ok(Number.isSafeInteger(parsed.notBeforeUnixMs) && parsed.notBeforeUnixMs >= calibration.reviewed,
    "Proof-only observation window predates the reviewed calibration");
  return Object.freeze({
    manifestSha256: approvedManifestSha256, caVmId: parsed.caVmId, caCertificateSha256: parsed.caCertificateSha256,
    subject: parsed.subject, notBeforeUnixMs: parsed.notBeforeUnixMs, expiresUnixMs: time(parsed.expiresAt),
  });
}

function optionalCaRequestId(value) {
  if (value == null) return undefined;
  assert.ok(typeof value === "string" || Number.isInteger(value), "Invalid original CA RequestId");
  assert.match(String(value), /^[1-9][0-9]{0,9}$/);
  const number = Number(value);
  assert.ok(number <= 2147483647, "Original CA RequestId exceeds the native range");
  return number;
}

function verifyControlledProofCaIdentity(read, original, expected, subject) {
  assert.equal(read.kind, "valid", "A reread of the original enrollment journal is required");
  const { journal, artifacts } = read;
  assert.equal(journal.snapshotSha256, expected.snapshotSha256, "Original CSR belongs to another enrollment snapshot");
  assert.equal(journal.containerName, buildEnrollmentContainerName(expected.enrollmentId));
  assert.equal(journal.csrSpkiSha256, expected.csrSpkiSha256, "Original journal identifies another CSR key");
  assert.ok(typeof artifacts?.csrPem === "string" && artifacts.csrPem.length > 0,
    "Original public CSR bytes are missing from the journal readback");
  assert.equal(hash(artifacts.csrPem), journal.csrSha256, "Original journal CSR bytes changed");
  const csr = pemToDer(artifacts.csrPem);
  const key = createPublicKey({ key: extractSpkiFromCsr(csr), type: "spki", format: "der" });
  const spki = key.export({ type: "spki", format: "der" });
  assert.equal(hash(spki), expected.csrSpkiSha256,
    "Reread public CSR differs from the key in the original receipt");
  const leaf = new X509Certificate(artifacts.leafPem);
  assert.equal(hash(leaf.raw), expected.fingerprintSha256, "Reread leaf differs from the original receipt");
  assert.ok(leaf.publicKey.export({ type: "spki", format: "der" }).equals(spki),
    "Original leaf does not use the reread CSR key");
  assert.equal(leaf.checkHost(subject), subject, "Original leaf does not match the approved proof-only subject");
  const observed = optionalCaRequestId(journal.requestId);
  const recorded = optionalCaRequestId(original.request_id);
  if (observed !== undefined && recorded !== undefined) {
    assert.equal(observed, recorded, "Original journal and enrollment disagree about the CA RequestId");
  }
  return {
    csrSha256: hash(csr),
    spkiSha256: expected.csrSpkiSha256,
    certificateSha256: expected.fingerprintSha256,
    requestId: observed ?? recorded,
  };
}

function readObservation(envelope, publicKey, phase, binding) {
  assert.deepEqual(Object.keys(envelope).sort(), ["receiptBase64", "signatureBase64"]);
  const observed = readSignedReview({ ...envelope, publicKey });
  assert.equal(observed.schema, SCHEMA);
  assert.equal(observed.phase, phase);
  assert.deepEqual(observed.binding, binding);
  assert.match(observed.observationRunId, /^[a-f0-9]{32}$/);
  return observed;
}

async function verifyCommittedProofClaim(pool, { workspaceId, expectedIdentity }, job) {
  const { enrollmentId, agentId, originalClaimId, snapshotSha256 } = expectedIdentity;
  assert.equal(job.workspaceId, workspaceId);
  assert.equal(job.action, OPERATION);
  assert.equal(job.mode, "real");
  assert.match(job.jobId, UUID);
  assert.notEqual(job.jobId, expectedIdentity.originalJobId);
  assert.match(job.claimId, UUID);
  assert.notEqual(job.claimId, originalClaimId);
  assert.equal(job.attemptId, job.claimId);
  assert.equal(job.attemptCount, 1);
  assert.equal(job.enrollment?.enrollmentId, enrollmentId);
  assert.equal(job.enrollment.snapshotSha256, snapshotSha256);
  assert.deepEqual(job.adcsProof, expectedIdentity);

  // A separate read must see the committed claim while the signed response
  // is still held. The agent has not opened or renewed this lease yet.
  const { rows } = await pool.query({
    text: `SELECT j.claim_id, j.attempt_count, j.lease_expires_at, a.agent_id
       FROM certificate_jobs j
       JOIN certops_agents a ON a.workspace_id=j.workspace_id AND a.id=j.claimed_by_agent_id
      WHERE j.workspace_id=$1 AND j.enrollment_id=$2 AND j.id=$3
        AND j.assigned_agent_id=$4 AND j.claimed_by_agent_id=$4
        AND j.operation='adcs-installation-proof' AND j.executor_kind='agent'
        AND j.status='claimed' AND j.mode='real' AND j.lease_expires_at>statement_timestamp()`,
    values: [workspaceId, enrollmentId, job.jobId, agentId],
    query_timeout: 5_000,
  });
  assert.equal(rows.length, 1, "The owned proof claim is not committed and live");
  const claim = rows[0];
  assert.equal(claim.claim_id, job.claimId);
  assert.equal(claim.attempt_count, job.attemptCount);
  assert.equal(claim.agent_id, job.agentId);
  assert.equal(new Date(time(claim.lease_expires_at)).toISOString(), job.leaseExpiresAt);
}

function openProofCheckpoint({ readOnlyPool, binding, expiresAt }) {
  const { workspaceId, expectedIdentity } = binding;
  const { agentId, enrollmentId, receiptId, originalJobId, originalClaimId } = expectedIdentity;
  const { createAdcsStoreResultCheckpoint } = require("../../helpers/adcs-store-result-checkpoint");
  return createAdcsStoreResultCheckpoint({ readOnlyPool, fixture: {
    workspaceId, agentId, enrollmentId, proofOnly: { receiptId, originalJobId, originalClaimId, expiresAt },
  } });
}

async function loseCommittedProofAcknowledgement({ resultGateway, readOnlyPool, binding, proofJobId, expiresAt, signal }) {
  signal?.throwIfAborted();
  assert.match(proofJobId, UUID);
  const held = resultGateway.postCommitResponse();
  assert.equal(held?.jobId, proofJobId);
  assert.equal(held.upstreamStatus, 200);
  assert.match(held.resultSha256, SHA256);
  const checkpoint = openProofCheckpoint({ readOnlyPool, binding, expiresAt });
  const committed = await checkpoint.readOriginalCommit(held);
  signal?.throwIfAborted();
  assert.ok(committed, "No committed evidence and result pair for the held proof acknowledgement");
  resultGateway.losePostCommitAcknowledgement(held);
  return committed;
}

async function verifyProtectedProofReplay({ resultGateway, readOnlyPool, binding, proofJobId, expiresAt, signal }) {
  const remaining = time(expiresAt) - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "A live protected proof-only lease is required");
  const deadline = AbortSignal.timeout(remaining);
  const active = signal ? AbortSignal.any([signal, deadline]) : deadline;
  async function waitForReadback(read) {
    for (;;) {
      active.throwIfAborted();
      const { gatewayHealthy, mismatchedResults } = resultGateway.observation();
      assert.ok(gatewayHealthy && mismatchedResults === 0, "Original proof gateway failed or saw a different result");
      const readback = await read();
      active.throwIfAborted();
      if (readback) return readback;
      await delay(50, undefined, { signal: active });
    }
  }
  const held = await waitForReadback(() => resultGateway.postCommitResponse());
  const original = await loseCommittedProofAcknowledgement({ resultGateway, readOnlyPool, binding, proofJobId, expiresAt, signal: active });
  active.throwIfAborted();
  resultGateway.restoreDelivery();
  const checkpoint = openProofCheckpoint({ readOnlyPool, binding, expiresAt });
  const replay = await waitForReadback(() => checkpoint.readProofReplay(original));
  return Object.freeze({ ...replay, originalResultBodySha256: held.resultSha256 });
}

function assertPromotedInstallation({ completed, proofJobId, state, expected }) {
  const inspection = completed.inspection;
  assert.deepEqual(inspection, {
    store: "LocalMachine\\My", fingerprintSha256: expected.fingerprintSha256, csrSpkiSha256: expected.csrSpkiSha256,
    containerName: buildEnrollmentContainerName(expected.enrollmentId), machineKey: true, nonExportable: true, keyPossessionVerified: true,
  });
  assert.equal(state.jobs.length, 1);
  assert.equal(state.evidence.length, 1, "Replay produced extra installation evidence");
  const proof = state.jobs[0];
  const evidence = state.evidence[0];
  assert.equal(proof.id, proofJobId);
  assert.equal(proof.assigned_agent_id, expected.agentId);
  assert.equal(proof.subject_id, state.original.certificate_id);
  assert.equal(proof.status, "succeeded");
  assert.equal(proof.mode, "real");
  assert.equal(proof.key_mode, "os-store-managed");
  assert.equal(proof.attempt_count, 1);
  assert.deepEqual(proof.target, state.original.deploy_target);
  assert.equal(evidence.job_id, proofJobId);
  assert.match(evidence.claim_id, UUID);
  assert.notEqual(evidence.claim_id, expected.originalClaimId);
  assert.equal(evidence.attempt_count, proof.attempt_count);
  assert.equal(evidence.created_by_agent_id, expected.agentId);
  assert.equal(evidence.evidence_type, "validation.passed");
  for (const [key, value] of Object.entries(expected)) assert.equal(evidence.metadata[key === "agentId" ? "ownerAgentId" : key], value);
  for (const key of ["store", "machineKey", "nonExportable", "keyPossessionVerified"]) assert.equal(evidence.metadata[key], inspection[key]);
  assert.equal(state.original.promotions, 1);
  assert.equal(state.original.reconciliations, 1);
  assert.equal(state.original.certificate_status, "active");
  assert.equal(state.original.fingerprint_sha256, expected.fingerprintSha256);
  assert.equal(state.original.enrollment_state, "installed");
  assert.equal(state.original.needs_operator_reconciliation, false);
  assert.equal(state.original.original_reason, "installation_verified_by_proof");
}

function verifyReplayObservation({ ready, completed, proofJobId, state, expected, leaseExpiresAt }) {
  assert.equal(completed.observationRunId, ready.observationRunId);
  assert.equal(completed.continuous, true, "Protected native observation had a gap");
  const readbacks = RETAINED_SOURCES.map(name => completed.readbackSha256?.[name]);
  for (const digest of readbacks) assert.match(digest, SHA256);
  assert.equal(new Set(readbacks).size, readbacks.length, "Each source requires its own independent persisted readback");
  for (const effect of ["caSubmissions", "caRetrievals", "keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    assert.equal(completed.mutations?.[effect], 0, `Proof-only operation performed ${effect}`);
  }
  assertPromotedInstallation({ completed, proofJobId, state, expected });
  const { wire, transport } = completed;
  const evidence = state.evidence[0];
  assert.deepEqual(wire, { action: OPERATION, jobId: proofJobId, claimId: evidence.claim_id, attempt: evidence.attempt_count,
    agentId: expected.agentId, principalSid: "S-1-5-18", expectedIdentity: expected });
  assert.equal(transport.evidenceDuplicate, true);
  assert.equal(transport.resultDuplicate, true);
  for (const name of ["attemptIdentitySha256", "evidenceBatchSha256", "resultSha256"]) {
    assert.match(transport.committed[name], SHA256);
    assert.equal(transport.replayed[name], transport.committed[name], "The signed agent replay changed its logical attempt or payload identity");
  }
  const first = time(transport.committed.observedAt);
  const ackLoss = time(transport.acknowledgementLostAt);
  const resent = time(transport.replayed.observedAt);
  assert.ok(time(ready.armedAt) < first && first <= ackLoss && ackLoss < resent && resent <= time(completed.drainedAt) &&
    time(completed.drainedAt) <= time(completed.readBackAt) && time(completed.readBackAt) <= Date.now() &&
    Date.now() < time(leaseExpiresAt), "Replay, drainage and independent readback must occur in the protected observation window");
}

// The witness-measured observation has no transport record. The promotion and
// the measured mutation counts still have to agree before a receipt is returned.
function verifyWitnessMeasuredProof({ completed, proofJobId, state, expected }) {
  for (const effect of ["caSubmissions", "caRetrievals"]) {
    assert.equal(Object.hasOwn(completed.mutations ?? {}, effect), false,
      `Signed ${effect} is not a submission or retrieval measurement`);
  }
  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    if (Object.hasOwn(completed.mutations ?? {}, effect)) {
      assert.equal(completed.mutations[effect], 0, `Proof-only operation performed ${effect}`);
    }
  }
  assertPromotedInstallation({ completed, proofJobId, state, expected });
}

function requestProof(fixture, owned, signal) {
  return beforeAbort(signal, () =>
    fixture.request(`/api/v1/workspaces/${fixture.workspaceId}/certops/enrollments/${owned.enrollmentId}/recover-installation-proof`,
      "POST", { orphanedJobId: owned.originalJobId, reason: "Verify the uncertain machine Store installation" }, { signal }));
}

// Reopen the original receipts through the existing native custody channel.
// The original witness owns the session and supplies the retained handles.
function openProtectedProofReplay({ resultGateway, readOnlyPool, nativeRetention, withOriginalObserver, signal }) {
  assert.equal(typeof withOriginalObserver, "function", "An independent installed-agent witness is required");
  assert.equal(typeof nativeRetention?.readBack, "function", "Original protected native custody is required");
  assert.ok(signal instanceof AbortSignal);
  const { publicKey } = nativeRetention;
  assert.ok(publicKey?.type === "public" && publicKey.asymmetricKeyType === "ed25519",
    "Original proof-only custody public key required");
  const authority = { publicKey, storeId: hash(publicKey.export({ format: "der", type: "spki" })) };

  async function readOriginal(receiptId, maxBytes) {
    assert.match(receiptId, SHA256);
    signal.throwIfAborted();
    const nonce = randomBytes(32).toString("hex");
    const { bytes, signature } = await nativeRetention.readBack({ receiptId, nonce, maxBytes, signal });
    signal.throwIfAborted();
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= maxBytes &&
      Buffer.isBuffer(signature) && signature.length === 64, "Invalid proof-only custody readback response");
    verifyRetainedNativeBytes({ bytes, signature, receiptId, nonce }, authority);
    return bytes;
  }

  async function reopen(receiptId) {
    const bytes = await readOriginal(receiptId, 12 * 1024);
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  }

  return (binding, perform) => withOriginalObserver(binding, async ({ armedReceiptId, waitForCompleteReceipt }) => {
    assert.equal(typeof waitForCompleteReceipt, "function", "Original native completion handle is required");
    const readyEnvelope = await reopen(armedReceiptId);
    let signedCoverage;
    return perform({
      readyEnvelope, resultGateway, readOnlyPool, signal,
      get coverage() { return signedCoverage; },
      async waitForSignedReplay(proofJobId, replay) {
        signal.throwIfAborted();
        assert.equal(replay.jobId, proofJobId);
        let completed;
        try {
          completed = await beforeAbort(signal, () => waitForCompleteReceipt(proofJobId, replay));
        } catch (error) {
          if (error instanceof ProofOnlyCoverageError && error.coverage && error.completed) {
            const measured = JSON.parse(Buffer.from(error.completed.receiptBase64, "base64").toString("utf8"));
            return { envelope: error.completed, readbackSha256: measured.readbackSha256, coverage: error.coverage,
              httpSysReadbacks: error.httpSysReadbacks };
          }
          if (error instanceof ProofOnlyCoverageError && error.coverage) signedCoverage = error.coverage;
          throw error;
        }
        const { envelopeReceiptId, sourceReceiptIds } = completed;
        assert.deepEqual(Object.keys(sourceReceiptIds).sort(), RETAINED_SOURCES);
        const handles = [armedReceiptId, envelopeReceiptId, ...Object.values(sourceReceiptIds)];
        for (const handle of handles) assert.match(handle, SHA256);
        assert.equal(new Set(handles).size, handles.length, "Original proof-only custody handles must be distinct");
        const envelope = await reopen(envelopeReceiptId);
        const readbackSha256 = {};
        for (const source of RETAINED_SOURCES) {
          readbackSha256[source] = hash(await readOriginal(sourceReceiptIds[source], 400 * 1024));
        }
        return { envelope, readbackSha256, ...(signedCoverage && { coverage: signedCoverage }) };
      },
    });
  }, signal);
}

// Compare the HTTP.sys snapshots reopened from the signed armed receipt and the
// signed coverage packet. The coverage code stays incomplete; this only reads
// the retained binding pair into the receipt.
function closeProofOnly(result, { expected, caCuts, httpSysBindings, resumeResult } = {}) {
  const effectCorrespondence = buildProofOnlyEffectCorrespondence({
    completed: result.completed, expected, caCuts, httpSysBindings,
  });
  for (const effect of EFFECTS) {
    const entry = effectCorrespondence[effect];
    if (!entry || entry.refused !== undefined || entry.coveredBy.length === 0) {
      throw new Error(`Proof-only effect ${effect} is not proven${entry?.refused ? `: ${entry.refused}` : ""}`);
    }
  }
  const { completed: _completed, state: _state, armedReceipt: _armedReceipt, coverage: _coverage, ...publicResult } = result;
  return Object.freeze({ ...publicResult, effectCorrespondence,
    ...(resumeResult && { resume: resumeResult }) });
}

function passReopenedHttpSysBindings({ result, expected, caCuts, armedReceipt, coverage, publicKey, readbacks, resumeResult }) {
  const httpSysBindings = readReopenedHttpSysBindings({ armedReceipt, coverage, publicKey, readbacks });
  return closeProofOnly(result, { expected, caCuts, httpSysBindings, resumeResult });
}

// Entry for the protected runner. The caller owns the installed service,
// obtains admission for its signed proof-capable package and the collector,
// and wraps the callback in the reviewed observation and ACK-loss adapter.
// The callback receives the signed armed observation and a function that
// waits for independent retained replay and drainage evidence for the job.
//
// resume, when present, selects an executable scenario proof that the
// current proof-only replay reused the original acceptance or pending
// identities without a second CA submission. The scenarios are independent;
// the caller passes exactly one.
async function qualifyAdcsStoreProofOnly({ fixture, owned, missingIdentity, campaign,
  withProtectedReplay, controlledCa, resume, caCoverage }) {
  assert.equal(caCoverage, undefined, "Handwritten CA coverage is not a submission or retrieval probe");
  for (const scenario of [owned, missingIdentity]) {
    for (const field of ["enrollmentId", "originalJobId", "originalClaimId", "agentId"]) assert.match(scenario[field], UUID);
    assert.ok(Number.isSafeInteger(scenario.originalAttempt) && scenario.originalAttempt > 0);
  }
  assert.match(fixture.workspaceId, UUID);
  for (const field of ["enrollmentId", "originalJobId", "originalClaimId"]) assert.notEqual(owned[field], missingIdentity[field]);
  assert.equal(typeof withProtectedReplay, "function", "Protected installed-agent observation and ACK-loss adapter required");
  assert.match(campaign.candidateArchiveSha256, SHA256);
  const collector = verifyCalibrationCollectorSubmission({ ...campaign.submission, prepared: campaign.prepared, publicKey: campaign.collectorPublicKey });
  const calibration = verifyCollectorCalibration({ envelope: campaign.calibration, submission: campaign.submission, collector,
    collectorPublicKey: campaign.collectorPublicKey, nativePublicKey: campaign.nativePublicKey,
    workflowCommit: campaign.workflowCommit, expiresAt: campaign.prepared.expiresAt });

  const read = scenario => readProofState(fixture.pool, fixture.workspaceId, scenario);
  const before = await read(owned);
  verifyReapedOriginal(before, owned);
  const expected = verifyOriginalReceipt(before, owned);
  const unresolved = await read(missingIdentity);
  verifyReapedOriginal(unresolved, missingIdentity);
  assert.ok(unresolved.receipts.every(receipt => receipt.committed_seen_at === null), "Negative cohort has an admissible identity witness");
  let caCampaign, caExpected;
  if (controlledCa !== undefined) {
    caCampaign = readControlledProofCaManifest(controlledCa, {
      campaign, calibration, workspaceId: fixture.workspaceId, owned, missingIdentity,
    });
    assert.ok(isAbsolute(controlledCa.configDir), "An original enrollment journal directory is required");
    caExpected = verifyControlledProofCaIdentity(readEnrollmentJournal(controlledCa.configDir, owned.enrollmentId),
      before.original, expected, caCampaign.subject);
  }
  assert.match(campaign.prepared.memberVmId, UUID);
  assert.match(campaign.installedMediaReceiptSha256, SHA256);
  const binding = Object.freeze({ workspaceId: fixture.workspaceId, expectedIdentity: expected, calibrationSha256: calibration.sha256,
    memberVmId: campaign.prepared.memberVmId, installedMediaReceiptSha256: campaign.installedMediaReceiptSha256,
    collectorSha256: collector.binarySha256, candidateArchiveSha256: campaign.candidateArchiveSha256,
    ...(caCampaign && { controlledCaManifestSha256: caCampaign.manifestSha256 }),
    challenge: randomBytes(16).toString("hex") });

  async function performProofOnly({ signal } = {}) {
    let entered = false, result;
    signal?.throwIfAborted();
    await withProtectedReplay(binding, async input => {
      const { readyEnvelope, resultGateway, readOnlyPool, waitForSignedReplay, verifyOriginalService,
        signal: nativeSignal } = input;
      assert.equal(entered, false, "The protected adapter attempted to replay the campaign entry point");
      entered = true;
      assert.equal(typeof resultGateway?.selectPostCommitJob, "function", "Owned proof claim gateway is required before dispatch");
      assert.ok(readOnlyPool !== fixture.pool && typeof readOnlyPool?.query === "function",
        "Independent proof replay readback is required before dispatch");
      assert.equal(typeof waitForSignedReplay, "function", "Signed proof replay readback is required before dispatch");
      assert.ok(nativeSignal instanceof AbortSignal, "Original proof observation lifetime is required");
      const live = signal ? AbortSignal.any([signal, nativeSignal]) : nativeSignal;
      const ready = readObservation(readyEnvelope, campaign.nativePublicKey, "armed", binding);
      assert.equal(ready.principalSid, "S-1-5-18");
      assert.equal(ready.installedFilesMatchArchive, true);
      assert.equal(ready.protectedInstallation, true);
      assert.equal(ready.proofOnlyCapability, true);
      const host = checkpointHost(ready.host);
      const worker = checkpointHost(ready.worker);
      assert.notEqual(host.pid, worker.pid, "The original Windows host and worker must be distinct");
      verifyOriginalService?.(ready);
      assert.ok(calibration.reviewed <= time(ready.armedAt) && time(ready.armedAt) <= Date.now() &&
        Date.now() < time(calibration.expiresAt), "A fresh observation must be armed before invoking the proof API");
      const { rows } = await readOnlyPool.query({ text: "SHOW transaction_read_only", query_timeout: 5_000 });
      assert.deepEqual(rows, [{ transaction_read_only: "on" }], "The proof replay reader is not read-only");
      live.throwIfAborted();
      const queued = await requestProof(fixture, owned, live);
      assert.equal(queued.status, 201);
      assert.equal(queued.body.state, "queued");
      assert.equal(queued.body.job.operation, OPERATION);
      assert.equal(queued.body.job.assignedAgentId, owned.agentId);
      const proofJobId = queued.body.job.id;
      assert.match(proofJobId, UUID);
      assert.notEqual(proofJobId, owned.originalJobId);
      resultGateway.selectPostCommitJob(proofJobId, async job => {
        live.throwIfAborted();
        await verifyCommittedProofClaim(readOnlyPool, binding, job);
        live.throwIfAborted();
      });
      live.throwIfAborted();
      const joined = await requestProof(fixture, owned, live);
      assert.equal(joined.status, 200);
      assert.ok(["queued", "completed"].includes(joined.body.state));
      assert.equal(joined.body.job.id, proofJobId);
      const replay = await verifyProtectedProofReplay({ resultGateway, readOnlyPool, binding, proofJobId,
        expiresAt: calibration.expiresAt, signal: live });
      const signedReplay = await waitForSignedReplay(proofJobId, replay);
      const { envelope: completedEnvelope, readbackSha256, httpSysReadbacks } = signedReplay;
      const signedCoverage = input.coverage ?? signedReplay.coverage;
      const completed = readObservation(completedEnvelope, campaign.nativePublicKey, "complete", binding);
      assert.deepEqual(checkpointHost(completed.host), host, "Native replay changed the original SCM host identity");
      assert.deepEqual(checkpointHost(completed.worker), worker, "Native replay changed the original worker identity");
      assert.deepEqual(completed.readbackSha256, readbackSha256, "Native proof-only source bytes differ from the signed readbacks");
      if (completed.transport) {
        assert.equal(completed.wire?.claimId, replay.claimId, "Native replay identifies another committed claim");
        assert.equal(completed.transport?.committed?.attemptIdentitySha256, replay.attemptSha256,
          "Native replay identifies another committed attempt");
      }
      live.throwIfAborted();
      const terminal = await requestProof(fixture, owned, live);
      assert.equal(terminal.status, 200);
      assert.equal(terminal.body.state, "completed");
      assert.equal(terminal.body.job.id, proofJobId);
      const promoted = await read(owned);
      if (completed.transport) {
        verifyReplayObservation({ ready, completed, proofJobId, state: promoted, expected, leaseExpiresAt: calibration.expiresAt });
      } else {
        verifyWitnessMeasuredProof({ completed, proofJobId, state: promoted, expected });
      }

      // This endpoint also requires open admission, even when it creates no job.
      verifyReapedOriginal(await read(missingIdentity), missingIdentity);
      const missing = await requestProof(fixture, missingIdentity, live);
      assert.equal(missing.status, 200);
      assert.deepEqual(missing.body, { state: "expected_identity_unavailable", created: false });
      const after = await read(missingIdentity);
      verifyReapedOriginal(after, missingIdentity);
      assert.equal(after.original.reconciliation_reason, "expected_identity_unavailable");
      assert.equal(after.original.fingerprint_sha256, unresolved.original.fingerprint_sha256);
      assert.equal(after.original.certificate_status, unresolved.original.certificate_status);
      live.throwIfAborted();
      result = { proofJobId, receiptId: expected.receiptId, observationRunId: completed.observationRunId,
        observationSha256: hash(Buffer.from(completedEnvelope.receiptBase64, "base64")),
        unavailableEnrollmentId: missingIdentity.enrollmentId,
        completed, state: promoted, armedReceipt: readyEnvelope, coverage: signedCoverage, httpSysReadbacks };
    });
    assert.ok(result, "The protected adapter did not execute the qualification");

    return result;
  }

  function finishProofOnly(result, caCuts) {
    const resumeResult = resume === undefined ? undefined : verifyResume(result, resume, caCuts);
    if (result.armedReceipt && result.coverage) {
      return passReopenedHttpSysBindings({
        result, expected, caCuts, resumeResult,
        armedReceipt: result.armedReceipt, coverage: result.coverage, publicKey: campaign.nativePublicKey,
        readbacks: result.httpSysReadbacks,
      });
    }
    return closeProofOnly(result, { expected, caCuts, resumeResult });
  }

  function verifyResume(result, config, caCuts) {
    assert.ok(config && typeof config === "object", "Resume scenario descriptor required");
    const common = { completed: result.completed, state: result.state, expected, caCuts };
    if (config.kind === "after-acceptance") {
      return verifyProofOnlyResumeAfterAcceptance({ ...common, priorIssuance: config.priorIssuance });
    }
    if (config.kind === "after-pending") {
      return verifyProofOnlyResumeAfterPending({ ...common, pending: config.pending });
    }
    throw new Error("Unsupported proof-only resume scenario");
  }

  if (!caCampaign) {
    const result = await performProofOnly();
    return finishProofOnly(result);
  }
  if (controlledCa.originalCaExport !== undefined) {
    assert.equal(controlledCa.evidenceDirectory, undefined, "Original CA recovery exports require their approved private retention");
    assert.ok(Number.isInteger(caExpected.requestId), "The original proof-only CA RequestId must be authenticated before replay");
    const proof = openRetainedStoreCaRecoveryProof({ ...controlledCa.originalCaExport,
      scenario: "proof-only", campaign: caCampaign, expected: caExpected,
      nativeRetention: controlledCa.nativeRetention, signal: controlledCa.signal });
    await proof.capture("before");
    const startedUnixMs = Date.now();
    const result = await performProofOnly({ signal: controlledCa.signal });
    const completedUnixMs = Date.now();
    await proof.capture("after");
    let caCuts;
    const ca = proof.complete({ startedUnixMs, completedUnixMs }, {
      readCapturedCuts(cuts) { caCuts = cuts; },
    });
    return { ...finishProofOnly(result, caCuts), ca };
  }
  const observed = await observeStoreControlledCaAction({
    campaign: caCampaign, scenario: "proof-only", evidenceDirectory: controlledCa.evidenceDirectory,
    nativeRetention: controlledCa.nativeRetention, signal: controlledCa.signal,
    ...(typeof controlledCa.execFileImpl === "function" && { execFileImpl: controlledCa.execFileImpl }),
    async perform(options) {
      return { result: await performProofOnly(options), expected: caExpected };
    },
  });
  return { ...finishProofOnly(observed.result, observed.capturedCuts), ca: observed.ca };
}

module.exports = {
  openProtectedProofReplay, verifyProtectedProofReplay, verifyCommittedProofClaim, loseCommittedProofAcknowledgement,
  qualifyAdcsStoreProofOnly, verifyOriginalReceipt, verifyReplayObservation,
  readControlledProofCaManifest, verifyControlledProofCaIdentity,
  buildProofOnlyEffectCorrespondence, passReopenedHttpSysBindings,
  verifyProofOnlyResumeAfterAcceptance, verifyProofOnlyResumeAfterPending,
};
