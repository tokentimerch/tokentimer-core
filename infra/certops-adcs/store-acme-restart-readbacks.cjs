"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { observeAcmeCampaignTermination } = require("./store-acme-termination-contract.cjs");
const { checkAcmeCapturedCounts, readAdmittedLifetimes } =
  require("../../tests/e2e/helpers/certops-acme-store-capture-join");
const { validateCounter } = require("../../tests/e2e/helpers/certops-acme-store-native-qualification");
const { validateNativeCngEvidence } = require("../../tests/e2e/helpers/certops-adcs-store-native-cng");
const { storeCalibrationDatabaseSha256 } = require("./store-calibration-issuance-check.cjs");

const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");

// Use an independent, read-only Postgres pool on the original controller.
function openAcmeIssuedCommitReader(pool, databaseSha256) {
  assert.equal(typeof pool?.query, "function");
  assert.match(databaseSha256, HASH);
  return async ({ evidenceSha256: _wireDigest, ...identity }, signal) => {
    const { workspaceId, agentRowId, jobId, claimId, enrollmentId, receiptId, requestSha256, containerName,
      clientEvidenceId, fingerprintSha256 } = identity;
    for (const value of [workspaceId, agentRowId, jobId, claimId, enrollmentId, receiptId]) assert.match(value, UUID);
    for (const value of [requestSha256, clientEvidenceId, fingerprintSha256, _wireDigest]) assert.match(value, HASH);
    assert.match(containerName, /^tokentimer-enr-[a-f0-9-]{36}$/);
    const metadata = { step: "acme-store-receipt", state: "issued", enrollmentId, receiptId,
      requestSha256, containerName, fingerprintSha256, evidenceId: clientEvidenceId };
    const { rows } = await beforeAbort(signal, () => pool.query({ text: `
      SELECT current_setting('transaction_read_only')::boolean AS read_only,
        current_database() AS backend_database, inet_server_addr()::text AS backend_address,
        inet_server_port() AS backend_port,
        (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started
        FROM certops_acme_store_enrollments e
        JOIN certops_acme_store_receipts r ON (r.workspace_id, r.enrollment_id) = (e.workspace_id, e.id)
        JOIN certificate_evidence ev ON (ev.workspace_id, ev.job_id) = (e.workspace_id, e.current_job_id)
       WHERE e.workspace_id = $1 AND e.agent_id = $2 AND e.original_job_id = $3 AND e.current_job_id = $3
         AND ev.claim_id = $4 AND e.id = $5 AND r.receipt_id = $6 AND e.request_sha256 = $7
         AND e.container_name = $8 AND ev.client_evidence_id = $9 AND e.fingerprint_sha256 = $10
         AND ev.created_by_agent_id = e.agent_id AND ev.evidence_type = 'validation.passed'
         AND e.state = 'issued' AND r.resulting_state = 'issued' AND ev.metadata @> $11::jsonb
       LIMIT 2`, values: [workspaceId, agentRowId, jobId, claimId, enrollmentId, receiptId,
      requestSha256, containerName, clientEvidenceId, fingerprintSha256, JSON.stringify(metadata)], query_timeout: 5000 }));
    assert.equal(rows.length, 1, "One independently committed ACME issued receipt is required");
    assert.equal(rows[0].read_only, true, "ACME commit readback must be read-only");
    assert.equal(storeCalibrationDatabaseSha256(rows[0]), databaseSha256, "Original ACME PostgreSQL backend changed");
    signal.throwIfAborted();
    return { ...identity, state: "issued", commitObservedAtUnixMs: Date.now() };
  };
}

function checkAcmeRestartedCheckpoint({ phase, original, drained, selected, ca, held, controller, acmeBinding }) {
  const { expectedJobId, expectedRequestSha256, journal: initial } = original;
  const { journal, store } = held;
  assert.equal(journal.jobId, expectedJobId);
  assert.equal(journal.requestSha256, expectedRequestSha256);
  assert.match(initial.csrSpkiSha256, HASH);
  assert.equal(journal.csrSpkiSha256, initial.csrSpkiSha256);
  assert.match(initial.containerName, /^tokentimer-enr-[a-f0-9-]{36}$/);
  assert.equal(journal.containerName, initial.containerName);
  assert.equal(store.fingerprintSha256, ca.fingerprintSha256);
  const installed = phase === "after-save-upload-lost";
  assert.equal(journal.state, installed ? "installed" : "submitting");
  assert.equal(store.status, installed ? "complete" : "absent");
  if (installed) {
    const leaf = new X509Certificate(journal.certificatePem);
    assert.equal(sha(leaf.raw), ca.fingerprintSha256);
    assert.equal(sha(leaf.publicKey.export({ type: "spki", format: "der" })), initial.csrSpkiSha256);
  } else assert.equal(journal.certificatePem, undefined);
  assert.deepEqual(controller, { memberVmId: acmeBinding.memberVmId, captureId: drained.captureId,
    originalJobId: expectedJobId, jobId: selected.jobId, claimId: selected.claimId, enrollmentId: selected.enrollmentId,
    requestSha256: expectedRequestSha256, containerName: initial.containerName, state: installed ? "installed" : "uncertain",
    provisioningRegistrations: 1, promotions: installed ? 1 : 0, fingerprintSha256: installed ? ca.fingerprintSha256 : null,
    serviceVerified: false }, "Independent controller recovery readback differs");
}

function verifyAcmeRestartRoles(recovery, signal, needsIndependentClaim = false, nativeHeldCheckpoint) {
  assert.ok(recovery?.capture?.signal instanceof AbortSignal && recovery.capture.signal !== signal,
    "A continuous independent native ACME capture is required");
  assert.equal(typeof recovery.capture.read, "function");
  assert.equal(typeof (nativeHeldCheckpoint ?? recovery.readHeldCheckpoint), "function", "Missing protected ACME recovery role: readHeldCheckpoint");
  for (const key of ["selectContinuation", "readController", ...(!nativeHeldCheckpoint ? ["quiesceAndReadFinalCapture"] : []),
    ...(needsIndependentClaim ? ["readContinuationClaim"] : [])])
    assert.equal(typeof recovery[key], "function", "Missing protected ACME recovery role: " + key);
  return AbortSignal.any([signal, recovery.capture.signal]);
}

function checkAcmeRestartQuiescence(drained, fresh, host) {
  for (const field of ["captureId", "archiveSha256", "memberVmId", "expiresUnixMs"]) assert.equal(fresh[field], drained[field]);
  for (const field of ["sessionGuid", "receiptId", "etwSha256", "processDrainSha256"]) {
    assert.match(fresh[field], field === "sessionGuid" ? UUID : HASH);
    assert.notEqual(fresh[field], drained[field], "Restart cannot reuse original process drainage");
  }
  assert.ok(BigInt("0x" + drained.latestExitFileTime) < BigInt("0x" + host.createdFileTime) &&
    BigInt("0x" + host.createdFileTime) < BigInt("0x" + fresh.interruptionFileTime) &&
    BigInt("0x" + fresh.interruptionFileTime) <= BigInt("0x" + fresh.latestExitFileTime),
  "Restart drainage must follow the original cut and new SCM lifetime");
}

async function selectAcmeContinuation(signal, action) {
  let submitted = false;
  try {
    return await beforeAbort(signal, () => {
      submitted = true;
      return action();
    });
  } catch (failure) {
    if (!submitted || !signal.aborted || failure?.code === "ACME_CONTINUATION_OUTCOME_UNKNOWN") throw failure;
    const unknown = new Error("ACME continuation outcome is unconfirmed after withdrawal", { cause: failure });
    unknown.code = "ACME_CONTINUATION_OUTCOME_UNKNOWN";
    throw unknown;
  }
}

async function readAcmeRestart({ recovery, signal, readInstalled, scm, service, binding, acmeBinding, observer,
  results, phase, original, originalInstalled, drained, before, atFault,
  readHeldCheckpoint = recovery.readHeldCheckpoint, restartWitness, readers, handles, compensation,
  terminationKind, reader, terminationWitness }) {
  const context = Object.freeze({ binding, service, signal });
  // Resume observes the same SCM actor the campaign already holds. A stopped
  // snapshot is read here; it is not accepted from the caller as a timestamp.
  await observeAcmeCampaignTermination({
    scope: "acme-restart", lease: signal, readers, handles, scm, compensation, readContext: context,
    terminationKind, reader, terminationWitness,
  });
  const read = action => beforeAbort(signal, action);
  validateCounter(before, atFault, atFault);
  assert.equal(atFault.captureId, drained.captureId);
  assert.equal(validateNativeCngEvidence(atFault, validateNativeCngEvidence(before)).candidateSha256, acmeBinding.archiveSha256);
  const stopped = await read(() => scm.readService(context));
  assert.deepEqual(stopped, { ...service, state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null });
  const selection = await selectAcmeContinuation(signal, () => recovery.selectContinuation({ ...context, drainage: drained,
    originalJobId: original.expectedJobId, requestSha256: original.expectedRequestSha256,
    readers, handles, scm, compensation, scmContext: context }));
  assert.match(selection?.jobId, UUID);
  assert.notEqual(selection.jobId, original.expectedJobId, "Recovery must use a fresh continuation");
  if (results) {
    await read(() => results.expectContinuation({ jobId: selection.jobId }));
    await read(() => results.restoreDelivery());
  }
  let recovered, host, selected, controller;
  async function startOriginalService(attempt) {
    await beforeAbort(attempt, () => scm.enableAndStart({ ...context, signal: attempt }));
    recovered = await beforeAbort(attempt, readInstalled);
    ({ host } = readAdmittedLifetimes(recovered, acmeBinding));
    assert.ok(BigInt("0x" + host.createdFileTime) > BigInt("0x" + drained.latestExitFileTime),
      "Recovery must use a new service lifetime after original drainage");
    const running = await beforeAbort(attempt, () => scm.readService({ ...context, signal: attempt }));
    assert.deepEqual(running, { ...service, state: "Running", startType: "Manual", pid: host.pid, createdFileTime: host.createdFileTime });
    return recovered;
  }
  async function readRefusal(attempt) {
    const runtime = { ...context, signal: attempt };
    const held = await beforeAbort(attempt, () => readHeldCheckpoint({ ...runtime, selection, recovered }));
    selected = results ? await beforeAbort(attempt, () => results.readContinuationClaim()) :
      await beforeAbort(attempt, () => recovery.readContinuationClaim({ ...runtime, selection }));
    assert.equal(selected?.jobId, selection.jobId);
    assert.equal(selected.originalJobId, original.expectedJobId);
    assert.equal(selected.requestSha256, original.expectedRequestSha256);
    assert.equal(selected.containerName, original.journal.containerName);
    assert.match(selected.claimId, UUID);
    assert.match(selected.enrollmentId, UUID);
    if (original.originalClaim) {
      assert.notEqual(selected.claimId, original.originalClaim.claimId);
      assert.equal(selected.enrollmentId, original.originalClaim.enrollmentId);
    }
    const ca = await observer.checkAfterRestart(attempt);
    controller = await beforeAbort(attempt, () => recovery.readController({ ...runtime, selected, drainage: drained }));
    checkAcmeRestartedCheckpoint({ phase, original, drained, selected, ca, held, controller, acmeBinding });
  }
  let quiescence, after;
  if (restartWitness) {
    quiescence = await restartWitness.run({ startOriginalService, readRefusal });
    checkAcmeRestartQuiescence(drained, quiescence, host);
    after = await read(() => recovery.capture.read(signal));
  } else {
    await startOriginalService(signal);
    await readRefusal(signal);
    after = await read(() => recovery.quiesceAndReadFinalCapture({ ...context, recovered }));
  }
  assert.deepEqual(await read(() => scm.readService(context)), stopped, "Restarted service is not quiescent");
  checkAcmeCapturedCounts({ acmeBinding, original: originalInstalled, recovered, before, atFault, after, drained });
  assert.equal(after.accepts - atFault.accepts, phase === "after-save-upload-lost" ? 1 : 0);
  await observer.checkAfterRestart(signal);
  signal.throwIfAborted();
  return { jobId: selected.jobId, claimId: selected.claimId, state: controller.state, captureId: drained.captureId, ...(quiescence && { quiescence }) };
}

module.exports = { openAcmeIssuedCommitReader, checkAcmeRestartedCheckpoint, checkAcmeRestartQuiescence, verifyAcmeRestartRoles, readAcmeRestart };
