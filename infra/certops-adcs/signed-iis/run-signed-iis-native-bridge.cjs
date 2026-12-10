"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, randomBytes } = require("node:crypto");
const { EventEmitter, once } = require("node:events");
const path = require("node:path");
const {
  beginSignedIisRecoveryReadback, bindInstalledReadbackToIntake, expectedObservedIisInstallation,
  measureAdmittedIisMedia, validateReadbackEndpoints, MEMBER_CHECK, PWSH_SHA256,
} = require("../../../scripts/signed-iis-installed-lifetime.cjs");
const { measureRegularFile } = require("../../../scripts/certops-adcs-store-media-preflight");
const { beforeAbort, prepareStoreCollectorCheckpointRelay, readStoreCollectorFrames, runStoreCollectorCheckpointRelay, writeFrame } =
  require("../store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("../store-native-proof-review.cjs");
const { openSignedIisCaBridge } = require("./signed-iis-ca-bridge.cjs");

const SHA = /^[a-f0-9]{64}$/;
const SOURCES = ["ca", "cng", "etw", "security"];
const VERSION = "0.21.0-rc.2";
const MEDIA_SOURCE = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = pem => hash(readReviewKey(pem).export({ type: "spki", format: "der" }));
const id = () => randomBytes(16).toString("hex");
const windowsEnv = () => ({ SystemRoot: process.env.SystemRoot, WINDIR: process.env.SystemRoot,
  TEMP: process.env.TEMP, TMP: process.env.TMP });

function buildSignedIisCollectorSelection({ admitted, intake, observerCollector, mediaStage, binding, readers, reviewerPublicKey }) {
  const stem = `tokentimer-agent-${intake.version}-windows-amd64`;
  const item = suffix => path.win32.join(mediaStage, stem + suffix);
  assert.equal(intake.version, VERSION, "The original signed IIS collector requires its reviewed package");
  assert.equal(observerCollector.mediaSourceCommit, MEDIA_SOURCE);
  assert.equal(admitted.packageSha256, binding.archiveSha256);
  assert.equal(admitted.observerCollectorPeSha256, binding.collectorSha256);
  return {
    archive: item(".tgz"), archiveSha256: binding.archiveSha256, cms: item(".inventory.json.p7"), sbom: item(".cdx.json"),
    sourceCommit: observerCollector.mediaSourceCommit, version: intake.version,
    publisherPin: observerCollector.publisherLeafSha256,
    runtimePublisherPin: "0291c110bfd8fd8a2d048ca5cb39490fd718714b9cbfa3e1ff8b9cfb2d8521bc",
    installerSha256: "acd4badb9e0a2eb056ddf4ad1bf85e6b8341eb8b03dbdaa749e97cee5f68df93",
    preparedOrigin: "https://10.64.0.6", observationRunId: binding.observationRunId,
    collector: { binding, publisherLeafSha256: observerCollector.publisherLeafSha256,
      sourceBaselines: Object.fromEntries(SOURCES.map(source => [source, readers[source].baselineSha256])),
      reviewerPublicKey, reviewerSpkiSha256: spki(reviewerPublicKey) },
  };
}

const GUARD = `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false, $true)
. $env:TT_IIS_FILE_GUARD
${MEMBER_CHECK}
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    $selection = [Console]::ReadLine() | ConvertFrom-Json -AsHashtable -DateKind String
    Assert-OriginalMember $selection.member
    if ($selection.files.Count -ne 4) { throw 'Exact original IIS collector inputs required' }
    foreach ($file in $selection.files) { $held.Add((Open-VerifiedStoreCalibrationFile $file.path $file.sha256 $file.limit)) }
    Confirm-StoreCalibrationAmd64Program $held[0].Stream
    Confirm-StoreCalibrationPublisher $selection.files[0].path $selection.publisher
    [Console]::WriteLine('{"scope":"signed-iis-collector-files-held-v1"}')
    [Console]::Out.Flush()
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected IIS collector guard request' }
} finally {
    for ($i = $held.Count - 1; $i -ge 0; $i--) { $held[$i].Dispose() }
}
`;

async function holdCollectorMedia({ member, pwsh, files, publisher, signal }) {
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(GUARD, "utf16le").toString("base64")], {
    windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env: { ...windowsEnv(),
      TT_IIS_FILE_GUARD: path.join(__dirname, "../store-calibration-file-guard.ps1") },
  });
  const done = once(child, "close");
  void done.catch(() => {});
  const fault = new AbortController();
  const fail = () => fault.abort(new Error("Original IIS collector file custody ended"));
  for (const peer of [child, child.stdin, child.stdout, child.stderr]) peer.on("error", fail);
  child.stderr.on("data", fail);
  void done.then(fail, fail);
  const live = AbortSignal.any([signal, fault.signal]);
  const frames = readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  async function release() {
    child.stdin.end();
    try {
      const active = AbortSignal.timeout(5000);
      assert.equal((await beforeAbort(active, () => frames.next())).done, true);
      assert.deepEqual(await beforeAbort(active, () => done), [0, null]);
    } finally {
      if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
      await beforeAbort(AbortSignal.timeout(5000), () => done);
    }
  }
  try {
    const active = AbortSignal.any([live, AbortSignal.timeout(30000)]);
    await beforeAbort(active, () => writeFrame(child.stdin, Buffer.from(JSON.stringify({ member, files, publisher }))));
    assert.deepEqual(await beforeAbort(active, () => frames.next()), { done: false, value: { scope: "signed-iis-collector-files-held-v1" } });
    return { signal: live, release };
  } catch (error) {
    await release().catch(() => {});
    throw error;
  }
}

function createCaRelayReader(ca, { publicKey, signCut }) {
  ca.assertCutKey(publicKey);
  assert.equal(typeof signCut, "function");
  let pending;
  return Object.freeze({
    key: publicKey, lifetimeId: ca.ready.lifetimeId, baselineSha256: ca.ready.baselineSha256, signal: ca.signal,
    async read(request, { signal }) {
      assert.equal(pending, undefined, "Original IIS CA cut is still pending");
      const bytes = await ca.read(request.challenge, signal);
      const evidenceSha256 = hash(bytes);
      const receipt = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256, lostRecords: 0 }));
      const signature = await beforeAbort(signal, () => signCut(Buffer.from(receipt), { signal }));
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
      pending = { request, evidenceSha256 };
      return { bytes, review: { receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") } };
    },
    verifyEvidence(bytes, request, { signal }) {
      signal.throwIfAborted();
      assert.deepEqual(request, pending?.request);
      assert.equal(hash(bytes), pending.evidenceSha256);
      pending = undefined;
      return true;
    },
  });
}

function launchSignedIisCollector({ executable, selection, relayOptions, ca }) {
  const { relay, frame } = prepareStoreCollectorCheckpointRelay({ selection, relayOptions });
  relay.signal.throwIfAborted();
  const child = spawn(executable, [], { env: windowsEnv(), windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const exited = once(child, "close");
  void exited.catch(() => {});
  const ready = Promise.withResolvers();
  void ready.promise.catch(() => {});
  const updates = new EventEmitter();
  let firstCheckpoint, latest, count = 0;
  const fail = () => relay.close(new Error("Original IIS collector ended"));
  for (const peer of [child, child.stdin, child.stdout, child.stderr]) peer.on("error", fail);
  child.stderr.on("data", fail);
  void exited.then(fail, fail);
  const work = (async () => {
    try {
      await beforeAbort(relay.signal, () => writeFrame(child.stdin, frame));
      await runStoreCollectorCheckpointRelay({ input: child.stdin, output: child.stdout, relay,
        onListening: () => ready.resolve(),
        onRelayed(host, first) {
          latest = Object.freeze({ host, cut: ca.last, count: ++count,
            ...(first && { signedCheckpointSha256: hash(Buffer.from(first.reply.receipt, "base64")) }) });
          firstCheckpoint ??= latest;
          updates.emit("checkpoint");
        },
      });
    } catch (error) {
      relay.close(error);
      ready.reject(error);
      throw error;
    }
  })();
  void work.catch(() => {});
  const cancel = () => { if (child.pid && child.exitCode === null && child.signalCode === null) child.kill(); };
  relay.signal.addEventListener("abort", cancel, { once: true });
  return {
    signal: relay.signal, ready: ready.promise, get count() { return count; },
    async checkpointAfter(previous) {
      const timeout = AbortSignal.timeout(5000);
      const active = AbortSignal.any([relay.signal, timeout]);
      while (count <= previous) await once(updates, "checkpoint", { signal: active });
      active.throwIfAborted();
      return previous === 0 ? firstCheckpoint : latest;
    },
    async close() {
      relay.close();
      cancel();
      await beforeAbort(AbortSignal.timeout(5000), () => exited);
      await beforeAbort(AbortSignal.timeout(5000), () => work.catch(() => {}));
    },
  };
}

function assertSnapshotCollector(snapshot, checkpoint) {
  assert.deepEqual(checkpoint.host, { pid: snapshot.hostPid, createdFileTime: snapshot.hostFileTime },
    "Native IIS snapshot and admitted collector observed different SCM lifetimes");
  assert.ok(checkpoint.cut && checkpoint.cut.sequence > 0, "Missing original CA cut for IIS snapshot");
}

function verifyIisSnapshotContinuity({ before, after }, firstBefore, lastBefore, firstAfter, lastAfter) {
  for (const [snapshot, first, last] of [[before, firstBefore, lastBefore], [after, firstAfter, lastAfter]]) {
    assertSnapshotCollector(snapshot, first);
    assertSnapshotCollector(snapshot, last);
    assert.ok(first.cut.sequence < last.cut.sequence && BigInt(first.cut.throughRecordId) <= BigInt(last.cut.throughRecordId),
      "Original CA cuts do not bracket the IIS snapshot");
  }
  assert.ok(BigInt("0x" + after.hostFileTime) > BigInt("0x" + before.workerFileTime),
    "Owned IIS recovery did not start a fresh SCM lifetime");
  assert.ok(lastBefore.cut.sequence < firstAfter.cut.sequence &&
    BigInt(lastBefore.cut.throughRecordId) <= BigInt(firstAfter.cut.throughRecordId), "Original CA cursor did not span IIS recovery");
}

function verifyIisPhaseResources(native, retentionSpkiSha256, previousCustody) {
  assert.deepEqual(Object.keys(native.readers).sort(), ["cng", "etw", "security"]);
  assert.equal(typeof native.release, "function");
  assert.ok(native.custody && spki(native.custody.publicKey) === retentionSpkiSha256,
    "Original IIS phase custody signer differs");
  assert.ok(typeof native.custody.writeAndFlush === "function" && typeof native.custody.readBack === "function" &&
    native.custody.signal instanceof AbortSignal, "Live IIS phase custody required");
  native.custody.signal.throwIfAborted();
  if (previousCustody) assert.ok(native.custody !== previousCustody && native.custody.signal !== previousCustody.signal,
    "IIS recovery requires a fresh phase custody lifetime");
}

async function releaseIisPhase(running, native) {
  const failures = [];
  try { await running.close(); } catch (error) { failures.push(error); }
  try { await native.release(); } catch (error) { failures.push(error); }
  if (failures.length > 1) throw new AggregateError(failures, "IIS collector and phase cleanup failed");
  if (failures.length) throw failures[0];
}

const READBACK_SCOPE = "windows-iis-admitted-media-readback-v1";
const THUMB = /^[A-Fa-f0-9]{40}$/;

function servedBinding(snapshot, binding, tls) {
  assert.equal(snapshot.scope, READBACK_SCOPE);
  assert.ok(Number.isInteger(snapshot.hostPid) && snapshot.hostPid > 0 && Number.isInteger(snapshot.workerPid) && snapshot.workerPid > 0);
  assert.match(snapshot.packageSha256, SHA);
  assert.equal(binding.countAtPort, 1);
  assert.equal(binding.siteBindingCount, 1);
  assert.equal(binding.sslFlags, 1);
  assert.equal(binding.store, "My");
  assert.match(binding.selector, /^\*:\d+:\S+$/);
  assert.match(binding.iisThumbprint, THUMB);
  assert.equal(binding.iisThumbprint.toLowerCase(), binding.httpSysThumbprint.toLowerCase());
  assert.equal(tls.ownedIisContent, true);
  assert.match(tls.peerFingerprintSha256, SHA);
  assert.match(tls.applicationSha256, SHA);
  assert.equal(typeof tls.verifiedServername, "string");
  assert.ok(tls.verifiedServername.length > 0 && binding.selector.endsWith(":" + tls.verifiedServername));
}

// Qualified only when the required observations all hold. A missing or failed
// observation stays not-qualified; continuity alone is not a pass.
function iisNativeQualificationStatus(joined, cleanupVerified) {
  try {
    if (cleanupVerified !== true) return "not-qualified";
    assert.equal(joined?.scope, "signed-iis-recovery-snapshots-v1");
    const { before, after } = joined;
    servedBinding(before, before.binding, before.tls);
    servedBinding(after, after.binding, after.tls);
    assert.equal(before.packageSha256, after.packageSha256, "signed install");
    assert.equal(before.tls.applicationSha256, after.tls.applicationSha256, "application response");
    assert.equal(before.binding.selector, after.binding.selector, "consented SNI");
    assert.equal(before.tls.verifiedServername, after.tls.verifiedServername);
    assert.notEqual(before.binding.iisThumbprint.toLowerCase(), after.binding.iisThumbprint.toLowerCase(), "consented SNI");
    assert.notEqual(before.tls.peerFingerprintSha256, after.tls.peerFingerprintSha256, "served certificate");
    assert.deepEqual(after.control, before.control, "witness binding");
    servedBinding(before, before.control.binding, before.control.tls);
    assert.notEqual(before.control.binding.selector, before.binding.selector, "witness binding");
    assert.notEqual(before.control.tls.peerFingerprintSha256, before.tls.peerFingerprintSha256, "witness binding");
    return "qualified";
  } catch {
    return "not-qualified";
  }
}

// Only the approved owner performs installation, SCM and enrollment mutations.
// The collector has one SCM client per run; never restart on the same pipe/run ID.
async function runSignedIisNativeBridge({ memberRecords, plan, mediaStage, pwsh, signal, caRole, checkpoint, owned,
  approvalSpkiSha256 }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "x64");
  signal.throwIfAborted();
  ({ checkpoint, owned } = require("./signed-iis-acceptance-driver.cjs").connectSignedIisAcceptance({ checkpoint, owned }));
  for (const method of ["prepareBaseline", "startBaseline", "prepareRecovery", "recover", "cleanup"]) {
    assert.equal(typeof owned[method], "function", "Original owned IIS recovery driver required");
  }
  const snapshotPlan = structuredClone(plan);
  const now = Date.now();
  const { admitted, intake, observerCollector, approved, expiresAt, rootCaCertificateSha256 } =
    bindInstalledReadbackToIntake(memberRecords, now);
  assert.equal(intake.version, VERSION, "The original signed IIS collector requires its reviewed package");
  assert.equal(observerCollector.mediaSourceCommit, MEDIA_SOURCE);
  assert.match(mediaStage, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-[a-f0-9]{32}\\media$/);
  assert.match(pwsh, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-run-[a-f0-9]{32}\\pwsh\\pwsh\.exe$/);
  assert.equal(measureRegularFile(pwsh, 4 << 20).sha256, PWSH_SHA256);
  assert.equal(snapshotPlan.preparedOrigin, "https://10.64.0.6");
  expectedObservedIisInstallation(snapshotPlan);
  validateReadbackEndpoints(snapshotPlan.tls, snapshotPlan.controlTls, rootCaCertificateSha256);
  measureAdmittedIisMedia({ memberRecords, mediaStage, approved, admitted, intake });
  const origin = JSON.parse(memberRecords.originRecord.bytes);
  const executable = path.win32.join(path.win32.dirname(path.win32.dirname(pwsh)), "store-collector.exe");
  const item = (suffix, limit) => {
    const name = `tokentimer-agent-${intake.version}-windows-amd64${suffix}`;
    assert.match(intake.files[name], SHA);
    return { path: path.win32.join(mediaStage, name), sha256: intake.files[name], limit };
  };
  const lease = AbortSignal.any([signal, AbortSignal.timeout(expiresAt - now)]);
  const media = await holdCollectorMedia({ member: { vmIdSha256: admitted.memberVmIdSha256, resourceGroupId: intake.resourceGroupId,
    candidateSha: intake.prepareWorkflowCommit, expiresAt: admitted.expiresAt }, pwsh, publisher: observerCollector.publisherLeafSha256,
    files: [{ path: executable, sha256: admitted.observerCollectorPeSha256, limit: 8 << 20 },
      item(".tgz", 128 << 20), item(".inventory.json.p7", 8 << 20), item(".cdx.json", 16 << 20)], signal: lease });
  let ca, collector, previousCustody, ownerEntered = false, failure, result, observed;
  try {
    ca = await openSignedIisCaBridge({ ...caRole, memberRecords, pwsh, signal: media.signal, approvalSpkiSha256 });
    const live = ca.signal;
    assert.equal(spki(checkpoint.reviewerPublicKey), caRole.trust.collectorReviewerSpkiSha256);
    ca.assertCutKey(checkpoint.caCutSigner.publicKey);
    assert.equal(typeof checkpoint.caCutSigner.signCut, "function");
    assert.equal(typeof checkpoint.signCheckpoint, "function");
    assert.equal(typeof checkpoint.openPhaseReaders, "function");
    async function arm(observationRunId, phase) {
      live.throwIfAborted();
      const binding = { archiveSha256: admitted.packageSha256, collectorSha256: admitted.observerCollectorPeSha256,
        preparationSha256: origin.originReceiptSha256, observationRunId, captureId: id(), expiresUnixMs: expiresAt };
      const native = await checkpoint.openPhaseReaders({ phase, binding: Object.freeze(binding), signal: live });
      try {
        verifyIisPhaseResources(native, caRole.trust.retentionSpkiSha256, previousCustody);
        previousCustody = native.custody;
        const readers = { ...native.readers, ca: createCaRelayReader(ca, checkpoint.caCutSigner) };
        const selection = buildSignedIisCollectorSelection({ admitted, intake, observerCollector, mediaStage, binding, readers,
          reviewerPublicKey: checkpoint.reviewerPublicKey });
        const running = launchSignedIisCollector({ executable, selection, ca,
          relayOptions: { binding, readers, custody: native.custody, reviewerPublicKey: checkpoint.reviewerPublicKey,
            signCheckpoint: checkpoint.signCheckpoint, signal: live } });
        let closing;
        collector = Object.assign(running, { release() {
          return closing ??= releaseIisPhase(running, native);
        } });
        await beforeAbort(AbortSignal.any([running.signal, AbortSignal.timeout(45000)]), () => running.ready);
        return running;
      } catch (error) {
        if (!collector && typeof native?.release === "function") {
          try { await native.release(); }
          catch (cleanup) { throw new AggregateError([error, cleanup], "IIS phase startup and cleanup failed"); }
        }
        throw error;
      }
    }
    const baselineRun = id(), recoveredRun = id();
    live.throwIfAborted();
    ownerEntered = true;
    await owned.prepareBaseline({ observationRunId: baselineRun, signal: live });
    const baseline = await arm(baselineRun, "before");
    const original = await owned.startBaseline({ observationRunId: baselineRun, signal: baseline.signal });
    const firstBefore = await baseline.checkpointAfter(0);
    const snapshots = await beginSignedIisRecoveryReadback({ memberRecords, mediaStage, pwsh, leaseSignal: baseline.signal,
      plan: { ...snapshotPlan, observationRunId: baselineRun, original } });
    const lastBefore = await baseline.checkpointAfter(baseline.count);
    await baseline.checkpointAfter(lastBefore.count);
    assertSnapshotCollector(snapshots.before, firstBefore);
    assertSnapshotCollector(snapshots.before, lastBefore);
    baseline.signal.throwIfAborted();
    await owned.prepareRecovery({ before: structuredClone(snapshots.before), observationRunId: recoveredRun, signal: live });
    await collector.release();
    collector = undefined;
    const recovered = await arm(recoveredRun, "after");
    const state = await owned.recover({ before: structuredClone(snapshots.before), observationRunId: recoveredRun, signal: recovered.signal });
    const firstAfter = await recovered.checkpointAfter(0);
    const joined = await snapshots.readRecovered({ ...state, observationRunId: recoveredRun, leaseSignal: recovered.signal });
    const lastAfter = await recovered.checkpointAfter(recovered.count);
    await recovered.checkpointAfter(lastAfter.count);
    verifyIisSnapshotContinuity(joined, firstBefore, lastBefore, firstAfter, lastAfter);
    observed = joined;
    result = { ...joined, recovery: joined, scope: "signed-iis-protected-native-bridge-v1", qualificationStatus: "not-qualified",
      cleanupVerified: false,
      collector: { before: { observationRunId: baselineRun, first: firstBefore, last: lastBefore },
        after: { observationRunId: recoveredRun, first: firstAfter, last: lastAfter } },
      ca: { lifetimeId: ca.ready.lifetimeId, baselineSha256: ca.ready.baselineSha256 } };
  } catch (error) { failure = error; }
  const errors = failure ? [failure] : [];
  const cleanup = [ownerEntered && (() => owned.cleanup({ signal: AbortSignal.timeout(60000) })),
    collector && (() => collector.release()), ca && (() => ca.release()), () => media.release()];
  for (const release of cleanup.filter(Boolean)) {
    try { await release(); } catch (error) { errors.push(error); }
  }
  if (errors.length > 1) throw new AggregateError(errors, "Protected IIS bridge and/or cleanup failed");
  if (errors.length) throw errors[0];
  const qualificationStatus = iisNativeQualificationStatus(observed, true);
  return { ...result, cleanupVerified: true, qualificationStatus };
}

module.exports = { runSignedIisNativeBridge, buildSignedIisCollectorSelection, verifyIisSnapshotContinuity, verifyIisPhaseResources,
  releaseIisPhase, iisNativeQualificationStatus };
