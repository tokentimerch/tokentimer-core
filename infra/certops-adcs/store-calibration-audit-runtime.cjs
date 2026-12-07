"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, randomBytes } = require("node:crypto");
const { EventEmitter } = require("node:events");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");
const { openStoreCngObserverProcess, openStoreSecurityObserverProcess, StoreAuditRetentionError, StoreAuditStartupError } =
  require("./store-security-observer-process.cjs");
const { createStoreCngCutSource, createStoreCngCutReader, createStoreSecurityCutSource, createStoreSecurityCutReader } =
  require("./store-security-cut-reader.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const SECURITY_PROBE_PREFIX = "tokentimer-observation-";
const AUDIT_STARTUP_CATCHUP_MS = 180_000;

function openLimitedRole(source, roleRoot, mediaStage, roleSha256, expiresUnixMs, observerDeadlineUnixMs) {
  const parent = spawn("pwsh.exe", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "start-store-calibration-audit-role.ps1"),
    "-Source", source, "-RoleRoot", roleRoot, "-MediaStage", mediaStage, "-ExpectedNativeRoleSha256", roleSha256,
    "-ExpiresUnixMs", String(expiresUnixMs), "-ObserverDeadlineUnixMs", String(observerDeadlineUnixMs)],
  { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const started = Promise.withResolvers();
  const closed = Promise.withResolvers();
  const original = Object.assign(new EventEmitter(), { stdin: parent.stdin, stdout: new PassThrough(), stderr: parent.stderr,
    exitCode: null, signalCode: null, kill: () => parent.stdin.end() });
  let header = Buffer.alloc(0);
  let born = false;
  let attached = false;
  parent.once("error", error => {
    started.reject(error);
    if (attached) original.emit("error", error);
  });
  parent.stderr.on("data", () => {
    if (!born) started.reject(new Error("Original restricted audit role reported a launch failure"));
  });
  parent.stdout.on("data", data => {
    if (born) {
      if (!original.stdout.write(data)) parent.stdout.pause();
      return;
    }
    try {
      header = Buffer.concat([header, data]);
      const end = header.indexOf(10);
      if (end < 0) { assert.ok(header.length < 256); return; }
      assert.ok(end < 256);
      const identity = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(header.subarray(0, end)));
      assert.deepEqual(Object.keys(identity).sort(), ["createdFileTime", "pid"]);
      assert.ok(Number.isInteger(identity.pid) && identity.pid > 0);
      assert.match(identity.createdFileTime, /^[0-7][a-f0-9]{15}$/);
      original.pid = identity.pid;
      born = true;
      started.resolve(identity);
      if (header.length > end + 1 && !original.stdout.write(header.subarray(end + 1))) parent.stdout.pause();
      header = undefined;
    } catch (error) { started.reject(error); }
  });
  original.stdout.on("drain", () => parent.stdout.resume());
  parent.stdout.once("end", () => original.stdout.end());
  parent.once("exit", (code, signal) => {
    original.exitCode = code;
    original.signalCode = signal;
    if (!born) started.reject(new Error("Original restricted audit role exited before arming"));
    original.emit("exit", code, signal);
  });
  parent.once("close", (code, signal) => {
    original.emit("close", code, signal);
    closed.resolve({ code, signal });
  });
  // Releasing stdin also handles a startup failure in the role wrapper.
  for (const stream of [parent.stdin, parent.stdout, parent.stderr]) stream.on("error", error => {
    if (!born) started.reject(error);
  });
  return {
    async ready(signal) {
      const identity = await beforeAbort(signal, () => started.promise);
      assert.equal(original.exitCode, null);
      attached = true;
      return { original, identity: { ...identity, brokerPid: parent.pid } };
    },
    async release() {
      if (!parent.stdin.destroyed) parent.stdin.end();
      original.stdout.resume();
      const result = await beforeAbort(AbortSignal.timeout(12000), () => closed.promise);
      assert.equal(result.signal, null, "Original restricted audit role did not release");
      return result.code;
    },
  };
}

function formatSecurityProbe(nonce, systemRoot = process.env.SystemRoot) {
  assert.match(nonce, /^(?:[a-f0-9]{32}|[a-f0-9]{64})$/);
  const command = path.win32.join(systemRoot, "System32", "cmd.exe");
  const argv0 = '"' + command + '"';
  const fixedArgs = ["/d", "/q", "/c", "rem"];
  return { command, argv0, args: [...fixedArgs, SECURITY_PROBE_PREFIX + nonce],
    beforeNonce: [argv0, ...fixedArgs, SECURITY_PROBE_PREFIX].join(" ") };
}

// The fixed command only generates a 4688 marker. Its sole variable is the
// reader's bounded hexadecimal challenge, never an operator command.
async function emitSecurityProbe({ nonce }, { signal }) {
  const { command, argv0, args } = formatSecurityProbe(nonce);
  signal.throwIfAborted();
  const child = spawn(command, args, {
    argv0, windowsVerbatimArguments: true, windowsHide: true, stdio: "ignore",
  });
  const result = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  assert.deepEqual(await beforeAbort(signal, () => result), { code: 0, signal: null });
}

async function openStoreCalibrationAuditSource({ source, config, roleRoot, mediaStage, roleSha256, binding, program, probe,
  store, approvedStoreKeySha256, reviewerPublicKey, readerPublicKey, signCut, signal, trace, reportStep = () => {},
  captureEarlyStartupPeer = false }) {
  const isCng = source === "cng";
  assert.ok(isCng || source === "security");
  reportStep("role-launch");
  const { protectedBinding, baseline, roleSid } = config;
  const { lifetimeId, securityLogSha256: logIdentitySha256, securityBookmarkSha256: startingBookmarkSha256, nonce: startupNonce } =
    protectedBinding;
  const { command: probeImage, beforeNonce } = formatSecurityProbe(startupNonce);
  const startupProfile = { Nonce: startupNonce, ProbeImage: probeImage,
    ProbeCommandBeforeNonce: beforeNonce, ProbeCommandAfterNonce: "",
    CNGCheckpointProbes: isCng };
  const scope = { runId: binding.observationRunId, captureId: binding.captureId, candidateSha256: binding.archiveSha256 };
  const open = isCng ? openStoreCngObserverProcess : openStoreSecurityObserverProcess;
  const startSource = isCng ? createStoreCngCutSource : createStoreSecurityCutSource;
  const startReader = isCng ? createStoreCngCutReader : createStoreSecurityCutReader;
  // The native reader uses its own process deadline. Signed cuts keep the original binding.
  const observerDeadlineUnixMs = storeOperationDeadline(binding.expiresUnixMs);
  const launched = openLimitedRole(source, roleRoot, mediaStage, roleSha256, binding.expiresUnixMs, observerDeadlineUnixMs);
  let port, interrupted = false;
  try {
    const opening = AbortSignal.any([signal, AbortSignal.timeout(21000)]);
    const { original, identity } = await launched.ready(opening);
    reportStep("reader-ready");
    port = open({ child: original, protectedBinding, startupProfile, binding: { ...scope, calibrationSha256: config.calibrationSha256 },
      roleSid, baseline, certreqImage: program.certreqImage, leaseExpiryUtc: new Date(observerDeadlineUnixMs).toISOString(), leaseSignal: signal,
      store, approvedStoreKeySha256, trace, captureEarlyStartupPeer, emitProbe: emitSecurityProbe,
      ...(isCng && { emitCngProbe: probe.emitCngProbe }),
      async publishCalibration(observed, { signal }) {
        const endingSecurityCursor = { recordId: observed.throughRecordId, bookmarkSha256: observed.endingProbe.bookmarkSha256 };
        assert.equal(observed.originalStrictSubscription, true);
        assert.equal(observed.lossCount, 0);
        const bytes = wire({ source, binding, scope: "certops-adcs-store-audit-startup-v1", observed });
        const contentSha256 = hash(bytes);
        const retained = await store.writeAndFlush({ bytes, contentSha256, signal });
        const reopened = await store.readBack({ receiptId: retained.receiptId, nonce: randomBytes(32).toString("hex"), maxBytes: 16384, signal });
        assert.deepEqual(reopened.bytes, bytes);
        return { endingSecurityCursor, calibrationEvidenceSha256: contentSha256 };
      },
    });
    await port.arm(protectedBinding, { signal: opening });
    reportStep("cng-stimulus");
    await probe.emitStartup({ signal: opening });
    reportStep("marker-stimulus");
    await emitSecurityProbe({ nonce: startupNonce }, { signal: opening });
    reportStep("startup-evidence");
    const catchup = AbortSignal.any([signal, AbortSignal.timeout(AUDIT_STARTUP_CATCHUP_MS)]);
    const measured = await port.closeAndPublishWindow(protectedBinding, { signal: catchup });
    const options = { binding, lifetimeId, nativeBinding: { ...scope, calibrationSha256: config.calibrationSha256 },
      logIdentitySha256, startingBookmarkSha256, endingSecurityCursor: measured.endingSecurityCursor, readerPublicKey,
      startupNonce, signal: port.reader.signal };
    const originalSource = await startSource({ ...options, signal, reader: port.reader, signCut,
      verifyStartup: async () => measured });
    const reader = startReader({ ...options, reviewerPublicKey, store, post(route, body, request) {
      assert.ok(Object.hasOwn(originalSource.handlers, route));
      return originalSource.handlers[route](body, request);
    } });
    return Object.freeze({ reader, identity, bindFailureDiagnostic: port.bindFailureDiagnostic,
      ...(isCng && { armNamedCngCreation: port.reader.armNamedCngCreation }),
      async interrupt() {
        assert.equal(interrupted, false);
        interrupted = true;
        await launched.release();
        assert.equal(port.reader.signal.aborted, true, "Original audit observation stayed live after its child left");
      },
      async release() {
        if (!interrupted && !port.reader.signal.aborted) {
          try {
            assert.equal(await port.stopAndDrain({ signal: AbortSignal.timeout(7000) }), true);
          } finally { await launched.release(); }
        } else await launched.release();
      },
    });
  } catch (error) {
    if (error instanceof StoreAuditRetentionError) reportStep(error.startupStep);
    else if (error instanceof StoreAuditStartupError) reportStep(error.step);
    try { await launched.release(); }
    catch (releaseError) { throw new AggregateError([error, releaseError], "Original audit source setup and release failed"); }
    if (error instanceof StoreAuditStartupError && port) {
      // Keep abort immediate. The broker has drained both pipes before the
      // diagnostic distinguishes a complete closed code from a generic fault.
      const diagnostic = await port.startupPeerDiagnostic();
      if (diagnostic) reportStep(diagnostic);
    }
    throw error;
  }
}

module.exports = { openStoreCalibrationAuditSource, formatSecurityProbe };
