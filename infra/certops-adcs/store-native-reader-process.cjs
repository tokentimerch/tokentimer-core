"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { addAbortListener } = require("node:events");
const { readFile, stat } = require("node:fs/promises");
const path = require("node:path");

const { openStoreCaAuditCutProcess, openStoreCalibrationCaReader } = require("./store-ca-audit-cut-process.cjs");
const { beforeAbort, normalizeBinding, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");
const { openStoreSecurityObserverProcess, openStoreCngObserverProcess } = require("./store-security-observer-process.cjs");

const SHA256 = /^[a-f0-9]{64}$/;
const CA_SOURCE_NAMES = Object.freeze([
  "ReadOnlyServiceStatus.cs", "NativeDatabaseIdentityLifetime.cs", "NativeCaServiceDatabaseLifetime.cs",
  "NativeAuditCursor.cs", "NativeAuditLogBounds.cs", "NativeCaContinuousAuditCut.cs",
]);
const CA_READER_SCRIPT = "Read-NativeCaContinuousAuditCut.ps1";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function filePath(value) {
  assert.match(value, /^[a-z]:\\/i);
  assert.equal(value, path.win32.normalize(value), "Use the exact staged reader path");
  return value;
}

function captureClose(child) {
  return new Promise(resolve => child.once("close", (code, signal) => resolve({ code, signal })));
}

function stopProcess(child) {
  if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
}

async function holdStoreNativeReaderFiles({ files, signal }) {
  assert.equal(process.platform, "win32");
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  assert.ok(Array.isArray(files) && files.length > 0 && files.length <= 8);
  files = files.map(file => {
    const { path: name, sha256, maximumBytes, publisherLeafSha256 } = file;
    filePath(name);
    assert.match(sha256, SHA256);
    assert.ok(Number.isSafeInteger(maximumBytes) && maximumBytes > 0 && maximumBytes <= 64 * 1024 * 1024);
    if (publisherLeafSha256 !== undefined) assert.match(publisherLeafSha256, SHA256);
    return { path: name, sha256, maximumBytes, publisherLeafSha256 };
  });
  assert.equal(new Set(files.map(file => file.path.toLowerCase())).size, files.length);
  const guard = spawn("pwsh.exe", ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "hold-store-native-reader-files.ps1")], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const closed = captureClose(guard);
  const terminal = new AbortController();
  const invalid = new Error("Original native reader file custody ended");
  guard.once("error", () => terminal.abort(invalid));
  guard.stdin.on("error", () => terminal.abort(invalid));
  guard.stderr.on("error", () => terminal.abort(invalid));
  guard.stderr.on("data", () => terminal.abort(invalid));
  void closed.then(() => terminal.abort(invalid));
  const ready = Promise.withResolvers();
  void ready.promise.catch(() => {});
  void (async () => {
    try {
      let seen = false;
      for await (const response of readStoreCollectorFrames(guard.stdout)) {
        assert.equal(seen, false, "Unexpected native reader file custody message");
        assert.deepEqual(response, { scope: "store-native-reader-files-held-v1" });
        seen = true;
        ready.resolve();
      }
    } catch { terminal.abort(invalid); }
  })();
  let release;
  function close() {
    return release ??= (async () => {
      guard.stdin.end();
      try {
        const result = await beforeAbort(AbortSignal.timeout(5000), () => closed);
        assert.ok(result.code === 0 && result.signal === null, "Native reader file release failed");
      } catch (error) {
        stopProcess(guard);
        await beforeAbort(AbortSignal.timeout(5000), () => closed);
        throw error;
      }
    })();
  }

  const startup = AbortSignal.any([signal, terminal.signal, AbortSignal.timeout(60000)]);
  try {
    await beforeAbort(startup, () => writeFrame(guard.stdin, Buffer.from(JSON.stringify(files))));
    await beforeAbort(startup, () => ready.promise);
    startup.throwIfAborted();
    return { signal: terminal.signal, release: close };
  } catch (error) {
    await close().catch(() => {});
    throw error;
  }
}

async function startHeldReader({ files, command, args, signal, open }) {
  const media = await holdStoreNativeReaderFiles({ files, signal });
  const active = AbortSignal.any([signal, media.signal]);
  let child, closed, listener, release;
  function close() {
    return release ??= (async () => {
      listener?.[Symbol.dispose]();
      if (child) {
        stopProcess(child);
        await beforeAbort(AbortSignal.timeout(5000), () => closed);
      }
      await media.release();
    })();
  }

  try {
    active.throwIfAborted();
    child = spawn(command, args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    closed = captureClose(child);
    const failed = new AbortController();
    child.once("error", () => failed.abort(new Error("Original native reader could not launch")));
    const lifetime = AbortSignal.any([active, failed.signal]);
    const port = open(child, lifetime);
    const readerLifetime = AbortSignal.any([lifetime, port.signal ?? port.reader.signal]);
    listener = addAbortListener(readerLifetime, () => void close().catch(() => {}));
    readerLifetime.throwIfAborted();
    return { port, release: close };
  } catch (error) {
    await close().catch(() => {});
    throw error;
  }
}

// Run on the original CA under its existing approved reader identity. The
// preexisting producer independently checks its token, VM and original
// CertSvc lifetime before it starts the two audit pipes.
async function startHeldCaAuditReader({ scriptPath, scriptSha256, manifestPath, manifestSha256, auditBinding,
  expiresUnixMs, signal }, open) {
  filePath(manifestPath);
  filePath(scriptPath);
  assert.equal(path.win32.basename(scriptPath), CA_READER_SCRIPT);
  assert.match(manifestSha256, SHA256);
  signal.throwIfAborted();
  const ceiling = 32768;
  const metadata = await stat(manifestPath);
  assert.ok(metadata.isFile() && metadata.size > 0 && metadata.size <= ceiling, "Bounded original CA role manifest required");
  const raw = await readFile(manifestPath);
  assert.ok(raw.length <= ceiling && sha256(raw) === manifestSha256, "Original CA role manifest differs");
  const role = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  assert.equal(role.scope, "protected-native-ca-audit-cut-v1");
  assert.equal(role.lifetimeId, auditBinding.lifetimeId);
  assert.equal(String(role.floor), auditBinding.floor);
  assert.equal(role.pid, auditBinding.pid);
  assert.equal(String(role.creationFileTime), auditBinding.creationFileTime);
  assert.equal(Date.parse(role.expiresUtc), expiresUnixMs);
  assert.deepEqual(Object.keys(role.sources).sort(), [...CA_SOURCE_NAMES].sort(), "Original CA sources are incomplete");
  const files = [
    { path: scriptPath, sha256: scriptSha256, maximumBytes: ceiling },
    { path: manifestPath, sha256: manifestSha256, maximumBytes: ceiling },
    ...CA_SOURCE_NAMES.map(name => ({ path: path.win32.join(path.win32.dirname(scriptPath), name),
      sha256: role.sources[name], maximumBytes: ceiling })),
  ];
  const system = filePath(process.env.SystemRoot);
  const command = path.win32.join(system, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const { port: reader, release } = await startHeldReader({ files, command,
    args: ["-NoProfile", "-NonInteractive", "-File", scriptPath, "-RoleManifest", manifestPath, "-ExpectedManifestSha256", manifestSha256],
    signal, open,
  });
  return { reader, release };
}

async function startStoreCaAuditReader({ binding, publicKey, signCut, ...options }) {
  binding = normalizeBinding(binding);
  return startHeldCaAuditReader({ ...options, expiresUnixMs: binding.expiresUnixMs }, (child, signal) =>
    openStoreCalibrationCaReader({ child, auditBinding: options.auditBinding, binding, publicKey, signCut, signal }));
}

// The admitted IIS caller verifies the role and token before opening this
// read-only audit transport. It never uses the calibration's issuance slot.
async function startSignedIisCaAuditCutReader(options) {
  return startHeldCaAuditReader(options, (child, signal) =>
    openStoreCaAuditCutProcess({ child, binding: options.auditBinding, signal }));
}

// Run under the admitted reader token. The original Go process verifies
// that token and its native Security baseline at its own wire startup.
async function startStoreAuditReader(openReader, { programPath, binarySha256, publisherLeafSha256, ...options }) {
  assert.match(publisherLeafSha256, SHA256);
  const { port, release } = await startHeldReader({
    files: [{ path: programPath, sha256: binarySha256, maximumBytes: 64 * 1024 * 1024, publisherLeafSha256 }],
    command: programPath, args: [], signal: options.leaseSignal,
    open: (child, leaseSignal) => openReader({ ...options, child, leaseSignal }),
  });
  return { ...port, release };
}

const startStoreSecurityAuditReader = options => startStoreAuditReader(openStoreSecurityObserverProcess, options);
const startStoreCngAuditReader = options => startStoreAuditReader(openStoreCngObserverProcess, options);

module.exports = { CA_READER_SCRIPT, CA_SOURCE_NAMES, holdStoreNativeReaderFiles,
  startStoreCaAuditReader, startSignedIisCaAuditCutReader, startStoreSecurityAuditReader, startStoreCngAuditReader };
