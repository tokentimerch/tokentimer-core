"use strict";

const assert = require("node:assert/strict");
const { constants } = require("node:fs");
const { lstat, open, realpath } = require("node:fs/promises");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { normalizeAcmeRetentionBinding } = require("./store-acme-retention-admission.cjs");
const { MAX_DIAGNOSTIC_BYTES, validateFailureDiagnostic } = require("./store-cng-receipt-diagnostic.cjs");

const HASH = /^[a-f0-9]{64}$/;
const STREAMS = new Set(["cut", "native", "drainage", "cng-diagnostic"]);
const digest = value => createHash("sha256").update(value).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

async function openRetainedFiles({ directory, binding, storeId, signReadback, trace, diagnostic }, normalize) {
  assert.equal(process.platform, "linux");
  assert.match(storeId, HASH);
  assert.equal(path.resolve(directory), directory);
  assert.equal(await realpath(directory), directory);
  binding = normalize(binding);
  const here = await lstat(directory);
  assert.ok(here.isDirectory() && here.uid === process.getuid() && (here.mode & 0o777) === 0o700,
    "Original private calibration evidence directory required");

  function requireCurrent(signal) {
    signal.throwIfAborted();
    assert.ok(Date.now() < binding.expiresUnixMs, "Original evidence lease elapsed");
  }

  function streamStore(stream, auditSource, diagnosticSide) {
    assert.ok(STREAMS.has(stream));
    // Both Security readers can retain the same original bookmark bytes.
    // Keep those bytes unchanged and bind the audit role to its durable ID.
    const role = auditSource === undefined ? {} : { auditSource };
    const identify = contentSha256 => digest(wire({ stream, binding, storeId, contentSha256, ...role }));
    const filename = receiptId => path.join(directory, diagnosticSide ?
      `${stream}-${diagnosticSide}.json` : `${stream}-${receiptId}.bin`);
    function measure(step, receiptId, operation) {
      if (!trace || !auditSource) return operation();
      const start = performance.now();
      return Promise.resolve().then(operation).then(result => {
        trace({ event: "storage", step, auditSource, receiptId, elapsedMs: performance.now() - start });
        return result;
      }, error => {
        trace({ event: "storage-failed", step, auditSource, receiptId, elapsedMs: performance.now() - start,
          code: error.code, kind: error.name });
        throw error;
      });
    }
    return Object.freeze({
      async writeAndFlush({ bytes, contentSha256, signal }) {
        requireCurrent(signal);
        assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 4 * 1024 * 1024);
        assert.equal(digest(bytes), contentSha256);
        const receiptId = identify(contentSha256);
        const mark = auditSource === "cng" && diagnostic?.track("write", contentSha256);
        if (mark) mark("file-open");
        const slot = await measure("file-open", receiptId, () => open(filename(receiptId),
          constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600));
        try {
          if (mark) mark("file-opened");
          await measure("file-write", receiptId, () => slot.writeFile(bytes));
          if (mark) { mark("file-written"); mark("file-sync-start"); }
          await measure("file-sync", receiptId, () => slot.sync());
          if (mark) mark("file-synced");
        } finally { await slot.close(); }
        if (mark) { mark("file-closed"); mark("directory-open"); }
        const parent = await measure("directory-open", receiptId,
          () => open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW));
        try {
          if (mark) mark("directory-opened");
          const identity = await parent.stat();
          assert.equal(identity.dev, here.dev);
          assert.equal(identity.ino, here.ino);
          if (mark) mark("directory-sync-start");
          await measure("directory-sync", receiptId, () => parent.sync());
          if (mark) mark("directory-synced");
        } finally { await parent.close(); }
        if (mark) mark("directory-closed");
        requireCurrent(signal);
        if (mark) mark("durable");
        return { receiptId, contentSha256, storeId, flushCompleted: true };
      },
      async readBack({ receiptId, nonce, maxBytes, signal }) {
        requireCurrent(signal);
        assert.match(receiptId, HASH);
        assert.match(nonce, HASH);
        assert.ok(Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= 4 * 1024 * 1024);
        const mark = auditSource === "cng" && diagnostic?.track("reopen", receiptId);
        if (mark) mark("reopen-file-open");
        const slot = await measure("file-reopen", receiptId,
          () => open(filename(receiptId), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK));
        let bytes;
        try {
          if (mark) mark("reopen-file-opened");
          const item = await slot.stat();
          assert.ok(item.isFile() && item.nlink === 1 && item.uid === process.getuid() && (item.mode & 0o777) === 0o600 &&
            item.size > 0 && item.size <= maxBytes, "Bounded regular private calibration evidence required");
          bytes = Buffer.alloc(item.size + 1);
          let seen = 0;
          while (seen < bytes.length) {
            const { bytesRead } = await slot.read(bytes, seen, bytes.length - seen, seen);
            if (!bytesRead) break;
            seen += bytesRead;
          }
          assert.equal(seen, item.size);
          bytes = bytes.subarray(0, seen);
          if (mark) mark("reopen-file-read");
        } finally { await slot.close(); }
        if (mark) mark("reopen-file-closed");
        const contentSha256 = digest(bytes);
        assert.equal(identify(contentSha256), receiptId, "Original durable calibration bytes changed");
        if (mark) mark("reopen-sign-start");
        const signature = await measure("readback-sign", receiptId,
          () => signReadback(wire({ receiptId, storeId, nonce, contentSha256 }), { signal }));
        requireCurrent(signal);
        if (mark) mark("reopen-signed");
        return { bytes, signature };
      },
    });
  }

  return Object.freeze({
    cuts: streamStore("cut"),
    native: streamStore("native"),
    audit: Object.freeze({ cng: streamStore("native", "cng"), security: streamStore("native", "security") }),
    drainage: streamStore("drainage"),
    async retainCngDiagnostic(side, value, signal) {
      assert.ok(side === "member" || side === "controller");
      validateFailureDiagnostic(value, side);
      const bytes = wire(value);
      assert.ok(bytes.length <= MAX_DIAGNOSTIC_BYTES);
      await streamStore("cng-diagnostic", undefined, side)
        .writeAndFlush({ bytes, contentSha256: digest(bytes), signal });
    },
  });
}

function openStoreCalibrationRetainedFiles(options) {
  return openRetainedFiles(options, normalizeBinding);
}

async function openAcmeStoreRetainedFiles(options) {
  const { native } = await openRetainedFiles(options, normalizeAcmeRetentionBinding);
  return Object.freeze({ native });
}

module.exports = { openStoreCalibrationRetainedFiles, openAcmeStoreRetainedFiles };
