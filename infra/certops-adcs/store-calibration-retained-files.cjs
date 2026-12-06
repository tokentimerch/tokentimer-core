"use strict";

const assert = require("node:assert/strict");
const { constants } = require("node:fs");
const { lstat, open, realpath } = require("node:fs/promises");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { MAX_DIAGNOSTIC_BYTES, validateFailureDiagnostic } = require("./store-cng-receipt-diagnostic.cjs");

const HASH = /^[a-f0-9]{64}$/;
const STREAMS = new Set(["cut", "native", "drainage", "cng-diagnostic"]);
const digest = value => createHash("sha256").update(value).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

async function openStoreCalibrationRetainedFiles({ directory, binding, storeId, signReadback }) {
  assert.equal(process.platform, "linux");
  assert.match(storeId, HASH);
  assert.equal(path.resolve(directory), directory);
  assert.equal(await realpath(directory), directory);
  binding = normalizeBinding(binding);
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
    return Object.freeze({
      async writeAndFlush({ bytes, contentSha256, signal, trace }) {
        requireCurrent(signal);
        assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 4 * 1024 * 1024);
        assert.equal(digest(bytes), contentSha256);
        const receiptId = identify(contentSha256);
        trace?.("file-open");
        const slot = await open(filename(receiptId),
          constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
        try {
          trace?.("file-opened");
          await slot.writeFile(bytes);
          trace?.("file-written");
          trace?.("file-sync-start");
          await slot.sync();
          trace?.("file-synced");
        } finally { await slot.close(); }
        trace?.("file-closed");
        trace?.("directory-open");
        const parent = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
        try {
          trace?.("directory-opened");
          const identity = await parent.stat();
          assert.equal(identity.dev, here.dev);
          assert.equal(identity.ino, here.ino);
          trace?.("directory-sync-start");
          await parent.sync();
          trace?.("directory-synced");
        } finally { await parent.close(); }
        trace?.("directory-closed");
        requireCurrent(signal);
        trace?.("durable");
        return { receiptId, contentSha256, storeId, flushCompleted: true };
      },
      async readBack({ receiptId, nonce, maxBytes, signal, trace }) {
        requireCurrent(signal);
        assert.match(receiptId, HASH);
        assert.match(nonce, HASH);
        assert.ok(Number.isSafeInteger(maxBytes) && maxBytes > 0 && maxBytes <= 4 * 1024 * 1024);
        trace?.("reopen-file-open");
        const slot = await open(filename(receiptId), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        let bytes;
        try {
          trace?.("reopen-file-opened");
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
          trace?.("reopen-file-read");
        } finally { await slot.close(); }
        trace?.("reopen-file-closed");
        const contentSha256 = digest(bytes);
        assert.equal(identify(contentSha256), receiptId, "Original durable calibration bytes changed");
        trace?.("reopen-sign-start");
        const signature = await signReadback(wire({ receiptId, storeId, nonce, contentSha256 }), { signal });
        trace?.("reopen-signed");
        requireCurrent(signal);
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

module.exports = { openStoreCalibrationRetainedFiles };
