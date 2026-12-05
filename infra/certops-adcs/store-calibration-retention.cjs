"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { checkpointHost } = require("./store-collector-checkpoint-relay.cjs");

const NATIVE_WRITE = "/v1/store-native/write";
const NATIVE_READ = "/v1/store-native/reopen";
const FINAL_WRITE = "/v1/store-drainage/write";
const FINAL_READ = "/v1/store-drainage/reopen";
const NATIVE_LIMIT = 400 << 10;
const FINAL_LIMIT = 4 << 20;
const HASH = /^[a-f0-9]{64}$/;
const hash = value => createHash("sha256").update(value).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

class StoreAuditWriteError extends Error {
  constructor(step, cause) {
    const diagnostic = `receipt-flush-${step}`;
    super(diagnostic, { cause });
    this.step = diagnostic;
  }
}

function decode(value, limit) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length <= limit && bytes.toString("base64") === value);
  return bytes;
}

function flags(value, fields) {
  assert.deepEqual(Object.keys(value).sort(), fields);
}

function originalDrainage(bytes, binding, originalHost) {
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(bytes.equals(wire(value)), "Exact original drainage encoding required");
  assert.equal(value.schema, "certops-adcs-store-original-process-drainage-v1");
  assert.equal(value.candidateArchiveSha256, binding.archiveSha256);
  assert.equal(value.captureId, binding.captureId);
  assert.equal(value.observationRunId, binding.observationRunId);
  const { pid, createdFileTime } = value.handles.host;
  assert.deepEqual(checkpointHost({ pid, createdFileTime }), originalHost, "Drainage is outside the retained service lifetime");
  assert.match(value.interruptionFileTime, /^[0-7][a-f0-9]{15}$/);
  return originalHost;
}

function createStoreCalibrationRetentionRoutes({ binding, storage, key, storeId, signReadback, readOriginalHost }) {
  let final;
  const drainage = storage.drainage;
  function nativeStorage(body, fields) {
    if (!Object.hasOwn(body, "auditSource")) {
      flags(body, fields);
      return storage.native;
    }
    flags(body, ["auditSource", ...fields]);
    assert.ok(body.auditSource === "cng" || body.auditSource === "security", "Original audit source required");
    return storage.audit[body.auditSource];
  }
  function write(store, bytes, contentSha256, signal, trace) {
    assert.equal(hash(bytes), contentSha256);
    return store.writeAndFlush({ bytes, contentSha256, signal, ...(trace && { trace }) }).then(receipt => {
      signal.throwIfAborted();
      assert.match(receipt.receiptId, HASH);
      assert.deepEqual(receipt, { receiptId: receipt.receiptId, contentSha256, storeId, flushCompleted: true });
      trace?.("store-reply-validated");
      return receipt;
    });
  }

  async function read(store, { receiptId, nonce, maxBytes }, signal, trace) {
    assert.match(receiptId, HASH);
    assert.match(nonce, HASH);
    const { bytes, signature } = await store.readBack({ receiptId, nonce, maxBytes, signal, ...(trace && { trace }) });
    signal.throwIfAborted();
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= maxBytes);
    assert.ok(Buffer.isBuffer(signature) && signature.length === 64 &&
      verify(null, wire({ receiptId, storeId, nonce, contentSha256: hash(bytes) }), key, signature));
    trace?.("store-reply-validated");
    return { bytes, signature };
  }

  return {
    [NATIVE_WRITE]: async (body, signal, trace) => {
      const native = nativeStorage(body, ["bytes", "contentSha256"]);
      return { reply: await write(native, decode(body.bytes, NATIVE_LIMIT), body.contentSha256, signal, trace), host: null };
    },
    [NATIVE_READ]: async (body, signal, trace) => {
      const native = nativeStorage(body, ["maxBytes", "nonce", "receiptId"]);
      assert.ok(Number.isInteger(body.maxBytes) && body.maxBytes > 0 && body.maxBytes <= NATIVE_LIMIT);
      const { bytes, signature } = await read(native, body, signal, trace);
      return { reply: { bytes: bytes.toString("base64"), signature: signature.toString("base64") }, host: null };
    },
    [FINAL_WRITE]: async (body, signal) => {
      flags(body, ["bytes"]);
      assert.equal(final, undefined, "Only one original terminal drainage may be retained");
      const bytes = decode(body.bytes, FINAL_LIMIT);
      const host = originalDrainage(bytes, binding, readOriginalHost());
      const contentSha256 = hash(bytes);
      const terminal = final = { contentSha256, host };
      const { receiptId } = await write(drainage, bytes, contentSha256, signal);
      terminal.receiptId = receiptId;
      return { reply: { receiptId }, host };
    },
    [FINAL_READ]: async (body, signal) => {
      flags(body, ["receiptId"]);
      const { receiptId } = body;
      assert.ok(final?.receiptId && final.receiptId === receiptId && !final.read, "Original terminal retention handle required");
      final.read = true;
      const { bytes } = await read(drainage, { receiptId, nonce: randomBytes(32).toString("hex"), maxBytes: FINAL_LIMIT }, signal);
      assert.equal(hash(bytes), final.contentSha256);
      const host = originalDrainage(bytes, binding, final.host);
      const signature = await signReadback(bytes, { signal });
      signal.throwIfAborted();
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, bytes, key, signature));
      return { reply: { bytes: bytes.toString("base64"), signature: signature.toString("base64") }, host };
    },
  };
}

function openStoreCalibrationRetention({ binding, publicKey, key, storeId, post, diagnostic }) {
  let final;
  function nativeStorage(auditSource) {
    const role = auditSource === undefined ? {} : { auditSource };
    return Object.freeze({
      publicKey: key,
      async writeAndFlush({ bytes, contentSha256, signal }) {
        assert.equal(hash(bytes), contentSha256);
        const reply = await post(NATIVE_WRITE,
          { ...role, bytes: bytes.toString("base64"), contentSha256 }, null, signal);
        try {
          const { receiptId, ...remaining } = reply;
          assert.match(receiptId, HASH);
          assert.deepEqual(remaining, { contentSha256, storeId, flushCompleted: true });
          return { receiptId, ...remaining };
        } catch (error) {
          if (diagnostic && auditSource === "cng") throw new StoreAuditWriteError("write-reply", error);
          throw error;
        }
      },
      async readBack({ receiptId, nonce, maxBytes, signal }) {
        assert.match(receiptId, HASH);
        assert.match(nonce, HASH);
        assert.ok(Number.isInteger(maxBytes) && maxBytes > 0 && maxBytes <= NATIVE_LIMIT);
        const reply = await post(NATIVE_READ, { ...role, receiptId, nonce, maxBytes }, null, signal);
        flags(reply, ["bytes", "signature"]);
        const bytes = decode(reply.bytes, maxBytes);
        const signature = decode(reply.signature, 64);
        assert.ok(signature.length === 64 && verify(null,
          wire({ receiptId, storeId, nonce, contentSha256: hash(bytes) }), key, signature));
        return { bytes, signature };
      },
    });
  }
  const retention = Object.freeze({
    publicKey,
    async writeAndFlush(bytes, { signal }) {
      assert.equal(final, undefined);
      assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= FINAL_LIMIT);
      const { pid, createdFileTime } = JSON.parse(bytes).handles.host;
      const host = originalDrainage(bytes, binding, checkpointHost({ pid, createdFileTime }));
      const terminal = final = { host, bytes: Buffer.from(bytes) };
      const { receiptId, ...extra } = await post(FINAL_WRITE, { bytes: bytes.toString("base64") }, host, signal);
      assert.deepEqual(extra, {});
      assert.match(receiptId, HASH);
      return terminal.receiptId = receiptId;
    },
    async readBack(receiptId, { signal }) {
      assert.ok(final?.receiptId && final.receiptId === receiptId && !final.read);
      final.read = true;
      const reply = await post(FINAL_READ, { receiptId }, final.host, signal);
      flags(reply, ["bytes", "signature"]);
      const bytes = decode(reply.bytes, FINAL_LIMIT);
      const signature = decode(reply.signature, 64);
      assert.ok(bytes.equals(final.bytes) && signature.length === 64 && verify(null, bytes, key, signature),
        "Independent terminal drainage readback differs");
      return { bytes, signature };
    },
  });
  return {
    native: nativeStorage(),
    audit: Object.freeze({ cng: nativeStorage("cng"), security: nativeStorage("security") }),
    retention,
  };
}

module.exports = { NATIVE_WRITE, NATIVE_READ, FINAL_WRITE, FINAL_READ, FINAL_LIMIT, StoreAuditWriteError,
  createStoreCalibrationRetentionRoutes, openStoreCalibrationRetention };
