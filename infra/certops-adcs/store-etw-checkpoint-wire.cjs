"use strict";

const assert = require("node:assert/strict");
const { addAbortListener } = require("node:events");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");

const REQUEST_LIMIT = 4096;
const PACKET_LIMIT = 8192;
const RESPONSE_LIMIT = Math.ceil(PACKET_LIMIT / 3) * 4 + 256;

function decodeOriginal(value, bound) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(bound / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= bound && bytes.toString("base64") === value,
    "Expected exact bounded bytes from the original ETW process");
  return bytes;
}

// Connects the reviewed ETW role's inherited streams. The source adapter
// verifies the original packet signature and challenge against its pinned
// native signer. The relay independently verifies the native startup.
function openProtectedEtwCheckpointWire({ input, output, signal }) {
  assert.ok(input?.writable && output?.readable && signal instanceof AbortSignal);
  signal.throwIfAborted();
  const lost = new AbortController();
  const lifetime = AbortSignal.any([signal, lost.signal]);
  const utf8 = new TextDecoder("utf-8", { fatal: true });
  let buffer = Buffer.alloc(0);
  let pending;

  function stop(error) {
    if (lost.signal.aborted) return;
    lost.abort(error);
    revoked[Symbol.dispose]();
    input.destroy();
    if (output !== input) output.destroy();
  }

  const revoked = addAbortListener(signal, () => stop(signal.reason));
  input.on("error", stop);
  output.on("error", stop);
  input.once("close", () => stop(new Error("Original ETW request pipe closed")));
  output.once("end", () => stop(new Error("Original ETW reply pipe ended")));
  output.once("close", () => stop(new Error("Original ETW reply pipe closed")));
  output.on("data", chunk => {
    if (lifetime.aborted) return;
    try {
      assert.ok(pending?.resolve && !pending.replied && Buffer.isBuffer(chunk) && buffer.length + chunk.length <= RESPONSE_LIMIT,
        "Unexpected or oversized original ETW reply");
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf(10);
      if (end < 0) return;
      assert.equal(end, buffer.length - 1, "Unexpected second original ETW reply");
      const { bytes, signature, ...other } = JSON.parse(utf8.decode(buffer.subarray(0, end)));
      assert.deepEqual(other, {});
      const packet = { bytes: decodeOriginal(bytes, PACKET_LIMIT), signature: decodeOriginal(signature, 64) };
      assert.equal(packet.signature.length, 64);
      assert.ok(Buffer.from(JSON.stringify({ bytes, signature })).equals(buffer.subarray(0, end)),
        "Unexpected original ETW reply encoding");
      buffer = Buffer.alloc(0);
      pending.replied = true;
      pending.resolve(Object.freeze(packet));
    } catch (error) { stop(error); }
  });

  async function readNativeCheckpoint(request, { signal: attempt }) {
    try {
      assert.equal(pending, undefined, "Overlapping original ETW requests");
      assert.ok(attempt instanceof AbortSignal);
      const active = AbortSignal.any([lifetime, attempt, AbortSignal.timeout(320)]);
      active.throwIfAborted();
      const frame = Buffer.from(JSON.stringify(request) + "\n");
      assert.ok(frame.length <= REQUEST_LIMIT, "Original ETW checkpoint request exceeds its wire bound");
      pending = { resolve: undefined, replied: false };
      const [packet] = await beforeAbort(active, () => {
        const reply = new Promise(resolve => {
          pending.resolve = resolve;
        });
        const written = new Promise((resolve, reject) =>
          input.write(frame, error => error ? reject(error) : resolve()));
        return Promise.all([reply, written]);
      });
      active.throwIfAborted();
      return packet;
    } catch (error) {
      stop(error);
      throw error;
    } finally {
      pending = undefined;
    }
  }

  return Object.freeze({ signal: lifetime, readNativeCheckpoint,
    close: () => stop(new Error("Original ETW checkpoint wire closed")) });
}

module.exports = { openProtectedEtwCheckpointWire };
