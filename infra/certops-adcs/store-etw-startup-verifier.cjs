"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { win32 } = require("node:path");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");

const ETW_PROCESS_PROVIDER = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}";
const SCOPE = "adcs-store-original-scm-process-start-v1";
const HASH = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const DECIMAL = /^[1-9][0-9]{0,19}$/;
const FILETIME = /^[1-9][0-9]{14,17}$/;
const MAX_BYTES = 16384;
const json = (value) => Buffer.from(JSON.stringify(value));
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

function identity(value) {
  const { Pid, CreatedFiletime, Sid, ImageSha256 } = value;
  assert.ok(Number.isInteger(Pid) && Pid > 0 && Pid <= 0xffffffff);
  assert.match(CreatedFiletime, FILETIME);
  assert.equal(Sid, "S-1-5-18");
  assert.match(ImageSha256, HASH);
  return { Pid, CreatedFiletime, Sid, ImageSha256 };
}

// The protected launcher supplies the witnessed pre-start window and original
// SCM handle. The ETW reader and store use separately admitted roles. This
// verifies their outputs and does not start an SCM service or collect ETW.
function createOriginalStoreStartupVerifier({ binding, window, signal, etwKey, store,
  readStartupEvent, readOriginalHandles, onVerified }) {
  const { vmId, captureId, observationRunId, candidateArchiveSha256 } = binding;
  assert.match(vmId, GUID);
  for (const id of [captureId, observationRunId]) assert.match(id, ID);
  assert.match(candidateArchiveSha256, HASH);
  const exact = Object.freeze({ vmId, captureId, observationRunId, candidateArchiveSha256 });
  const { computer, approvedImagePath, approvedImageSha256, expectedEtwImage, sessionGuid, launchIntentSha256,
    controllerSha256, armedFiletime, finalStartupFiletime, afterOrdinal } = window;
  assert.ok(typeof computer === "string" && computer.length > 0 && computer.length <= 255);
  assert.ok(typeof approvedImagePath === "string" && win32.isAbsolute(approvedImagePath));
  assert.ok(typeof expectedEtwImage === "string" && expectedEtwImage.length > 0 && expectedEtwImage.length <= 32768);
  assert.match(sessionGuid, GUID);
  for (const pin of [approvedImageSha256, controllerSha256, launchIntentSha256]) assert.match(pin, HASH);
  for (const point of [armedFiletime, finalStartupFiletime]) assert.match(point, FILETIME);
  assert.ok(BigInt(armedFiletime) < BigInt(finalStartupFiletime), "Original startup window is empty");
  assert.match(afterOrdinal, /^(0|[1-9][0-9]{0,19})$/);
  const originalScm = identity(window.scmProcess);
  assert.ok(BigInt(originalScm.CreatedFiletime) <= BigInt(armedFiletime), "SCM process predates the start arm");
  const storeKey = store.publicKey;
  assert.ok([etwKey, storeKey].every((key) => key?.type === "public" && key.asymmetricKeyType === "ed25519"));
  assert.ok(!etwKey.equals(storeKey), "Original ETW and durable store roles must differ");
  const storeId = hash(storeKey.export({ type: "spki", format: "der" }));
  const readBack = store.readBack.bind(store);
  assert.ok(signal instanceof AbortSignal);
  for (const adapter of [readStartupEvent, readOriginalHandles]) assert.equal(typeof adapter, "function");
  assert.notEqual(readStartupEvent, readOriginalHandles);
  assert.equal(typeof onVerified, "function");

  const own = new AbortController();
  let admitted;
  let pending = false;

  return async function verifyClient(client, { signal: attempt }) {
    const active = AbortSignal.any([own.signal, signal, attempt]);
    active.throwIfAborted();
    try {
      assert.equal(pending, false, "Overlapping first-service proof");
      pending = true;
      assert.equal(typeof client.imagePath, "string");
      assert.equal(client.imagePath.toLowerCase(), approvedImagePath.toLowerCase(), "Pipe client image path differs");
      const originalHost = identity({ Pid: client.processId, CreatedFiletime: client.creationFileTime,
        Sid: "S-1-5-18", ImageSha256: approvedImageSha256 });
      assert.notEqual(originalHost.Pid, originalScm.Pid);
      const birth = BigInt(originalHost.CreatedFiletime);
      assert.ok(birth > BigInt(armedFiletime) && birth <= BigInt(finalStartupFiletime), "Pipe client is outside the armed startup window");

      async function checkHandles() {
        const handles = await beforeAbort(active, () => readOriginalHandles(originalHost, { signal: active }));
        active.throwIfAborted();
        assert.deepEqual(identity(handles.scm), originalScm, "Original Services process handle differs");
        assert.deepEqual(identity(handles.host), originalHost, "Original protected service handle differs");
      }

      await checkHandles();
      if (admitted) {
        assert.deepEqual(originalHost, admitted, "Original startup process cannot be replaced");
        return true;
      }

      const nonce = randomBytes(32).toString("hex");
      const challenge = Object.freeze({ scope: SCOPE, ...exact, sessionGuid, controllerSha256, launchIntentSha256, afterOrdinal,
        armedFiletime, finalStartupFiletime, parentPid: originalScm.Pid, pid: originalHost.Pid, nonce });
      const receipt = await beforeAbort(active, () => readStartupEvent(challenge, { signal: active }));
      assert.ok(Buffer.isBuffer(receipt?.bytes) && receipt.bytes.length > 0 && receipt.bytes.length <= 8192);
      assert.ok(Buffer.isBuffer(receipt.signature) && receipt.signature.length === 64);
      const bytes = Buffer.from(receipt.bytes), signature = Buffer.from(receipt.signature);
      assert.ok(verify(null, bytes, etwKey, signature), "Independent native ETW signature differs");
      const { event } = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      assert.equal(event.provider, ETW_PROCESS_PROVIDER);
      assert.equal(event.computer.toLowerCase(), computer.toLowerCase());
      assert.equal(event.id, 1);
      assert.match(event.recordId, DECIMAL);
      assert.ok(BigInt(event.recordId) > BigInt(afterOrdinal), "ETW event predates the original arm");
      const fields = event.fields;
      assert.deepEqual(Object.keys(fields).sort(), ["createdFileTime", "image", "parentPid", "parentProcessSequence",
        "pid", "processSequence"], "Original ETW start must use the exact native process record");
      assert.equal(fields.pid, originalHost.Pid);
      assert.equal(fields.parentPid, originalScm.Pid, "ETW start did not originate from the original Services process");
      assert.match(fields.processSequence, DECIMAL);
      assert.match(fields.parentProcessSequence, DECIMAL);
      assert.match(fields.createdFileTime, /^[a-f0-9]{16}$/);
      assert.equal(BigInt("0x" + fields.createdFileTime), birth, "ETW start FILETIME differs from the original pipe and handle");
      assert.equal(fields.image.toLowerCase(), expectedEtwImage.toLowerCase(), "Original ETW launch image differs");
      assert.ok(json({ ...challenge, event, matchedStarts: 1, lostEvents: 0, lostLogBuffers: 0, lostRealtimeBuffers: 0 }).equals(bytes),
        "Original ETW event envelope, count or loss counters differ");

      const receiptId = receipt.retainedReceiptId;
      assert.match(receiptId, HASH);
      const envelope = json({ bytes: bytes.toString("base64"), signature: signature.toString("base64") });
      const contentSha256 = hash(envelope);
      const readNonce = randomBytes(32).toString("hex");
      const saved = await beforeAbort(active, () => readBack({ receiptId, nonce: readNonce, maxBytes: MAX_BYTES, signal: active }));
      active.throwIfAborted();
      assert.ok(Buffer.isBuffer(saved?.bytes) && saved.bytes.equals(envelope) &&
        Buffer.isBuffer(saved.signature) && saved.signature.length === 64 &&
        verify(null, json({ receiptId, storeId, nonce: readNonce, contentSha256 }),
          storeKey, saved.signature), "Original ETW receipt did not independently reopen");
      await checkHandles();
      onVerified(Object.freeze({ receiptId, contentSha256 }));
      admitted = Object.freeze(originalHost);
      return true;
    } catch (error) {
      own.abort(error);
      throw error;
    } finally {
      pending = false;
    }
  };
}

module.exports = { createOriginalStoreStartupVerifier };
