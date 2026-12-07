"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, randomBytes } = require("node:crypto");
const { once } = require("node:events");
const path = require("node:path");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");

const SHA = /^[a-f0-9]{64}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const SYSTEM = "S-1-5-18";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function validateIdentity(identity, pid, image) {
  assert.deepEqual(Object.keys(identity).sort(), ["createdFileTime", "image", "pid", "sid"]);
  assert.equal(identity.pid, pid);
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.match(identity.createdFileTime, FILETIME);
  assert.notEqual(identity.createdFileTime, "0000000000000000");
  assert.equal(identity.sid, SYSTEM);
  assert.equal(identity.image.toLowerCase(), image.toLowerCase());
}

async function holdStoreLocalSystemProcess({ pid, image, signal, assertProgramsHeld, pwshPath }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "x64");
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.match(image, /^[A-Za-z]:\\/);
  assert.equal(path.win32.normalize(image), image);
  if (pwshPath !== undefined) {
    assert.match(pwshPath, /^[A-Za-z]:\\/);
    assert.equal(path.win32.normalize(pwshPath), pwshPath);
  }
  signal.throwIfAborted();
  assertProgramsHeld();

  const child = spawn(pwshPath ?? "pwsh.exe", ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "hold-store-collector-process.ps1"), "-ProcessId", String(pid), "-Image", image],
  { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const closed = once(child, "close");
  void closed.catch(() => {});
  const terminal = new AbortController();
  const active = AbortSignal.any([signal, terminal.signal]);
  const frames = readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  let releasing;
  const fail = () => {
    if (!releasing) terminal.abort(new Error("Original collector handle readback ended"));
  };
  for (const stream of [child, child.stdin, child.stdout, child.stderr]) stream.on("error", fail);
  child.stderr.on("data", fail);
  void closed.then(fail, fail);

  function release() {
    return releasing ??= (async () => {
      child.stdin.end();
      assert.deepEqual(await beforeAbort(AbortSignal.timeout(5000), () => closed), [0, null],
        "Original collector handle release was not verified");
    })();
  }

  async function read(attempt) {
    const { value, done } = await beforeAbort(attempt, () => frames.next());
    assert.equal(done, false, "Original collector handle readback is missing");
    validateIdentity(value, pid, image);
    return value;
  }

  try {
    const original = await read(AbortSignal.any([active, AbortSignal.timeout(15000)]));
    assertProgramsHeld();
    return Object.freeze({
      signal: active,
      async confirm() {
        const attempt = AbortSignal.any([active, AbortSignal.timeout(5000)]);
        assertProgramsHeld();
        await beforeAbort(attempt, () => writeFrame(child.stdin, Buffer.from("recheck")));
        const identity = await read(attempt);
        assert.deepEqual(identity, original, "Original held collector process changed");
        assertProgramsHeld();
        return identity;
      },
      release,
      [Symbol.asyncDispose]: release,
    });
  } catch (error) {
    await release().catch(() => {});
    throw error;
  }
}

function createStoreCollectorRuntime({ binding, image, collectorSha256, publisherLeafSha256, assertProgramsHeld, store }) {
  assert.match(collectorSha256, SHA);
  assert.equal(collectorSha256, binding.collectorSha256);
  assert.match(publisherLeafSha256, SHA);
  let observing, identity, written;
  return Object.freeze({
    async hold(pid, signal) {
      assert.equal(observing, undefined, "Original collector can only be opened once");
      observing = true;
      const held = await holdStoreLocalSystemProcess({ pid, image, signal, assertProgramsHeld });
      return Object.freeze({ ...held, async confirm() {
        assert.equal(identity, undefined);
        identity = await held.confirm();
      } });
    },
    async retain(transcript, signal) {
      signal.throwIfAborted();
      assert.ok(identity, "Live same-handle collector recheck required");
      assert.equal(written, undefined, "Original collector runtime was already retained");
      assertProgramsHeld();
      const bytes = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-original-collector-runtime-v1",
        binding, collectorSha256, publisherLeafSha256, identity,
        listeningBase64: transcript.listening.toString("base64"),
        checkpointRequestBase64: transcript.request.toString("base64"),
        checkpoint: transcript.reply,
      }));
      written = true;
      const contentSha256 = hash(bytes);
      const { receiptId } = await store.writeAndFlush({ bytes, contentSha256, signal });
      const nonce = randomBytes(32).toString("hex");
      const reopened = await store.readBack({ receiptId, nonce, maxBytes: bytes.length, signal });
      assert.ok(reopened.bytes.equals(bytes), "Off-host reopen changed the original collector runtime record");
      return Object.freeze({ receiptId, contentSha256 });
    },
  });
}

module.exports = { createStoreCollectorRuntime, holdStoreLocalSystemProcess };
