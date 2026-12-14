"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const tls = require("node:tls");

const MAX_FRAME = 16384;
const IDLE_MS = 15000;
const OPEN_MS = 45000;
const CLOSE_MS = 40000;
const HEARTBEAT_MS = 4000;
const RPC_MS = 8000;
const ALPN = "certops-acme-result-role/1";
const wire = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");

function fields(value, ...names) {
  assert.ok(value && Object.getPrototypeOf(value) === Object.prototype, "ACME role object required");
  assert.deepEqual(Object.keys(value).sort(), names.sort(), "Unexpected ACME role fields");
}

function frameBytes(packet) {
  const bytes = wire(packet);
  assert.ok(bytes.length <= MAX_FRAME, "ACME role frame exceeds its bound");
  return Buffer.concat([bytes, Buffer.from("\n")]);
}

function receive(socket, processFrame, fail) {
  let buffered = Buffer.alloc(0);
  socket.on("data", chunk => {
    try {
      const end = chunk.indexOf(10);
      assert.ok(buffered.length + chunk.length <= MAX_FRAME + 1, "ACME role frame exceeds its bound");
      assert.ok(end === -1 || end === chunk.length - 1, "Pipelined ACME role frames refused");
      buffered = Buffer.concat([buffered, end === -1 ? chunk : chunk.subarray(0, end)]);
      if (end === -1) return;
      const bytes = buffered;
      buffered = Buffer.alloc(0);
      const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      assert.ok(wire(value).equals(bytes), "Ambiguous ACME role frame");
      processFrame(value);
    } catch (error) {
      fail(error);
    }
  });
}

function peerIs(socket, pin) {
  const raw = socket.getPeerCertificate()?.raw;
  return socket.authorized && socket.alpnProtocol === ALPN && Buffer.isBuffer(raw) && hash(raw) === pin;
}

function tlsOptions(identity) {
  assert.ok(identity?.ca && identity?.cert && identity?.key, "ACME result role needs mutual TLS");
  const { ca, cert, key } = identity;
  return { ca, cert, key, rejectUnauthorized: true, minVersion: "TLSv1.3", ALPNProtocols: [ALPN] };
}

async function listenAcmeResultRole({ host, port, memberAddress, memberPin, identity, binding, signal, open }) {
  signal.throwIfAborted();
  const stop = new AbortController();
  const sockets = new Set();
  const server = tls.createServer({ ...tlsOptions(identity), requestCert: true, handshakeTimeout: RPC_MS });
  server.maxConnections = 8;
  let primary, opened, role, ending, busy, sequence = 0;
  let resolveDone, rejectDone;
  const done = new Promise((resolve, reject) => { resolveDone = resolve; rejectDone = reject; });
  void done.catch(() => {});

  function finish(failure, closingSequence) {
    if (ending) return done;
    ending = true;
    signal.removeEventListener("abort", abort);
    const drained = new Promise(resolve => server.close(resolve));
    void (async () => {
      const errors = failure ? [failure] : [];
      // Give an explicit close its restoration acknowledgement before disconnecting.
      if (!closingSequence) {
        stop.abort();
        primary?.destroy();
        for (const socket of sockets) socket.destroy();
      }
      try {
        await opened;
        await role?.close();
      } catch (error) {
        if (error !== failure) errors.push(error);
      }
      if (closingSequence && !errors.length && !primary.destroyed) {
        try {
          const disconnected = once(primary, "close", { signal: AbortSignal.timeout(RPC_MS) });
          primary.end(frameBytes({ binding, sequence: closingSequence, value: null }));
          await disconnected;
        } catch (error) { errors.push(error); }
      } else if (closingSequence && !errors.length) {
        errors.push(new Error("ACME member disconnected before restoration acknowledgement"));
      }
      stop.abort();
      primary?.destroy();
      for (const socket of sockets) socket.destroy();
      await drained;
      if (errors.length) rejectDone(new AggregateError(errors, "ACME result role ended without a clean close"));
      else resolveDone();
    })();
    return done;
  }

  const abort = () => { void finish(new Error("ACME controller role lease ended")); };
  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    if (socket.remoteAddress !== memberAddress) socket.destroy();
  });
  server.on("secureConnection", socket => {
    if (primary || ending || !peerIs(socket, memberPin)) return socket.destroy();
    primary = socket;
    const fail = error => { void finish(error); };
    socket.on("error", fail);
    socket.on("close", () => fail(new Error("Original ACME member channel closed")));
    socket.on("timeout", () => fail(new Error("Original ACME member role timed out")));
    socket.setTimeout(IDLE_MS);
    receive(socket, packet => {
      assert.ok(!ending && !busy, "Concurrent ACME result role operation refused");
      fields(packet, "binding", "sequence", "operation", "body");
      assert.equal(packet.binding, binding, "ACME role review binding changed");
      assert.equal(packet.sequence, ++sequence, "ACME role operation sequence changed");
      const { operation, body } = packet;
      if (sequence === 1) assert.equal(operation, "open", "ACME role must open before use");
      else assert.notEqual(operation, "open", "ACME role cannot reopen");
      if (operation === "close") {
        assert.equal(body, null);
        socket.setTimeout(CLOSE_MS);
        void finish(undefined, sequence);
        return;
      }
      busy = true;
      socket.setTimeout(sequence === 1 ? OPEN_MS : RPC_MS);
      void (async () => {
        if (sequence === 1) {
          assert.equal(body, null);
          opened = Promise.resolve().then(() => open(stop.signal)).then(handle => { role = handle; });
          await opened;
          role.signal.addEventListener("abort", () => {
            if (!ending) fail(new Error("Original ACME result controller lost"));
          }, { once: true });
          role.signal.throwIfAborted();
        }
        let value = null;
        if (operation === "open") value = role.info;
        else if (operation === "ping") assert.equal(body, null);
        else value = await role.invoke(operation, body);
        if (ending) return;
        socket.write(frameBytes({ binding, sequence, value }));
        socket.setTimeout(IDLE_MS);
        busy = false;
      })().catch(fail);
    }, fail);
  });
  server.on("tlsClientError", () => {});
  const listening = once(server, "listening");
  server.listen({ host, port, exclusive: true });
  await listening;
  server.on("error", error => { void finish(error); });
  signal.addEventListener("abort", abort, { once: true });
  if (signal.aborted) {
    abort();
    await done;
  }
  return Object.freeze({ port: server.address().port, done, close: () => finish() });
}

async function connectAcmeResultRole({ host, port, localAddress, controllerPin, identity, binding, signal }) {
  signal.throwIfAborted();
  const socket = tls.connect({ ...tlsOptions(identity), host, port, localAddress, family: 4 });
  const loss = new AbortController();
  const active = AbortSignal.any([signal, loss.signal]);
  let sequence = 0, pending, closePromise, heartbeat, interval;
  const fail = error => {
    clearInterval(interval);
    loss.abort(error);
    pending?.reject(error);
    socket.destroy();
  };
  socket.on("error", fail);
  socket.on("close", () => {
    if (!closePromise || pending) fail(new Error("ACME result controller channel closed"));
  });
  receive(socket, reply => {
    fields(reply, "binding", "sequence", "value");
    assert.ok(pending, "Unexpected ACME role response");
    assert.equal(reply.binding, binding, "ACME role response review binding changed");
    assert.equal(reply.sequence, sequence, "ACME role response sequence changed");
    pending.resolve(reply.value);
    pending = undefined;
  }, fail);

  async function exchange(operation, body, timeout = RPC_MS) {
    assert.ok(!pending, "Concurrent ACME result role operation refused");
    loss.signal.throwIfAborted();
    const frame = frameBytes({ binding, sequence: sequence + 1, operation, body });
    sequence++;
    const timer = setTimeout(() => fail(new Error("ACME result controller response timed out")), timeout);
    try {
      return await new Promise((resolve, reject) => {
        pending = { resolve, reject };
        socket.write(frame);
      });
    } finally {
      clearTimeout(timer);
      pending = undefined;
    }
  }

  function close() {
    if (closePromise) return closePromise;
    closePromise = Promise.resolve().then(async () => {
      clearInterval(interval);
      await heartbeat;
      if (pending) throw new Error("ACME controller restoration unconfirmed after interrupted operation");
      assert.equal(await exchange("close", null, CLOSE_MS), null);
    }).finally(() => {
      signal.removeEventListener("abort", abort);
      loss.abort(new Error("ACME result member role closed"));
      socket.destroy();
    });
    return closePromise;
  }
  const abort = () => { void close().catch(() => {}); };
  try {
    await once(socket, "secureConnect", { signal: AbortSignal.any([active, AbortSignal.timeout(RPC_MS)]) });
    assert.ok(peerIs(socket, controllerPin), "ACME result controller TLS pin changed");
    signal.addEventListener("abort", abort, { once: true });
    active.throwIfAborted();
    const info = await exchange("open", null, OPEN_MS);
    active.throwIfAborted();
    interval = setInterval(() => {
      if (pending || heartbeat || closePromise) return;
      heartbeat = exchange("ping", null).catch(fail).finally(() => { heartbeat = undefined; });
    }, HEARTBEAT_MS);
    interval.unref();
    return Object.freeze({ info, signal: active, close, async invoke(operation, body = null) {
      await heartbeat;
      active.throwIfAborted();
      assert.ok(!closePromise, "ACME result member role is closing");
      return exchange(operation, body);
    } });
  } catch (error) {
    signal.removeEventListener("abort", abort);
    fail(error);
    throw error;
  }
}

module.exports = { connectAcmeResultRole, fields, hash, listenAcmeResultRole };
