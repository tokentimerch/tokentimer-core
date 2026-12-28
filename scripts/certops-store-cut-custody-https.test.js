"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const { once } = require("node:events");
const { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } = require("node:fs");
const https = require("node:https");
const { tmpdir } = require("node:os");
const { dirname, join } = require("node:path");
const test = require("node:test");
const { createStoreCutCustodyHttpsServer, openStoreCutCustodyHttpsClient } =
  require("../infra/certops-adcs/store-cut-custody-https.cjs");
const { createStoreCollectorCheckpointRelay } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");
const { openStoreCalibrationRetainedFiles } = require("../infra/certops-adcs/store-calibration-retained-files.cjs");
const { createCngReceiptDiagnostic } = require("../infra/certops-adcs/store-cng-receipt-diagnostic.cjs");

const sources = ["ca", "cng", "etw", "security"];
const hash = value => createHash("sha256").update(value).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const pem = key => key.publicKey.export({ format: "pem", type: "spki" });
const spki = key => hash(key.publicKey.export({ format: "der", type: "spki" }));
const leaf = cert => hash(new X509Certificate(cert).raw);
const authority = generateKeyPairSync("ed25519");
const reviewer = generateKeyPairSync("ed25519");
const sourceKeys = Object.fromEntries(sources.map(source => [source, generateKeyPairSync("ed25519")]));
const readers = Object.fromEntries(sources.map((source, index) => [source, {
  key: pem(sourceKeys[source]), lifetimeId: String(index + 1).repeat(32), baselineSha256: hash(source + " fixture baseline"),
}]));
const host = { pid: 432, createdFileTime: "01dc8845047bc001" };
let certificates;

test.before(() => {
  const root = realpathSync.native(tmpdir());
  const directory = mkdtempSync(join(root, "tt-offhost-mtls-test-"));
  const openssl = process.env.TT_STORE_TEST_OPENSSL || "openssl";
  const run = (...args) => execFileSync(openssl, args, { cwd: directory, stdio: "pipe", windowsHide: true });
  try {
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
      "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Fixture CA",
      "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
    const ca = readFileSync(join(directory, "ca.pem"));
    certificates = Object.fromEntries(["server", "relay", "other"].map((name, index) => {
      const key = name + ".key", csr = name + ".csr", cert = name + ".pem", ext = name + ".ext";
      const usage = name === "server" ? "serverAuth\nsubjectAltName=IP:127.0.0.1" : "clientAuth";
      writeFileSync(join(directory, ext), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=" + usage + "\n");
      run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", key, "-out", csr, "-subj", "/CN=Fixture " + name);
      run("x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", String(index + 2), "-days", "2", "-sha256", "-extfile", ext, "-out", cert);
      return [name, { ca, cert: readFileSync(join(directory, cert)), key: readFileSync(join(directory, key)) }];
    }));
  } finally {
    const actual = realpathSync.native(directory);
    assert.equal(dirname(actual).toLowerCase(), root.toLowerCase());
    rmSync(actual, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  }
});

function signed(value, key = authority) {
  const receipt = wire(value);
  return { receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, key.privateKey).toString("base64") };
}

function newLease() {
  return { archiveSha256: hash("archive fixture"), collectorSha256: hash("collector fixture"),
    preparationSha256: hash("preparation fixture"), observationRunId: "1".repeat(32),
    captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000 };
}

function cut(binding, source, change = {}) {
  const evidence = Buffer.from("Synthetic " + source + " window");
  const claim = { schema: "certops-adcs-store-source-cut-v1", binding, host, source, sequence: 1,
    challenge: hash("first fixture challenge"), lifetimeId: readers[source].lifetimeId,
    previousSha256: readers[source].baselineSha256, evidenceSha256: hash(evidence), lostRecords: 0, ...change };
  return wire({ claim, ...signed(claim, sourceKeys[source]), evidenceBase64: evidence.toString("base64") });
}

async function listen(t, server) {
  t.after(async () => {
    if (server.listening) {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return "https://127.0.0.1:" + server.address().port;
}

const common = () => ({ publicKey: pem(authority), approvedSignerSha256: spki(authority),
  reviewerPublicKey: pem(reviewer), readerPublicKeys: Object.values(readers).map(reader => reader.key) });

async function fixture(t, { client = {}, reopened, stall } = {}) {
  // The transport runs over local TLS. The witness bytes, keys and storage
  // below are disposable test fixtures. No lab roles or native proofs exist.
  const binding = newLease();
  const owner = new AbortController();
  const originals = new Map();
  const nonces = [];
  const signedPackets = [];
  const retainedStore = {
    async writeAndFlush({ bytes, contentSha256, signal }) {
      if (stall) await stall(signal);
      signal.throwIfAborted();
      const receiptId = hash("fixture receipt: " + contentSha256);
      originals.set(receiptId, Buffer.from(bytes));
      return { receiptId, contentSha256, storeId: spki(authority), flushCompleted: true };
    },
    async readBack({ receiptId, nonce }) {
      nonces.push(nonce);
      const original = originals.get(receiptId);
      const bytes = reopened ? reopened(original) : Buffer.from(original);
      const record = wire({ receiptId, storeId: spki(authority), nonce, contentSha256: hash(bytes) });
      return { bytes, signature: sign(null, record, authority.privateKey) };
    },
  };
  const hosted = createStoreCutCustodyHttpsServer({ binding, signal: owner.signal, tlsIdentity: certificates.server,
    approvedRelayLeafSha256: leaf(certificates.relay.cert), ...common(), readers, retainedStore,
    signReadback(bytes) {
      signedPackets.push(JSON.parse(bytes));
      return sign(null, bytes, authority.privateKey);
    },
  });
  const origin = await listen(t, hosted.server);
  const custody = openStoreCutCustodyHttpsClient({ binding, signal: owner.signal, origin, tlsIdentity: certificates.relay,
    approvedCustodyLeafSha256: leaf(certificates.server.cert), ...common(), ...client });
  t.after(() => { custody.close(); hosted.close(); });
  return { binding, owner, hosted, custody, originals, nonces, signedPackets, options: { signal: owner.signal } };
}

// Keep the real sockets, pins and signed messages. Only the success case uses
// a controlled clock so scheduling 16 TLS handshakes cannot race the deadline.
// This checks protocol behavior. Measure real latency separately on the host.
function useCheckpointClock(t) {
  const start = Date.now();
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: start });
  t.mock.method(performance, "now", () => Date.now() - start);
  // AbortSignal.timeout uses an internal timer outside node:test's clock.
  const timeout = AbortSignal.timeout;
  t.mock.method(AbortSignal, "timeout", ms => {
    if (ms !== 320) return timeout(ms);
    const controller = new AbortController();
    setTimeout(() => controller.abort(new DOMException("Cut deadline elapsed", "TimeoutError")), ms);
    return controller.signal;
  });
}

test("the original relay uses mTLS custody with exact evidence and fresh signed challenges for two checkpoints", { timeout: 15000 }, async t => {
  useCheckpointClock(t);
  const kit = await fixture(t);
  const relayReaders = Object.fromEntries(sources.map(source => [source, {
    ...readers[source], signal: new AbortController().signal,
    async read(request) {
      const bytes = Buffer.from("Synthetic " + source + " phase " + request.sequence);
      return { bytes, review: signed({ schema: "certops-adcs-store-source-cut-v1", ...request,
        evidenceSha256: hash(bytes), lostRecords: 0 }, sourceKeys[source]) };
    },
    async verifyEvidence(bytes, request) {
      return bytes.toString() === "Synthetic " + source + " phase " + request.sequence;
    },
  }]));
  const relay = createStoreCollectorCheckpointRelay({ binding: kit.binding, custody: kit.custody, readers: relayReaders,
    reviewerPublicKey: pem(reviewer), signal: kit.owner.signal, signCheckpoint(bytes) {
      t.mock.timers.tick(319);
      return sign(null, bytes, reviewer.privateKey);
    } });
  for (const sequence of [1, 2]) {
    const challenge = hash("Synthetic checkpoint " + sequence);
    const { receipt, signature } = await relay.respond({ type: "checkpoint", binding: kit.binding, host, challenge });
    t.mock.timers.tick(1);
    const verified = readSignedReview({ receiptBase64: receipt, signatureBase64: signature, publicKey: pem(reviewer) });
    assert.equal(verified.challenge, challenge);
    assert.equal(verified.sources.length, 4);
    assert.ok(verified.sources.every(source => source.sequence === sequence));
  }
  assert.equal(kit.originals.size, 8);
  assert.equal(new Set(kit.nonces).size, 8);
  const packets = kit.signedPackets.filter(packet => packet.schema === "certops-adcs-store-cut-transport-v1");
  assert.equal(packets.length, 16);
  assert.equal(new Set(packets.map(packet => packet.nonce)).size, 16);
  assert.ok(packets.every(packet => packet.host.pid === host.pid && packet.host.createdFileTime === host.createdFileTime));
  assert.equal(relay.signal.aborted, false);
  kit.custody.close();
  assert.equal(kit.owner.signal.aborted, false);
  assert.equal(relay.signal.aborted, true);
});

test("rejects a wrong custody TLS leaf and a different CA-valid relay leaf before writing", async t => {
  for (const client of [{ approvedCustodyLeafSha256: hash("wrong fixture leaf") }, { tlsIdentity: certificates.other }]) {
    const kit = await fixture(t, { client });
    await assert.rejects(kit.custody.writeAndFlush(cut(kit.binding, "security"), kit.options));
    assert.equal(kit.originals.size, 0);
    assert.equal(kit.custody.signal.aborted, true);
  }
});

test("durable calibration custody reopens separate native and terminal bytes after checkpoint failure",
  { skip: process.platform !== "linux" }, async t => {
    const binding = newLease();
    const member = createCngReceiptDiagnostic("member", binding.observationRunId);
    const controller = createCngReceiptDiagnostic("controller", binding.observationRunId);
    const owner = new AbortController();
    const directory = mkdtempSync(join(realpathSync.native(tmpdir()), "tt-calibration-evidence-"));
    chmodSync(directory, 0o700);
    t.after(() => {
      assert.equal(dirname(realpathSync.native(directory)), realpathSync.native(tmpdir()));
      rmSync(directory, { recursive: true });
    });
    const signReadback = bytes => sign(null, bytes, authority.privateKey);
    const fileTrace = [], serverTrace = [], clientTrace = [];
    const storage = await openStoreCalibrationRetainedFiles({ directory, binding, storeId: spki(authority), signReadback,
      diagnostic: controller, trace: entry => fileTrace.push(entry) });
    const hosted = createStoreCutCustodyHttpsServer({ binding, signal: owner.signal, tlsIdentity: certificates.server,
      approvedRelayLeafSha256: leaf(certificates.relay.cert), ...common(), readers, retainedStore: storage.cuts,
      calibrationStorage: storage, signReadback, diagnostic: controller, trace: entry => serverTrace.push(entry),
      retainControllerDiagnostic: (phase, signal) =>
        storage.retainCngDiagnostic("controller", { ...controller.snapshot(), phase }, signal) });
    const origin = await listen(t, hosted.server);
    const custody = openStoreCutCustodyHttpsClient({ binding, signal: owner.signal, origin, tlsIdentity: certificates.relay,
      approvedCustodyLeafSha256: leaf(certificates.server.cert), ...common(), calibration: true,
      diagnostic: member, trace: entry => clientTrace.push(entry) });
    t.after(() => { custody.close(); hosted.close(); });
    const options = { signal: owner.signal };
    const native = Buffer.from("exact startup bytes fixture");
    const retained = await custody.native.writeAndFlush({ bytes: native, contentSha256: hash(native), ...options });
    const reopened = await custody.native.readBack({ receiptId: retained.receiptId, nonce: hash("fresh challenge"),
      maxBytes: 1024, ...options });
    assert.deepEqual(reopened.bytes, native);
    const bookmark = wire({ Bookmark: "same starting cursor", RawXML: "", Record: null });
    const delivery = { bytes: bookmark, contentSha256: hash(bookmark), ...options };
    const cngReceipt = await custody.audit.cng.writeAndFlush(delivery);
    const cngRequest = clientTrace.find(entry => entry.event === "sending");
    assert.equal(cngRequest.contentSha256, delivery.contentSha256);
    assert.ok(serverTrace.some(entry => entry.event === "decoded" && entry.nonce === cngRequest.nonce &&
      entry.requestSha256 === cngRequest.requestSha256));
    assert.deepEqual(fileTrace.filter(entry => entry.receiptId === cngReceipt.receiptId).map(entry => entry.step),
      ["file-open", "file-write", "file-sync", "directory-open", "directory-sync"]);
    await assert.rejects(custody.audit.cng.writeAndFlush(delivery), { step: "receipt-flush-no-response" });
    const failedRequest = clientTrace.findLast(entry => entry.event === "sending");
    assert.ok(serverTrace.some(entry => entry.event === "failed" && entry.nonce === failedRequest.nonce &&
      entry.code === "EEXIST"));
    const securityReceipt = await custody.audit.security.writeAndFlush(delivery);
    assert.notEqual(cngReceipt.receiptId, securityReceipt.receiptId);
    for (const [role, receipt] of [["cng", cngReceipt], ["security", securityReceipt]]) {
      const readRequest = { receiptId: receipt.receiptId, nonce: hash("audit " + role), maxBytes: 1024, ...options };
      assert.deepEqual((await custody.audit[role].readBack(readRequest)).bytes, bookmark);
      assert.deepEqual(readFileSync(join(directory, "native-" + receipt.receiptId + ".bin")), bookmark);
      await assert.rejects(storage.native.readBack(readRequest), /Original durable calibration bytes changed/);
      const other = role === "cng" ? "security" : "cng";
      await assert.rejects(storage.audit[other].readBack(readRequest), /Original durable calibration bytes changed/);
    }
    await assert.rejects(storage.audit.cng.writeAndFlush(delivery), { code: "EEXIST" });
    await custody.armReaders(readers, options);
    for (const source of sources) {
      const bytes = cut(binding, source);
      const id = await custody.writeAndFlush(bytes, options);
      assert.deepEqual((await custody.readBack(id, options)).bytes, bytes);
    }
    await assert.rejects(custody.writeAndFlush(cut(binding, "security"), options));
    assert.equal(custody.signal.aborted, true);
    assert.equal(hosted.signal.aborted, false);
    const proof = wire({ schema: "certops-adcs-store-original-process-drainage-v1",
      candidateArchiveSha256: binding.archiveSha256, captureId: binding.captureId, observationRunId: binding.observationRunId,
      interruptionFileTime: "01dc8845047bc010", handles: { host }, etw: "terminal fixture" });
    const id = await custody.retention.writeAndFlush(proof, options);
    assert.notEqual(id, retained.receiptId);
    assert.deepEqual(readFileSync(join(directory, "drainage-" + id + ".bin")), proof);
    assert.deepEqual(await custody.retention.readBack(id, options), { bytes: proof, signature: signReadback(proof) });
    await assert.rejects(custody.retention.readBack(id, options));

    custody.close();
    const reporterOptions = { binding, signal: owner.signal, origin, ...common(), calibration: true,
      approvedCustodyLeafSha256: leaf(certificates.server.cert) };
    const reporter = openStoreCutCustodyHttpsClient({ ...reporterOptions, tlsIdentity: certificates.relay });
    const foreign = openStoreCutCustodyHttpsClient({ ...reporterOptions, tlsIdentity: certificates.other });
    const wrongRun = openStoreCutCustodyHttpsClient({ ...reporterOptions, tlsIdentity: certificates.relay,
      binding: { ...binding, observationRunId: "3".repeat(32) } });
    t.after(() => { reporter.close(); foreign.close(); wrongRun.close(); });
    const failure = { ...member.snapshot(), phase: "audit-readers" };
    const memberFile = join(directory, "cng-diagnostic-member.json");
    const controllerFile = join(directory, "cng-diagnostic-controller.json");
    await assert.rejects(foreign.retainCngFailure(failure, owner.signal));
    await assert.rejects(wrongRun.retainCngFailure(failure, owner.signal));
    assert.throws(() => statSync(memberFile), { code: "ENOENT" });
    assert.throws(() => statSync(controllerFile), { code: "ENOENT" });
    await reporter.retainCngFailure(failure, owner.signal);
    await assert.rejects(reporter.retainCngFailure({ ...failure, phase: "cleanup" }, owner.signal));
    const controllerFailure = { ...controller.snapshot(), phase: "audit-readers" };
    for (const [file, expected] of [[memberFile, failure], [controllerFile, controllerFailure]]) {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      const kept = readFileSync(file, "utf8");
      assert.deepEqual(JSON.parse(kept), expected);
      assert.ok(!kept.includes("RawXML") && !kept.includes(hash(bookmark)));
    }
    assert.ok(failure.events.some(event => event.step === "post-failed"));
    assert.ok(controllerFailure.events.some(event => event.step === "server-failed"));
    assert.ok(controllerFailure.events.some(event => event.step === "durable"));
    assert.ok(controllerFailure.events.some(event => event.step === "reopen-signed"));
    assert.deepEqual(new Set(controllerFailure.events.filter(event => event.step === "request-envelope-validated")
      .map(event => event.id)), new Set(failure.events.map(event => event.id)));
    const expired = await openStoreCalibrationRetainedFiles({ directory, binding: { ...binding, expiresUnixMs: Date.now() - 1 },
      storeId: spki(authority), signReadback });
    await assert.rejects(expired.retainCngDiagnostic("member", failure, owner.signal), /lease elapsed/);
  });

test("rejects foreign role, evidence, sequence and original process lifetime on the actual socket", async t => {
  for (const change of [{ lifetimeId: "f".repeat(32) }, { sequence: 2 }, { evidenceSha256: hash("foreign bytes") }]) {
    const kit = await fixture(t);
    await assert.rejects(kit.custody.writeAndFlush(cut(kit.binding, "ca", change), kit.options));
    assert.equal(kit.originals.size, 0);
    assert.ok(kit.hosted.signal.aborted);
  }
  const substituted = await fixture(t);
  const frame = JSON.parse(cut(substituted.binding, "ca"));
  const wrongSigner = wire({ ...frame, ...signed(frame.claim, sourceKeys.security) });
  await assert.rejects(substituted.custody.writeAndFlush(wrongSigner, substituted.options));
  assert.equal(substituted.originals.size, 0);
  const kit = await fixture(t);
  const original = cut(kit.binding, "ca");
  const id = await kit.custody.writeAndFlush(original, kit.options);
  assert.deepEqual((await kit.custody.readBack(id, kit.options)).bytes, original);
  const recycledPid = { ...host, createdFileTime: "01dc8845047bc002" };
  await assert.rejects(kit.custody.writeAndFlush(cut(kit.binding, "security", { host: recycledPid }), kit.options));
  assert.equal(kit.originals.size, 1);
});

test("validly signed changed backing-store bytes cannot be returned as the original retained cut", async t => {
  const kit = await fixture(t, { reopened(value) {
    const cut = JSON.parse(value);
    cut.evidenceBase64 = Buffer.from("other original-shaped fixture").toString("base64");
    return wire(cut);
  } });
  const id = await kit.custody.writeAndFlush(cut(kit.binding, "security"), kit.options);
  await assert.rejects(kit.custody.readBack(id, kit.options));
  assert.ok(kit.hosted.signal.aborted);
  assert.ok(kit.custody.signal.aborted);
});

test("a stale signature from a CA-valid pinned TLS peer cannot satisfy the requested nonce", async t => {
  const binding = newLease();
  const owner = new AbortController().signal;
  const server = https.createServer({ ...certificates.server, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3" },
    async (request, response) => {
      const buffers = [];
      for await (const chunk of request) buffers.push(chunk);
      const { body } = JSON.parse(Buffer.concat(buffers));
      const reply = { receiptId: hash("fixture receipt") };
      const envelope = wire({ reply, ...signed({ schema: "certops-adcs-store-cut-transport-v1", binding,
        route: request.url, nonce: hash("old fixture challenge"), host,
        requestSha256: hash(wire(body)), responseSha256: hash(wire(reply)) }) });
      response.writeHead(200, { "content-type": "application/json", "content-length": envelope.length });
      response.end(envelope);
    });
  const origin = await listen(t, server);
  const options = { binding, signal: owner, origin, tlsIdentity: certificates.relay,
    approvedCustodyLeafSha256: leaf(certificates.server.cert), ...common() };
  assert.throws(() => openStoreCutCustodyHttpsClient({ ...options, reviewerPublicKey: pem(authority) }), /signer must be distinct/);
  const custody = openStoreCutCustodyHttpsClient(options);
  t.after(() => custody.close());
  await assert.rejects(custody.writeAndFlush(cut(binding, "etw"), { signal: owner }), /fresh challenge/);
  assert.ok(custody.signal.aborted);
});

test("a never-completed off-host store operation revokes the client by the original cut deadline", async t => {
  const kit = await fixture(t, { stall: () => new Promise(() => {}) });
  const timeout = t.mock.method(AbortSignal, "timeout", { times: 1 });
  await assert.rejects(kit.custody.writeAndFlush(cut(kit.binding, "cng"), kit.options), { name: "TimeoutError" });
  assert.equal(timeout.mock.calls[0].arguments[0], 320);
  assert.ok(timeout.mock.calls[0].result.aborted);
  assert.equal(kit.originals.size, 0);
  assert.ok(kit.custody.signal.aborted);
  await assert.rejects(kit.custody.writeAndFlush(cut(kit.binding, "cng"), kit.options));
});

test("native audit write distinguishes local response and receipt failures over the pinned mTLS connection", async t => {
  const binding = newLease();
  const owner = new AbortController().signal;
  const requestBytes = Buffer.from("synthetic native audit delivery");
  const contentSha256 = hash(requestBytes);
  const expected = [
    "no-response", "http-status", "response-format", "response-proof", "write-reply", "window",
  ];
  for (const step of expected) {
    await t.test(step, async t => {
      const server = https.createServer({ ...certificates.server, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3" },
        async (request, response) => {
          const chunks = [];
          for await (const chunk of request) chunks.push(chunk);
          assert.equal(request.url, "/v1/store-native/write");
          const { nonce, body } = JSON.parse(Buffer.concat(chunks));
          assert.equal(body.auditSource, "cng");
          assert.equal(body.contentSha256, contentSha256);
          if (step === "no-response") return response.destroy();
          if (step === "http-status") return response.writeHead(503).end();
          if (step === "window") return;
          const reply = { receiptId: hash("fixture receipt"), contentSha256, storeId: spki(authority), flushCompleted: false };
          const claim = { schema: "certops-adcs-store-cut-transport-v1", binding, route: request.url, nonce,
            host: null, requestSha256: hash(wire(body)), responseSha256: hash(wire(reply)) };
          if (step === "response-proof") claim.nonce = hash("a previous unrelated request");
          const envelope = step === "response-format" ? wire({ unexpected: true }) : wire({ reply, ...signed(claim) });
          response.writeHead(200, { "content-type": "application/json", "content-length": envelope.length });
          response.end(envelope);
        });
      const origin = await listen(t, server);
      const custody = openStoreCutCustodyHttpsClient({ binding, signal: owner, origin, tlsIdentity: certificates.relay,
        approvedCustodyLeafSha256: leaf(certificates.server.cert), ...common(), calibration: true });
      t.after(() => custody.close());
      await assert.rejects(custody.audit.cng.writeAndFlush({ bytes: requestBytes, contentSha256, signal: owner }),
        error => error.step === "receipt-flush-" + step);
    });
  }
});
