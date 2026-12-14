"use strict";
// In-memory software TLS and loopback transport only. No Windows service,
// certificate store, native CA, signed job or result acceptance is qualified.
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const {
  serializeCanonical,
} = require("../packages/contracts/certops/canonical-json.cjs");
const subject = require("../tests/e2e/helpers/certops-adcs-result-gateway");
test("gateway accepts the exact provisioned AD CS API origin", () => {
  const source = fs.readFileSync(
    path.join(__dirname, "../infra/certops-adcs/run-windows-tests.ps1"),
    "utf8",
  );
  const match = /\$env:CERTOPS_ADCS_API_URL='([^']+)'/.exec(source);
  assert.ok(match, "Actual guest API origin must be declared");
  const identity = subject.upstreamIdentity(match[1], softwareTls().cert);
  assert.ok(identity);
  assert.throws(() =>
    subject.upstreamIdentity("https://10.64.0.5", softwareTls().cert),
  );
});
function der(tag, ...parts) {
  const bytes = Buffer.concat(
    parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))),
  );
  let length = Buffer.from([bytes.length]);
  if (bytes.length >= 128) {
    let hex = bytes.length.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    const encoded = Buffer.from(hex, "hex");
    length = Buffer.concat([Buffer.from([128 + encoded.length]), encoded]);
  }
  return Buffer.concat([Buffer.from([tag]), length, bytes]);
}
const seq = (...parts) => der(0x30, ...parts);
function softwareTls(ip = [127, 0, 0, 1]) {
  const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const algorithm = Buffer.from("300d06092a864886f70d01010b0500", "hex");
  const name = seq(
    der(
      0x31,
      seq(
        Buffer.from("0603550403", "hex"),
        der(0x0c, Buffer.from("PUBLIC loopback software fixture")),
      ),
    ),
  );
  const time = (ms) =>
    der(
      0x18,
      Buffer.from(
        new Date(ms)
          .toISOString()
          .replace(/[-:]/g, "")
          .replace("T", "")
          .replace(/\.\d{3}Z$/, "Z"),
      ),
    );
  const tbs = seq(
    Buffer.from("a003020102020101", "hex"),
    algorithm,
    name,
    seq(time(Date.now() - 86400000), time(Date.now() + 86400000)),
    name,
    keys.publicKey.export({ format: "der", type: "spki" }),
    der(
      0xa3,
      seq(
        seq(
          Buffer.from("0603551d130101ff", "hex"),
          der(0x04, seq(Buffer.from("0101ff", "hex"))),
        ),
        seq(
          Buffer.from("0603551d11", "hex"),
          der(0x04, seq(der(0x87, Buffer.from(ip)))),
        ),
      ),
    ),
  );
  const cert = seq(
    tbs,
    algorithm,
    der(0x03, Buffer.from([0]), crypto.sign("sha256", tbs, keys.privateKey)),
  );
  return {
    key: keys.privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: Buffer.from(new crypto.X509Certificate(cert).toString()),
  };
}
const tlsFixture = softwareTls();
const jobId = "11111111-1111-4111-8111-111111111111",
  claimId = "22222222-2222-4222-8222-222222222222";
const claimRoute = "/api/v1/certops/agent/jobs/claim";
async function upstream(statusCode = 200, reply = () => '{"softwareTransport":true}', identity = tlsFixture) {
  const received = [],
    sockets = new Set();
  const server = https.createServer(identity, (request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", async () => {
      received.push({ path: request.url, bytes: Buffer.concat(chunks) });
      response
        .writeHead(statusCode, { "content-type": "application/json" })
        .end(await reply(request.url));
    });
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `https://127.0.0.1:${server.address().port}/`,
    received,
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      );
    },
  };
}
test("only explicit owned HTTPS origins and a currently valid public server certificate are admitted", () => {
  subject.upstreamIdentity("https://10.64.0.6:3443/", tlsFixture.cert);
  for (const url of [
    "http://10.64.0.6:3443/",
    "https://example.test/",
    "https://10.64.0.6/other",
    "https://user:password@10.64.0.6/",
    "https://10.64.0.6/?x=1",
    "https://10.64.0.6/#x",
  ])
    assert.throws(() => subject.upstreamIdentity(url, tlsFixture.cert));
});
test("claim admission is held before ownership; evidence is forwarded while only the exact original result receives503", async () => {
  const remote = await upstream();
  let registered, gateway;
  const post = (path, bytes) =>
    fetch(gateway.agentUrl + path, {
      method: "POST",
      body: bytes,
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(5000),
    });
  try {
    gateway = await subject.startOwnedResultGateway({
      upstreamUrl: remote.url,
      upstreamCertificate: tlsFixture.cert,
      onCreated: (r) => {
        registered = r;
        assert.equal(r.hasLiveResource(), true);
      },
    });
    assert.equal(registered, gateway);
    assert.equal(
      (await post("/api/v1/certops/agent/jobs/claim", "{}")).status,
      503,
    );
    assert.equal(remote.received.length, 0);
    gateway.selectJob(jobId);
    assert.equal(
      (await post("/api/v1/certops/agent/jobs/claim", "{}")).status,
      200,
    );
    const original = Buffer.from(
      JSON.stringify({
        messageType: "result",
        body: { jobId, claimId },
        signature: "PUBLIC software bytes",
      }) + "\n",
    );
    assert.equal(
      (await post("/api/v1/certops/agent/jobs/results", original)).status,
      503,
    );
    assert.throws(() =>
      gateway.bindClaim("33333333-3333-4333-8333-333333333333"),
    );
    gateway.bindClaim(claimId);
    const evidence = Buffer.from(
      JSON.stringify({ messageType: "evidence", body: { jobId, claimId } }),
    );
    assert.equal(
      (await post("/api/v1/certops/agent/jobs/results", evidence)).status,
      200,
    );
    assert.ok(remote.received.at(-1).bytes.equals(evidence));
    gateway.restoreDelivery();
    assert.equal(
      (await post("/api/v1/certops/agent/jobs/results", original)).status,
      200,
    );
    assert.ok(remote.received.at(-1).bytes.equals(original));
    assert.deepEqual(gateway.observation(), {
      refusedResults: 1,
      forwardedResults: 1,
      mismatchedResults: 0,
      deliveryRestored: true,
      gatewayHealthy: true,
    });
    assert.equal(
      (await post("/api/v1/workspaces/foreign/certops/jobs", "{}")).status,
      404,
    );
    assert.equal(
      (await post("/api/v1/certops/agent/heartbeat?other=1", "{}")).status,
      404,
    );
  } finally {
    if (gateway) await gateway.close();
    await remote.close();
  }
  assert.equal(registered.hasLiveResource(), false);
});
test("an untrusted TLS endpoint never receives the original agent body", async () => {
  const remote = await upstream(),
    wrong = softwareTls();
  let gateway;
  try {
    gateway = await subject.startOwnedResultGateway({
      upstreamUrl: remote.url,
      upstreamCertificate: wrong.cert,
      onCreated: () => {},
    });
    const response = await fetch(
      gateway.agentUrl + "/api/v1/certops/agent/heartbeat",
      {
        method: "POST",
        body: '{"PUBLIC":"not forwarded"}',
        signal: AbortSignal.timeout(5000),
      },
    );
    assert.equal(response.status, 502);
    assert.equal(remote.received.length, 0);
  } finally {
    if (gateway) await gateway.close();
    await remote.close();
  }
});

function postResult(gateway, body, signature, outboxPassId) {
  return fetch(gateway.agentUrl + "/api/v1/certops/agent/jobs/results", {
    method: "POST",
    headers: { "content-type": "application/json", ...(outboxPassId && { "x-certops-outbox-pass-id": outboxPassId }) },
    body: JSON.stringify({ messageType: "result", body, signature }),
    signal: AbortSignal.timeout(5000),
  });
}

function postClaim(gateway, bytes = '{"messageType":"claim","body":{"maxJobs":1}}') {
  return fetch(gateway.agentUrl + claimRoute, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: bytes,
    signal: AbortSignal.timeout(5000),
  });
}

test("one proof claim is held through committed readback and arms the result fault before exact-byte delivery", async () => {
  const empty = Buffer.from('{\n  "jobs": [], "logStreams": []\n}\n');
  const job = { jobId, claimId };
  const active = Buffer.from(JSON.stringify({ jobs: [{
    envelopeVersion: 2,
    payloadB64: Buffer.from(JSON.stringify(job)).toString("base64"),
    signatureB64: "signed software transport fixture",
  }], logStreams: [{ enabled: false }] }, null, 3) + "\n");
  const sending = Promise.withResolvers(), upstreamRelease = Promise.withResolvers();
  const reading = Promise.withResolvers(), readback = Promise.withResolvers();
  const completedAt = new Date().toISOString();
  const outboxPassId = "ab".repeat(16);
  let polls = 0, reads = 0, gateway;
  const remote = await upstream(200, async path => {
    if (path !== claimRoute) return JSON.stringify({ ok: true, jobId, status: "succeeded", completedAt });
    if (++polls === 1) return empty;
    sending.resolve();
    await upstreamRelease.promise;
    return active;
  });
  try {
    gateway = await subject.startOwnedResultGateway({
      upstreamUrl: remote.url,
      upstreamCertificate: tlsFixture.cert,
      onCreated: () => {},
    });
    gateway.selectPostCommitJob(jobId, async observed => {
      assert.deepEqual(observed, job);
      reads++;
      reading.resolve();
      await readback.promise;
    });
    assert.equal((await postClaim(gateway, '{"messageType":"claim","body":{"maxJobs":2}}')).status, 409);
    assert.equal(remote.received.length, 0);
    assert.deepEqual(Buffer.from(await (await postClaim(gateway)).arrayBuffer()), empty);
    assert.equal(reads, 0);

    const request = Buffer.from('{\n  "messageType":"claim","body":{"maxJobs":1},"signature":"original bytes"\n}\n');
    let headersDelivered = false;
    const first = postClaim(gateway, request).then(reply => {
      headersDelivered = true;
      return reply;
    });
    const unexpectedDelivery = first.then(() => assert.fail("The proof claim escaped before commit readback"));
    await Promise.race([sending.promise, unexpectedDelivery]);
    assert.equal((await postClaim(gateway)).status, 503);
    upstreamRelease.resolve();
    await Promise.race([reading.promise, unexpectedDelivery]);
    assert.equal(headersDelivered, false);
    assert.equal((await postClaim(gateway)).status, 503);
    assert.equal((await postResult(gateway, { ...job, status: "succeeded" }, "early")).status, 503);
    assert.equal(remote.received.length, 2);
    readback.resolve();
    const reply = await first;
    assert.equal(reply.status, 200);
    assert.deepEqual(Buffer.from(await reply.arrayBuffer()), active);
    assert.deepEqual(remote.received[1].bytes, request);
    assert.equal(reads, 1);
    assert.equal((await postClaim(gateway)).status, 503);

    assert.equal((await postResult(gateway, { ...job, status: "succeeded" }, "missing pass")).status, 409);
    assert.equal(remote.received.length, 2);
    const rejected = assert.rejects(postResult(gateway, { ...job, status: "succeeded" }, "original", outboxPassId), /fetch failed/);
    const bound = performance.now() + 3000;
    while (!gateway.postCommitResponse() && performance.now() < bound) await delay(5);
    const receipt = gateway.postCommitResponse();
    assert.equal(receipt?.claimId, claimId);
    assert.equal(receipt.outboxPassId, outboxPassId);
    assert.equal(receipt.completedAt, completedAt);
    gateway.losePostCommitAcknowledgement(receipt);
    await rejected;
    gateway.restoreDelivery();
    assert.equal((await postClaim(gateway)).status, 503);
    assert.equal(polls, 2);
  } finally {
    upstreamRelease.resolve();
    readback.resolve();
    if (gateway) await gateway.close();
    await remote.close();
  }
});

test("foreign, batched or unconfirmed claims are never delivered or followed by another forwarded claim", async t => {
  const job = { jobId, claimId, signature: "signed software transport fixture" };
  const scenarios = [
    { name: "foreign job", jobs: [{ ...job, jobId: claimId }], expectedReads: 0 },
    { name: "second job in a claim", jobs: [job, job], expectedReads: 0 },
    { name: "claim readback rejected", jobs: [job], expectedReads: 1 },
  ];
  for (const { name, jobs, expectedReads } of scenarios) {
    await t.test(name, async () => {
      const remote = await upstream(200, () => JSON.stringify({ jobs, logStreams: [] }));
      let gateway, reads = 0;
      try {
        gateway = await subject.startOwnedResultGateway({
          upstreamUrl: remote.url,
          upstreamCertificate: tlsFixture.cert,
          onCreated: () => {},
        });
        gateway.selectPostCommitJob(jobId, async () => {
          reads++;
          throw new Error("Claim identity changed in the durable readback");
        });
        const reply = await postClaim(gateway);
        assert.equal(reply.status, 409);
        assert.equal(await reply.text(), "");
        assert.equal(gateway.postCommitResponse(), null);
        assert.equal((await postClaim(gateway)).status, 404);
        assert.equal(remote.received.length, 1);
        assert.equal(reads, expectedReads);
      } finally {
        if (gateway) await gateway.close();
        await remote.close();
      }
    });
  }
});

test("one acknowledged upstream result can lose its response and only the same result can be retried", async () => {
  const remote = await upstream();
  let gateway;
  const body = { jobId, claimId, status: "succeeded" };
  try {
    gateway = await subject.startOwnedResultGateway({
      upstreamUrl: remote.url,
      upstreamCertificate: tlsFixture.cert,
      onCreated: () => {},
    });
    assert.throws(() => gateway.armPostCommitAcknowledgementLoss());
    gateway.selectJob(jobId);
    gateway.bindClaim(claimId);
    gateway.armPostCommitAcknowledgementLoss();
    assert.equal(
      (await postResult(gateway, { ...body, claimId: jobId }, "foreign")).status,
      409,
    );
    assert.equal(
      (await postResult(gateway, { ...body, status: "failed" }, "failed")).status,
      409,
    );
    assert.equal(remote.received.length, 0);
    let settled = false;
    const first = postResult(gateway, body, "first").finally(() => {
      settled = true;
    });
    const refused = assert.rejects(first, /fetch failed/);
    const bound = performance.now() + 3000;
    while (!gateway.postCommitResponse() && performance.now() < bound) {
      await delay(5);
    }
    const checkpoint = gateway.postCommitResponse();
    assert.deepEqual(checkpoint, {
      jobId,
      claimId,
      resultSha256: crypto
        .createHash("sha256")
        .update(serializeCanonical(body))
        .digest("hex"),
      upstreamStatus: 200,
    });
    assert.equal(settled, false, "The original caller must have received no HTTP response");
    assert.equal(remote.received.length, 1);
    assert.throws(() => gateway.restoreDelivery());
    assert.throws(() =>
      gateway.losePostCommitAcknowledgement({ ...checkpoint, claimId: jobId }),
    );
    gateway.losePostCommitAcknowledgement(checkpoint);
    await refused;
    assert.throws(() => gateway.losePostCommitAcknowledgement(checkpoint));
    assert.equal((await postResult(gateway, body, "paused")).status, 503);
    gateway.restoreDelivery();
    assert.equal(
      (await postResult(gateway, { ...body, extra: "changed" }, "changed")).status,
      409,
    );
    assert.equal(
      (await postResult(gateway, { status: "succeeded", claimId, jobId }, "new signature")).status,
      200,
    );
    assert.deepEqual(
      remote.received.map(({ bytes }) => JSON.parse(bytes).signature),
      ["first", "new signature"],
    );
    assert.equal(gateway.observation().forwardedResults, 1);
  } finally {
    if (gateway) await gateway.close();
    await remote.close();
  }
});

test("an upstream refusal cannot become a post-commit acknowledgement loss checkpoint", async () => {
  const remote = await upstream(409);
  let gateway;
  try {
    gateway = await subject.startOwnedResultGateway({
      upstreamUrl: remote.url,
      upstreamCertificate: tlsFixture.cert,
      onCreated: () => {},
    });
    gateway.selectJob(jobId);
    gateway.bindClaim(claimId);
    gateway.armPostCommitAcknowledgementLoss();
    await assert.rejects(
      postResult(gateway, { jobId, claimId, status: "succeeded" }, "refused"),
      /fetch failed/,
    );
    assert.equal(remote.received.length, 1);
    assert.equal(gateway.postCommitResponse(), null);
    assert.throws(() => gateway.restoreDelivery());
  } finally {
    if (gateway) await gateway.close();
    await remote.close();
  }
});


test("proof-only ingress preserves controller TLS and refuses unapproved routes before forwarding", async () => {
  const { renderProofOnlyIngress, withProofOnlyIngress, runProtectedAdcsStoreProofOnly } = require("../tests/e2e/helpers/certops-adcs-proof-only-ingress");
  const { openOriginalProofDrainage } = require("../tests/e2e/helpers/certops-adcs-proof-only-drainage");
  const { prepareOriginalStoreDrainage } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");
  assert.throws(() => runProtectedAdcsStoreProofOnly({ ingress: { enabled: true } }), /signed proof-only observer required/);
  assert.throws(() => runProtectedAdcsStoreProofOnly({ ingress: { enabled: true }, withOriginalObserver() {} }), /native custody required/);
  const role = softwareTls([10, 64, 0, 6]);
  const remote = await upstream(200, () => '{"jobs":[]}', role);
  try {
    const port = Number(new URL(remote.url).port);
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const nativeKey = crypto.generateKeyPairSync("ed25519");
    const digest = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
    const stockScript = fs.readFileSync(path.join(__dirname, "../infra/certops-adcs/control-plane.sh"), "utf8");
    const original = Buffer.from(/<<'NGINX'\r?\n([\s\S]*?)\r?\nNGINX/.exec(stockScript)[1].replace(/\r\n/g, "\n") + "\n");
    const prepared = {
      scope: "store-preparation-inputs-only", resourceGroup: "tt-certops-100-1", prepareRunId: "100", prepareAttempt: "1",
      prepareWorkflowSha: "3".repeat(40), registrationDigest: "a".repeat(64), preparationDigest: "b".repeat(64),
      controllerTlsCertificateSha256: digest(new crypto.X509Certificate(role.cert).raw),
      memberVmId: "33333333-3333-4333-8333-333333333333", expiresAt: new Date(Date.now() + 10000).toISOString(),
    };
    const replay = { workspaceId: prepared.memberVmId, enrollmentId: jobId, originalJobId: jobId, originalClaimId: claimId,
      wireAgentId: "owned-fixture", candidateArchiveSha256: "c".repeat(64), originalAttempt: 1 };
    const manifest = {
      schema: "certops-adcs-store-proof-only-ingress-v1", scope: "original-controller-transport-after-proof-admission",
      resourceGroup: prepared.resourceGroup, prepareWorkflowSha: prepared.prepareWorkflowSha, registrationSha256: prepared.registrationDigest,
      preparationSha256: prepared.preparationDigest, memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt,
      apiOrigin: "https://10.64.0.6", controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
      replay, stockConfigurationSha256: digest(original), upstreamPort: port,
    };
    const sign = (value, key = privateKey) => {
      const bytes = Buffer.from(JSON.stringify(value));
      return { receiptBase64: bytes.toString("base64"), signatureBase64: crypto.sign(null, bytes, key).toString("base64") };
    };
    const calls = [];
    let current = original, validQuiescence = true, retainedDrainage;
    let interruptedGateway;
    const controllerConfig = {
      async read() { return current; },
      async replace(before, after) {
        assert.ok(current.equals(before));
        current = after;
        calls.push("replace");
      },
      async validateAndReload() { calls.push("reload"); },
      async verifyActive(details) {
        calls.push("verify-active");
        assert.equal(digest(current), details.configurationSha256);
        assert.equal(details.controllerTlsCertificateSha256, prepared.controllerTlsCertificateSha256);
        assert.equal(details.apiOrigin, "https://10.64.0.6");
      },
      async quiesce({ approvalSha256, nonce }, signal) {
        signal.throwIfAborted();
        if (interruptedGateway) assert.equal(interruptedGateway.hasLiveResource(), false);
        calls.push("quiesce");
        return sign({
          schema: "certops-adcs-store-proof-only-ingress-quiescence-v1", approvalSha256, nonce,
          workspaceId: replay.workspaceId, memberVmId: prepared.memberVmId,
          claimFenceVerified: validQuiescence, originalServiceAndDescendantsDrained: true,
          outstandingProtectedOperations: 0, claimFenceSha256: "d".repeat(64),
          processDrainageSha256: retainedDrainage ? digest(retainedDrainage) : "e".repeat(64),
          ...(retainedDrainage && { processDrainageReceiptId: "f".repeat(64) }),
        }, nativeKey.privateKey);
      },
      async verifyStock(details) {
        calls.push("verify-stock");
        assert.ok(current.equals(original));
        assert.equal(digest(current), details.configurationSha256);
      },
    };
    const params = { enabled: true, approval: sign(manifest), approvalPublicKey: publicKey.export({ format:"pem",type:"spki" }),
      prepared, replay, controllerCertificate: role.cert, controllerConfig,
      nativePublicKey: nativeKey.publicKey.export({ format:"pem",type:"spki" }), signal: new AbortController().signal };
    await assert.rejects(withProofOnlyIngress({ ...params, enabled: false }, assert.fail), /disabled/);
    await assert.rejects(withProofOnlyIngress({ ...params, approval: sign({ ...manifest, expiresAt: new Date().toISOString() }) },
      assert.fail), /another live campaign/);
    await assert.rejects(withProofOnlyIngress({ ...params, controllerCertificate: tlsFixture.cert }, assert.fail), /SAN/);
    assert.deepEqual(calls, []);
    assert.throws(() => renderProofOnlyIngress(original, { gatewayPort: "5;unsafe", upstreamPort: port, approvalSha256: "a".repeat(64) }));
    assert.throws(() => renderProofOnlyIngress(original, { gatewayPort: port, upstreamPort: port, approvalSha256: "a".repeat(64) }));
    await assert.rejects(withProofOnlyIngress(params, async ({ resultGateway }) => {
      const activeText = current.toString();
      assert.ok(activeText.includes("listen 10.64.0.6:443 ssl;"));
      assert.ok(activeText.includes("listen 127.0.0.1:" + port + " ssl;"));
      assert.equal((activeText.match(/ssl_certificate \/etc\/ttqualification\/api.pem;/g) ?? []).length, 2);
      assert.ok(activeText.includes("location = /api/v1/certops/agent/jobs/claim"));
      assert.ok(activeText.includes("if ($request_method != POST) { return 405; }"));
      assert.ok(activeText.includes("if ($request_uri != /api/v1/certops/agent/jobs/results) { return 400; }"));
      assert.throws(() => resultGateway.selectJob(jobId), /post-commit/);
      resultGateway.selectPostCommitJob(jobId, () => assert.fail("No authorized job should be present in this fixture"));
      const send = (pathname, method, body) => fetch(resultGateway.agentUrl + pathname, { method, body });
      const body = JSON.stringify({ workspaceId: replay.workspaceId, agentId: replay.wireAgentId,
        messageType: "claim", body: { maxJobs: 1 } });
      assert.equal((await send(claimRoute, "GET")).status, 404);
      assert.equal((await send(claimRoute + "?other", "POST", body)).status, 404);
      assert.equal((await send("/api/v1/certops/agent/register", "POST", body)).status, 404);
      assert.equal((await send(claimRoute, "POST", body.replace("owned-fixture", "foreign-fixture"))).status, 409);
      assert.equal(remote.received.length, 0);
      assert.equal((await send(claimRoute, "POST", body)).status, 200);
      assert.equal(remote.received.length, 1);
      assert.deepEqual(remote.received[0].bytes, Buffer.from(body));
      throw new Error("fixture exercises restoration after an interrupted run");
    }), /exercises restoration/);
    assert.deepEqual(calls, ["replace", "reload", "verify-active", "quiesce", "replace", "reload", "verify-stock"]);
    assert.ok(current.equals(original));

    const at = new Date(Date.now() - 10_000).toISOString();
    const ticks = (BigInt(Date.parse(at)) + 11644473600000n) * 10000n;
    const ft = offset => (ticks + BigInt(offset)).toString(16).padStart(16, "0");
    const host = { pid: 300, createdFileTime: ft(0) };
    const worker = { pid: 400, createdFileTime: ft(1) };
    const hostImage = { ...host, image: "C:\\fixture\\host.exe" };
    const workerImage = { ...worker, image: "C:\\fixture\\node.exe" };
    const trace = { observationRunId: "a".repeat(32), sessionGuid: prepared.memberVmId,
      computer: "owned-member", afterOrdinal: "10" };
    const captureId = "b".repeat(32);
    const candidateArchiveSha256 = replay.candidateArchiveSha256;
    const event = (id, ordinal, process, sequence, parentPid = 0, parentProcessSequence = "0") => ({
      provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: trace.computer, id, recordId: String(ordinal),
      fields: { ...process, processSequence: sequence, parentPid, parentProcessSequence },
    });
    retainedDrainage = prepareOriginalStoreDrainage({ trace, captureId, candidateArchiveSha256,
      serviceProcess: { ...host, created: at },
      witness: { type: "exits", captureId, observationRunId: trace.observationRunId, candidateArchiveSha256,
        interruptionFileTime: ft(2), handles: { host: { ...hostImage, exitedFileTime: ft(5) },
          worker: { ...workerImage, exitedFileTime: ft(4) } } },
      etw: { ...trace, throughOrdinal: "14", loss: { events: 0, realtimeBuffers: 0, logBuffers: 0 }, finalDrainProven: true,
        events: [event(1, 11, hostImage, "1"), event(1, 12, workerImage, "2", host.pid, "1"),
          event(2, 13, workerImage, "2"), event(2, 14, hostImage, "1")] },
    });
    const custody = crypto.generateKeyPairSync("ed25519");
    let custodySigner = custody.privateKey;
    const originalDrainage = { trace, captureId, host, worker, retention: {
      publicKey: custody.publicKey.export({ format: "pem", type: "spki" }),
      async readBack(receiptId, { signal }) {
        signal.throwIfAborted();
        assert.equal(receiptId, "f".repeat(64));
        calls.push("signed-readback");
        return { bytes: retainedDrainage, signature: crypto.sign(null, retainedDrainage, custodySigner) };
      },
    } };
    const drainage = openOriginalProofDrainage(originalDrainage, params);
    const approved = { ...params, approval: sign({ ...manifest, originalDrainage: drainage.approvalBinding }) };
    const campaignInput = { fixture: { workspaceId: replay.workspaceId, pool: {} }, withOriginalObserver() {},
      nativeRetention: { readBack() {} }, readOnlyPool: { query() { assert.fail("Unexpected database access"); } },
      controlledCa: { originalCaExport: { captureOriginal() {} } }, campaign: { prepared } };
    assert.throws(() => runProtectedAdcsStoreProofOnly({ ...campaignInput, ingress: params }), /process drainage required/);
    assert.throws(() => runProtectedAdcsStoreProofOnly({ ...campaignInput, ingress: params, originalDrainage }),
      /another live campaign/);
    assert.throws(() => runProtectedAdcsStoreProofOnly({ ...campaignInput, ingress: approved,
      originalDrainage: { ...originalDrainage, trace: { ...trace, afterOrdinal: "9" } } }), /another live campaign/);
    const { HISTORICAL_COLLECTOR_SOURCE: source } = require("../infra/certops-adcs/store-noiis-controller-source.cjs");
    const preparedCampaign = { ...prepared, mediaSource: source, custodyDigest: "1".repeat(64),
      controller: { sourceCommit: source, apiImageId: "sha256:" + "2".repeat(64), apiContainerId: "3".repeat(64) } };
    const collectorKey = crypto.generateKeyPairSync("ed25519");
    const workflowCommit = "4".repeat(40);
    const when = delta => new Date(Date.now() - 60000 + delta).toISOString();
    const submission = sign({ schema: "certops-adcs-store-collector-submission-v1", observedAt: when(0),
      preparation: { sourceCommit: source, workflowCommit: prepared.prepareWorkflowSha, runId: prepared.prepareRunId,
        attempt: prepared.prepareAttempt, expiresAt: prepared.expiresAt, memberVmIdSha256: digest(prepared.memberVmId),
        registrationSha256: prepared.registrationDigest, preparationSha256: prepared.preparationDigest,
        mediaReceiptSha256: preparedCampaign.custodyDigest, apiImageId: preparedCampaign.controller.apiImageId,
        apiContainerId: preparedCampaign.controller.apiContainerId },
      collector: { sourceCommit: workflowCommit, signingWorkflowCommit: workflowCommit, runId: "101", runAttempt: "1",
        artifactId: "102", principalSid: "S-1-5-18", artifactZipSha256: "1".repeat(64), binarySha256: "2".repeat(64),
        publisherLeafSha256: "3".repeat(64), authenticodeReadbackSha256: "4".repeat(64), procedureSha256: "5".repeat(64) },
    }, collectorKey.privateKey);
    const calibration = sign({ schema: "certops-adcs-store-collector-calibration-v1", reviewedAt: when(5000),
      binding: { workflowCommit, principalSid: "S-1-5-18", runningCollectorSha256: "2".repeat(64),
        collectorSubmissionSha256: digest(Buffer.from(submission.receiptBase64, "base64")) },
      observation: { armedAt: when(1000), lossDetectedAt: when(2000), drainedAt: when(3000), readBackAt: when(4000),
        continuousUntilLoss: true, originalProcessesDrained: true,
        records: Object.fromEntries(["ca", "security", "etw", "runtime", "lossSignal", "processDrainage"]
          .map((name, index) => [name, String(index + 1).repeat(64)])) },
    }, nativeKey.privateKey);
    const owned = { enrollmentId: replay.enrollmentId, originalJobId: replay.originalJobId,
      originalClaimId: claimId, originalAttempt: replay.originalAttempt, agentId: prepared.memberVmId };
    const missingIdentity = { ...owned, enrollmentId: "4" + owned.agentId.slice(1),
      originalJobId: "5" + owned.agentId.slice(1), originalClaimId: "6" + owned.agentId.slice(1) };
    let snapshots = 0;
    await assert.rejects(runProtectedAdcsStoreProofOnly({ ...campaignInput, originalDrainage, owned, missingIdentity,
      ingress: { ...approved, prepared: preparedCampaign },
      campaign: { prepared: preparedCampaign, candidateArchiveSha256, workflowCommit, submission, calibration,
        collectorPublicKey: collectorKey.publicKey.export({ format: "pem", type: "spki" }), nativePublicKey: params.nativePublicKey },
      fixture: { workspaceId: replay.workspaceId, request: assert.fail, pool: {
        async connect() {
          snapshots++;
          return { async query(sql) {
            if (sql.startsWith("BEGIN")) assert.equal(sql, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
            if (sql.startsWith("SELECT")) return { rows: [] };
          }, release() {} };
        },
      } },
    }), /Expected one original enrollment/);
    assert.equal(snapshots, 1, "The protected entry must reach the admitted, read-only campaign check");

    assert.doesNotThrow(() => drainage.verifyArmed({ observationRunId: trace.observationRunId, host, worker }));
    assert.throws(() => drainage.verifyArmed({ observationRunId: trace.observationRunId, host, worker: { ...worker, pid: 401 } }));
    calls.length = 0;
    await assert.rejects(withProofOnlyIngress({ ...approved, originalDrainage: drainage }, async () => {
      throw new Error("interrupted after protected ingress replacement");
    }), /interrupted after protected ingress replacement/);
    assert.deepEqual(calls, ["replace", "reload", "verify-active", "quiesce", "signed-readback", "replace", "reload", "verify-stock"]);
    assert.ok(current.equals(original));

    calls.length = 0;
    const stop = new AbortController();
    const interrupted = new Error("original observation cancelled");
    const abandoned = Promise.withResolvers();
    try {
      await assert.rejects(withProofOnlyIngress({ ...approved, signal: stop.signal, originalDrainage: drainage },
        ({ resultGateway, signal }) => {
          interruptedGateway = resultGateway;
          stop.abort(interrupted);
          assert.equal(signal.reason, interrupted);
          return abandoned.promise;
        }), error => error === interrupted);
    } finally {
      abandoned.resolve();
    }
    assert.deepEqual(calls, ["replace", "reload", "verify-active", "quiesce", "signed-readback", "replace", "reload", "verify-stock"]);
    assert.ok(current.equals(original));

    for (const [claimFence, signer, error, lastCall] of [
      [false, custody.privateKey, /cannot be restored/, "quiesce"],
      [true, nativeKey.privateKey, /signature is invalid/, "signed-readback"],
    ]) {
      current = original;
      validQuiescence = claimFence;
      custodySigner = signer;
      let gateway;
      await assert.rejects(withProofOnlyIngress({ ...approved, originalDrainage: drainage }, ({ resultGateway }) => {
        gateway = resultGateway;
      }), error);
      assert.ok(!current.equals(original), "Unproven quiescence must keep the protected routes in place");
      assert.equal(gateway.hasLiveResource(), false, "The protected routes must now be closed");
      assert.equal(calls.at(-1), lastCall);
    }
  } finally { await remote.close(); }
});

test("nginx transaction refuses stale proof and revalidates the running controller after each reload", async () => {
  const { openConfigurationTransaction, renderProofOnlyIngress } = require("../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");
  const expectedCert = new crypto.X509Certificate(softwareTls([10, 64, 0, 6]).cert);
  const native = crypto.generateKeyPairSync("ed25519");
  const hash = value => crypto.createHash("sha256").update(value).digest("hex");
  const stockScript = fs.readFileSync(path.join(__dirname, "../infra/certops-adcs/control-plane.sh"), "utf8");
  const stock = Buffer.from(/<<'NGINX'\r?\n([\s\S]*?)\r?\nNGINX/.exec(stockScript)[1].replace(/\r\n/g, "\n") + "\n");
  const approvalSha256 = "d".repeat(64);
  const rendering = { gatewayPort: 43202, upstreamPort: 43203, approvalSha256 };
  const active = renderProofOnlyIngress(stock, rendering);
  const prepared = { memberVmId: "33333333-3333-4333-8333-333333333333", preparationDigest: "a".repeat(64) };
  const replay = { workspaceId: "44444444-4444-4444-8444-444444444444", candidateArchiveSha256: "3".repeat(64) };
  const drainageBinding = { captureId: "4".repeat(32) };
  const approved = {
    apiOrigin: "https://10.64.0.6", controllerTlsCertificateSha256: hash(expectedCert.raw),
    stockConfigurationSha256: hash(stock), upstreamPort: 43203,
    memberVmId: prepared.memberVmId, preparationSha256: prepared.preparationDigest, replay,
    originalDrainage: drainageBinding,
  };
  const events = [];
  let disk = stock, live = stock, failTest = true, stale = true, wrongRouteMarker = false, failReadback = true;
  let includeReceipt = false;
  const operations = {
    async read() { return disk; },
    async replace(before, after) {
      assert.deepEqual(disk, before);
      disk = after;
      events.push("replace");
    },
    async test() { events.push("test"); if (failTest) throw new Error("invalid nginx syntax"); },
    async reload() { events.push("reload"); live = disk; },
    async probe({ port, route, expectedCert: certificate }) {
      assert.equal(certificate, expectedCert);
      if (route === "/health") return { status: 200, marker: undefined };
      if (port === approved.upstreamPort && live === stock) {
        throw Object.assign(new Error("protected loopback closed"), { code: "ECONNREFUSED" });
      }
      return live === stock ? { status: 404, marker: undefined } :
        { status: 405, marker: wrongRouteMarker ? "e".repeat(64) : approvalSha256 };
    },
    async release() { events.push("release"); },
  };
  const args = {
    approved, approvalSha256, deadline: Date.now() + 10_000, expectedCert, stock, operations,
    nativePublicKey: native.publicKey.export({ format: "pem", type: "spki" }),
    originalDrainage: {
      approvalBinding: drainageBinding,
      async readQuiesced(proof, archive, signal) {
        signal.throwIfAborted();
        assert.equal(proof.processDrainageReceiptId, "5".repeat(64));
        assert.equal(archive, replay.candidateArchiveSha256);
        events.push("readback");
        if (failReadback) throw new Error("independent drainage not proven");
      },
    },
    async quiesceOriginal({ nonce }) {
      const bytes = Buffer.from(JSON.stringify({
        schema: "certops-adcs-store-proof-only-ingress-quiescence-v1", approvalSha256,
        nonce: stale ? "f".repeat(64) : nonce, workspaceId: replay.workspaceId, memberVmId: prepared.memberVmId,
        claimFenceVerified: true, originalServiceAndDescendantsDrained: true, outstandingProtectedOperations: 0,
        claimFenceSha256: "1".repeat(64), processDrainageSha256: "2".repeat(64),
        ...(includeReceipt && { processDrainageReceiptId: "5".repeat(64) }),
      }));
      return { receiptBase64: bytes.toString("base64"), signatureBase64: crypto.sign(null, bytes, native.privateKey).toString("base64") };
    },
  };
  const signal = new AbortController().signal;
  assert.throws(() => openConfigurationTransaction({ ...args, originalDrainage: undefined }), /Independent original drainage/);
  const expired = openConfigurationTransaction({ ...args, deadline: Date.now() - 1 });
  await assert.rejects(expired.replace(stock, active, signal, rendering), /lease expired/);
  assert.deepEqual(events, []);
  const tx = openConfigurationTransaction(args);
  await assert.rejects(tx.replace(stock, Buffer.concat([active, Buffer.from("additional route")]), signal, rendering), /approved route/);
  assert.deepEqual(events, []);
  await tx.replace(stock, active, signal, rendering);
  await assert.rejects(tx.validateAndReload(signal), /invalid nginx syntax/);
  assert.deepEqual(events, ["replace", "test"]);
  assert.equal(live, stock);
  await assert.rejects(tx.replace(active, stock, signal), /quiescence/);
  failTest = false;
  await tx.validateAndReload(signal);
  const probe = { ...approved, configurationSha256: hash(active) };
  wrongRouteMarker = true;
  await assert.rejects(tx.verifyActive(probe, signal), /exact protected route and TLS pin/);
  wrongRouteMarker = false;
  await tx.verifyActive(probe, signal);
  const binding = { approvalSha256, prepared, replay, nonce: "b".repeat(64) };
  await assert.rejects(tx.quiesce(binding, signal), /cannot be restored/);
  await assert.rejects(tx.replace(active, stock, signal), /quiescence/);
  stale = false;
  await assert.rejects(tx.quiesce(binding, signal), /custody handle required/);
  await assert.rejects(tx.replace(active, stock, signal), /quiescence/);
  includeReceipt = true;
  await assert.rejects(tx.quiesce(binding, signal), /independent drainage not proven/);
  await assert.rejects(tx.replace(active, stock, signal), /quiescence/);
  await tx.close();
  assert.ok(!events.includes("release"), "An unproven drain must retain the controller recovery lock");
  failReadback = false;
  await tx.quiesce(binding, signal);
  await tx.replace(active, stock, signal);
  await tx.validateAndReload(signal);
  await tx.verifyStock({ ...approved, configurationSha256: hash(stock) }, signal);
  await tx.close();
  assert.equal(live, stock);
  assert.deepEqual(events, ["replace", "test", "test", "reload", "readback", "readback", "replace", "test", "reload", "release"]);
});
