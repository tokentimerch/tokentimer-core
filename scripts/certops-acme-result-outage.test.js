"use strict";
/** Benign actual loopback transport controls; no agent, CA or qualification. */
const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const https = require("node:https");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const helper = require("../tests/e2e/helpers/certops-acme-result-outage");
const { qualifyCrashRecovery, startAcmeStoreIssuedEvidenceOutage } = require("../tests/e2e/helpers/certops-acme-store-native-qualification");
const { openAcmeStoreTransports, bindAcmeStorePhaseObservation } = require("../tests/e2e/helpers/certops-acme-store-transports");
const { buildAcmeStoreReceiptEvidence } = require("../packages/agent/src/issuers/acme-store-journal");
const { buildEvidenceBody } = require("../packages/agent/src/evidence");
function post(url, path, bytes) {
  return new Promise((resolve, reject) => {
    const request = http.request(
      new URL(path, url),
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(bytes),
          "x-owned-control": "unchanged",
        },
        agent: false,
      },
      (response) => {
        response.resume();
        response.once("end", () => resolve(response.statusCode));
        response.once("error", reject);
      },
    );
    request.once("error", reject);
    request.end(bytes);
  });
}
test("actual loopback result refusal never forwards until restored, then preserves original bytes", async () => {
  const received = [];
  const upstream = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      received.push({
        bytes: Buffer.concat(chunks),
        path: request.url,
        marker: request.headers["x-owned-control"],
      });
      response.writeHead(204).end();
    });
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  let gateway;
  try {
    gateway = await helper.startResultOutageGateway({
      upstreamUrl: `http://127.0.0.1:${upstream.address().port}`,
    });
    const jobId = crypto.randomUUID(),
      claimId = crypto.randomUUID();
    gateway.arm(jobId, claimId);
    assert.throws(() => gateway.restoreDelivery());
    const bytes = Buffer.from(
      `{ "messageType" : "result", "body":{"jobId":"${jobId}","claimId":"${claimId}"},"signature":"benign-control-not-a-native-signature" }\n`,
    );
    const endpoint = "/api/v1/certops/agent/jobs/results";
    assert.equal(await post(gateway.agentUrl, endpoint, bytes), 503);
    assert.equal(received.length, 0);
    assert.equal(
      await post(
        gateway.agentUrl,
        endpoint,
        JSON.stringify({
          messageType: "result",
          body: { jobId, claimId: crypto.randomUUID() },
        }),
      ),
      409,
    );
    assert.equal(received.length, 0);
    assert.equal(await post(gateway.agentUrl, "/api/v1/certops/agent/jobs/claim", "{}"), 503);
    // Evidence shares the results route in the ACTUAL protocol. It must
    // continue unchanged while the terminal result alone is unavailable.
    const evidence=Buffer.from(JSON.stringify({messageType:'evidence',body:{jobId,claimId,evidenceItems:[]}}));
    assert.equal(await post(gateway.agentUrl,endpoint,evidence),204);
    assert.ok(received.pop().bytes.equals(evidence));
    gateway.restoreDelivery();
    assert.equal(await post(gateway.agentUrl, endpoint, bytes), 204);
    assert.equal(received.length, 1);
    assert.deepEqual(received[0], {
      bytes,
      path: endpoint,
      marker: "unchanged",
    });
    assert.deepEqual(gateway.observation(), {
      refusedResults: 1,
      forwardedResults: 1,
      mismatchedResults: 1,
      deliveryRestored: true,
    });
    assert.equal(
      await post(
        gateway.agentUrl,
        "/api/v1/certops/agent/jobs/results?foreign=1",
        bytes,
      ),
      404,
    );
    assert.equal(
      await post(gateway.agentUrl, endpoint, Buffer.alloc(1048577)),
      413,
    );
    assert.equal(received.length, 1);
  } finally {
    if (gateway) {
      await gateway.close();
      await gateway.close();
      assert.equal(gateway.hasLiveResource(), false);
    }
    await new Promise((resolve, reject) =>
      upstream.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
test("evidence outage isolates the armed job and claim on loopback", async () => {
  const received = [];
  const upstream = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      received.push({ path: request.url, bytes: Buffer.concat(chunks) });
      response.writeHead(204).end();
    });
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  const upstreamUrl = "http://127.0.0.1:" + upstream.address().port;
  let gateway;
  try {
    gateway = await helper.startResultOutageGateway({ upstreamUrl, messageType: "evidence" });
    const jobId = crypto.randomUUID();
    const claimId = crypto.randomUUID();
    const otherJob = crypto.randomUUID();
    const otherClaim = crypto.randomUUID();
    const endpoint = "/api/v1/certops/agent/jobs/results";
    const envelope = (messageType, job, claim) =>
      Buffer.from(JSON.stringify({ messageType, body: { jobId: job, claimId: claim, evidenceItems: [] } }) + "\n");
    gateway.arm(jobId, claimId);
    const held = envelope("evidence", jobId, claimId);
    assert.throws(() => gateway.restoreDelivery());
    assert.equal(await post(gateway.agentUrl, endpoint, held), 503);
    assert.deepEqual(received, []);
    const unaffected = [
      { path: endpoint, bytes: envelope("evidence", otherJob, otherClaim) },
      { path: endpoint, bytes: envelope("evidence", jobId, otherClaim) },
      { path: endpoint, bytes: envelope("evidence", otherJob, claimId) },
      { path: endpoint, bytes: envelope("result", jobId, claimId) },
      { path: endpoint, bytes: envelope("result", otherJob, otherClaim) },
      { path: "/api/v1/certops/agent/jobs/claim", bytes: Buffer.from("{}") },
      { path: "/api/v1/certops/agent/heartbeat", bytes: Buffer.from("{}") },
    ];
    for (const { path, bytes } of unaffected) {
      assert.equal(await post(gateway.agentUrl, path, bytes), 204);
    }
    assert.deepEqual(received, unaffected);
    gateway.restoreDelivery();
    assert.throws(() => gateway.disarm());
    assert.equal(await post(gateway.agentUrl, endpoint, held), 204);
    assert.deepEqual(received.at(-1), { path: endpoint, bytes: held });
    gateway.disarm();
    assert.deepEqual(gateway.observation(), {
      refusedEvidence: 1,
      forwardedEvidence: 1,
      mismatchedResults: 0,
      deliveryRestored: true,
    });
    await assert.rejects(async () => {
      const invalid = await helper.startResultOutageGateway({ upstreamUrl, messageType: "other" });
      await invalid.close();
    });
  } finally {
    if (gateway) {
      await gateway.close();
      assert.equal(gateway.hasLiveResource(), false);
    }
    await new Promise((resolve, reject) =>
      upstream.close((error) => (error ? reject(error) : resolve())),
    );
  }
});
test("gateway authority is one explicit loopback HTTP endpoint", () => {
  for (const value of [
    "https://127.0.0.1:4000",
    "http://localhost:4000",
    "http://127.0.0.1:4000/foreign",
    "http://user:password@127.0.0.1:4000",
    "http://127.0.0.1:4000/?x=1",
    "http://127.0.0.1:4000/#fragment",
  ])
    assert.throws(() => helper.upstream(value));
  assert.deepEqual(helper.upstream("http://127.0.0.1:4000"), {
    hostname: "127.0.0.1",
    port: 4000,
  });
});

test("ACME Store loses only the issued upload after the prerequisite receipts", async () => {
  const received = [];
  const upstream = http.createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      received.push(Buffer.concat(chunks));
      response.writeHead(204).end();
    });
  });
  await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
  let gateway;
  try {
    const upstreamUrl = "http://127.0.0.1:" + upstream.address().port;
    await assert.rejects(startAcmeStoreIssuedEvidenceOutage({ upstreamUrl, phase: "after-finalization-before-save" }));
    gateway = await startAcmeStoreIssuedEvidenceOutage({ upstreamUrl, phase: "after-save-upload-lost" });
    const jobId = crypto.randomUUID();
    const claimId = crypto.randomUUID();
    const enrollmentId = crypto.randomUUID();
    const requestSha256 = "a".repeat(64);
    gateway.arm({ jobId, claimId, enrollmentId, requestSha256 });
    const endpoint = "/api/v1/certops/agent/jobs/results";
    const envelope = (messageType, body) => Buffer.from(JSON.stringify({ messageType, body }) + "\n");
    const evidence = (state, changes = {}, job = jobId, claim = claimId) => {
      const item = buildAcmeStoreReceiptEvidence({
        receiptId: crypto.randomUUID(), enrollmentId, requestSha256,
        state, fingerprintSha256: state === "prepared" || state === "submitting" ? undefined : "b".repeat(64),
        ...changes,
      }, claim);
      const body = buildEvidenceBody({ jobId: job, claimId: claim, evidenceItems: [item] });
      body.evidenceItems[0].evidenceId = item.evidenceId;
      return envelope("evidence", body);
    };
    const passed = [
      evidence("prepared"),
      evidence("submitting"),
      evidence("issued", { enrollmentId: crypto.randomUUID() }),
      evidence("issued", { requestSha256: "c".repeat(64) }),
      evidence("issued", {}, crypto.randomUUID()),
      evidence("issued", {}, jobId, crypto.randomUUID()),
      evidence("installing"),
      envelope("result", { jobId, claimId }),
      envelope("iis-absence-proof", { proofs: [] }),
    ];
    for (const bytes of passed) {
      assert.equal(await post(gateway.agentUrl, endpoint, bytes), 204);
    }
    assert.throws(() => gateway.restoreDelivery());
    const issued = evidence("issued");
    assert.equal(await post(gateway.agentUrl, endpoint, issued), 503);
    assert.deepEqual(received, passed);
    gateway.restoreDelivery();
    assert.equal(await post(gateway.agentUrl, endpoint, issued), 204);
    assert.deepEqual(received, [...passed, issued]);
    gateway.disarm();
    assert.deepEqual(gateway.observation(), {
      refusedEvidence: 1, forwardedEvidence: 1, mismatchedResults: 0, deliveryRestored: true,
    });
    await assert.rejects(qualifyCrashRecovery({ gateway }), /not qualified/);
  } finally {
    if (gateway) {
      await gateway.close();
      assert.equal(gateway.hasLiveResource(), false);
    }
    await new Promise((resolve, reject) =>
      upstream.close((error) => (error ? reject(error) : resolve())),
    );
  }
});

function originalAcmeClaimFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const signingKeyId = "owned-claim-test", agentId = "owned-windows-agent";
  const workspaceId = crypto.randomUUID(), jobId = crypto.randomUUID(), claimId = crypto.randomUUID();
  const enrollmentId = crypto.randomUUID(), certificateId = crypto.randomUUID();
  const dnsName = "tt-acme-" + "a".repeat(24) + ".example.test";
  const caDirectory = "https://127.0.0.1:14443/dir";
  const target = { type: "windows-cert-store", reference: dnsName, store: "My" };
  const snapshot = { version: 1, workspaceId, certificateId, agentId: crypto.randomUUID(), agentPublicId: agentId, jobId,
    target, dnsNames: [dnsName], caEndpoint: caDirectory, commandRef: "owned-certbot", dnsProvider: "acme-dns",
    dnsZone: "example.test", keyAlgorithm: "rsa-2048", acmeKind: "certbot", preferredChain: null,
    eabAccountRef: null, issuanceMode: "issue", predecessorFingerprintSha256: null };
  const request = Buffer.from(JSON.stringify(snapshot));
  const requestSha256 = crypto.createHash("sha256").update(request).digest("hex");
  const job = { signingKeyId, workspaceId, certificateId, agentId, jobId, claimId, attemptId: claimId, mode: "real",
    action: "renew", issuerKind: "acme", keyMode: "os-store-managed", keyAlgorithm: "rsa", keySize: 2048,
    target, sans: [dnsName], caEndpoint: caDirectory, commandRef: snapshot.commandRef, dnsProvider: snapshot.dnsProvider,
    dnsZone: snapshot.dnsZone, acmeKind: snapshot.acmeKind, issuedAt: new Date(Date.now() - 1000).toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(), leaseExpiresAt: new Date(Date.now() + 60_000).toISOString(),
    acmeStoreEnrollment: { originalJobId: jobId, enrollmentId, requestSha256, requestB64: request.toString("base64") } };
  function signClaim(candidate) {
    const payload = Buffer.from(JSON.stringify(candidate));
    return { envelopeVersion: 2, signingKeyId, payloadB64: payload.toString("base64"),
      signatureB64: crypto.sign(null, payload, privateKey).toString("base64") };
  }
  function continuation(jobId) {
    const nextClaim = crypto.randomUUID();
    return signClaim({ ...job, action: "continue-enrollment", jobId, claimId: nextClaim, attemptId: nextClaim });
  }
  return { job, signed: signClaim(job), continuation, expected: { agentId, agentRowId: snapshot.agentId, workspaceId, jobId, enrollmentId, requestSha256, signingKeyId,
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }) }, claimRoute: { dnsName, caDirectory } };
}

const claimBytes = jobs => Buffer.from(JSON.stringify({ jobs }) + "\n");

async function withOriginalClaimGateway(fixture, claimBatches, exercise) {
  const claimPath = "/api/v1/certops/agent/jobs/claim";
  let next = 0;
  const endpoint = http.createServer((request, response) => {
    request.resume();
    request.on("end", () => {
      if (request.url === claimPath) response.writeHead(200, { "content-type": "application/json" }).end(claimBytes(claimBatches[next++] ?? []));
      else response.writeHead(204).end();
    });
  });
  await new Promise(resolve => endpoint.listen(0, "127.0.0.1", resolve));
  let gateway;
  try {
    gateway = await startAcmeStoreIssuedEvidenceOutage({ upstreamUrl: "http://127.0.0.1:" + endpoint.address().port,
      phase: "after-save-upload-lost", claimRoute: fixture.claimRoute });
    gateway.expectClaim(fixture.expected);
    async function claim() {
      const response = await fetch(gateway.agentUrl + claimPath, { method: "POST", body: "{}" });
      return { status: response.status, bytes: Buffer.from(await response.arrayBuffer()) };
    }
    await exercise(gateway, claim);
  } finally {
    if (gateway) await gateway.close();
    await new Promise((resolve, reject) => endpoint.close(error => error ? reject(error) : resolve()));
  }
}

function issuedFor(proof, containerName = proof.containerName) {
  const { jobId, claimId, enrollmentId, requestSha256 } = proof;
  const item = buildAcmeStoreReceiptEvidence({ receiptId: crypto.randomUUID(), enrollmentId, requestSha256,
    state: "issued", fingerprintSha256: "a".repeat(64), containerName }, claimId);
  const body = buildEvidenceBody({ jobId, claimId, evidenceItems: [item] });
  body.evidenceItems[0].evidenceId = item.evidenceId;
  return Buffer.from(JSON.stringify({ messageType: "evidence", body }));
}

const resultsPath = "/api/v1/certops/agent/jobs/results";

test("original signed ACME claim arms its exact issued envelope before the original bytes reach the agent", async () => {
  const fixture = originalAcmeClaimFixture();
  const original = claimBytes([fixture.signed]);
  await withOriginalClaimGateway(fixture, [[fixture.signed]], async (gateway, claim) => {
    assert.throws(() => gateway.arm(fixture.expected), /original signed claim/);
    assert.throws(() => gateway.readOriginalClaim(), /No signed original/);
    assert.deepEqual(await claim(), { status: 200, bytes: original });
    const proof = gateway.readOriginalClaim();
    assert.equal(proof.jobId, fixture.job.jobId);
    assert.equal(proof.claimId, fixture.job.claimId);
    assert.equal(proof.claimResponseSha256, crypto.createHash("sha256").update(original).digest("hex"));
    assert.match(proof.containerName, /^tokentimer-enr-/);
    assert.equal(await post(gateway.agentUrl, resultsPath, issuedFor(proof, "another-container")), 204);
    const matching = issuedFor(proof);
    assert.equal(await post(gateway.agentUrl, resultsPath, matching), 503);
    gateway.restoreDelivery();
    assert.equal(await post(gateway.agentUrl, resultsPath, matching), 204);
    assert.equal(gateway.observation().forwardedEvidence, 1);
  });
});

test("changed claim signature or independently selected request fails closed before forwarding", async () => {
  const fixture = originalAcmeClaimFixture();
  const wrongSignature = { ...fixture.signed, signatureB64: Buffer.alloc(64).toString("base64") };
  await withOriginalClaimGateway(fixture, [[wrongSignature]], async (gateway, claim) => {
    assert.deepEqual(await claim(), { status: 502, bytes: Buffer.alloc(0) });
    assert.equal(gateway.claimSignal.aborted, true);
    assert.throws(() => gateway.readOriginalClaim(), /readback was refused/);
  });
  fixture.expected.requestSha256 = "f".repeat(64);
  await withOriginalClaimGateway(fixture, [[fixture.signed]], async (gateway, claim) => {
    assert.equal((await claim()).status, 502);
    assert.equal(gateway.claimSignal.aborted, true);
  });
});

test("a second signed claim outside the selected continuation is refused without forwarding its bytes", async () => {
  const fixture = originalAcmeClaimFixture();
  const outside = fixture.continuation(crypto.randomUUID());
  await withOriginalClaimGateway(fixture, [[fixture.signed], [], [outside]], async (gateway, claim) => {
    assert.equal((await claim()).status, 200);
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([]) });
    assert.equal(await post(gateway.agentUrl, resultsPath, issuedFor(gateway.readOriginalClaim())), 503);
    gateway.expectContinuation({ jobId: crypto.randomUUID() });
    assert.deepEqual(await claim(), { status: 502, bytes: Buffer.alloc(0) });
    assert.equal(gateway.claimSignal.aborted, true);
    assert.throws(() => gateway.readContinuationClaim(), /readback was refused/);
  });
});

test("the selected fresh continuation keeps the original container and passes empty claims at every stage", async () => {
  const fixture = originalAcmeClaimFixture();
  const jobId = crypto.randomUUID();
  const continuation = fixture.continuation(jobId);
  await withOriginalClaimGateway(fixture, [[], [fixture.signed], [], [continuation], [], [fixture.signed]], async (gateway, claim) => {
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([]) });
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([fixture.signed]) });
    const original = gateway.readOriginalClaim();
    assert.throws(() => gateway.expectContinuation({ jobId }), /observed issued refusal/);
    assert.equal(await post(gateway.agentUrl, resultsPath, issuedFor(original)), 503);
    assert.throws(() => gateway.expectContinuation({ jobId: original.jobId }), /fresh job/);
    gateway.expectContinuation({ jobId });
    gateway.restoreDelivery();
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([]) });
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([continuation]) });
    const recovered = gateway.readContinuationClaim();
    assert.equal(recovered.jobId, jobId);
    assert.equal(recovered.originalJobId, original.jobId);
    assert.notEqual(recovered.claimId, original.claimId);
    assert.equal(recovered.containerName, original.containerName);
    assert.equal(recovered.requestSha256, original.requestSha256);
    assert.equal(await post(gateway.agentUrl, resultsPath, issuedFor(recovered)), 204);
    assert.deepEqual(await claim(), { status: 200, bytes: claimBytes([]) });
    assert.deepEqual(await claim(), { status: 502, bytes: Buffer.alloc(0) });
    assert.equal(gateway.claimSignal.aborted, true);
  });
});

test("controller TLS binds the original member and peer, and refuses redirects and restoration after scope loss", async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "owned-store-api-tls-"));
  const files = [];
  t.after(() => { for (const file of files) fs.rmSync(file, { force: true }); fs.rmdirSync(directory); });
  function makeCertificate(name, san) {
    const key = path.join(directory, name + ".key"), cert = path.join(directory, name + ".pem");
    files.push(key, cert);
    execFileSync(process.env.TT_STORE_TEST_OPENSSL || "openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
      "-days", "1", "-subj", "/CN=" + name, "-addext", "subjectAltName=" + san, "-keyout", key, "-out", cert],
    { stdio: "ignore", windowsHide: true });
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  }
  const serverCertificate = makeCertificate("original", "IP:127.0.0.1,IP:10.64.0.6");
  const replacedCertificate = makeCertificate("replaced", "DNS:localhost");
  const memberVmId = crypto.randomUUID(), now = Date.now();
  function scope(certificate, changes = {}) {
    const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
    const controllerTlsCertificateSha256 = hash(new crypto.X509Certificate(certificate.cert).raw);
    const preparedBytes = Buffer.from(JSON.stringify({ scope: "store-preparation-inputs-only", memberVmId,
      preparationDigest: "a".repeat(64), prepareRunId: "1234567890", prepareAttempt: "1", resourceGroup: "tt-certops-1234567890-1",
      leaseCreatedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60_000).toISOString(),
      controllerTlsCertificateSha256, ...changes }));
    return { preparedBytes, preparedSha256: hash(preparedBytes), memberVmId, controllerCertificatePem: certificate.cert };
  }
  const fixture = originalAcmeClaimFixture(), original = claimBytes([fixture.signed]);
  const calls = [];
  let redirect = false;
  const server = https.createServer(serverCertificate, (request, response) => {
    request.resume();
    request.on("end", () => {
      calls.push(request.url);
      if (redirect) response.writeHead(307, { location: "https://127.0.0.1:1/foreign" }).end();
      else response.writeHead(200, { "content-type": "application/json" }).end(original);
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve())));
  const target = `https://127.0.0.1:${server.address().port}`;
  const upstreamTls = scope(serverCertificate);
  const pebble = { CERTOPS_PEBBLE_DIRECTORY: "https://127.0.0.1:14000/dir", CERTOPS_PEBBLE_HTTPS_CERT: files[1] };
  const proxyTls = { certificatePem: serverCertificate.cert, privateKeyPem: serverCertificate.key };
  const scopeSignal = new AbortController().signal;
  const isolationLoss = new AbortController();
  const isolation = { signal: isolationLoss.signal, async inspect() {
    return { coverageComplete: true, startedBeforeIssue: true, directCaAccessBlocked: true, proxyAccessAllowed: true,
      coverageId: "c".repeat(32) };
  } };
  const preSave = "after-finalization-before-save", postSave = "after-save-upload-lost";
  const options = { dnsName: fixture.claimRoute.dnsName, proxyTls, fixture: pebble, signal: scopeSignal };
  const before = await openAcmeStoreTransports({ ...options, phase: preSave });
  t.after(() => before.close());
  const after = await openAcmeStoreTransports({ ...options, phase: postSave, apiUpstream: target, apiTls: upstreamTls });
  t.after(() => after.close());
  const observation = { phase: preSave, transports: before, fixture: pebble, isolation, preparedOrigin: target };
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, transports: { ...before } }), /original staged phase/);
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, phase: postSave }), /original staged phase/);
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, fixture: { ...pebble } }), /original staged phase/);
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, isolation: undefined }), /independent CA isolation/);
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, phase: postSave, transports: after }),
    /no route through the original prepared service origin/);
  const injected = await openAcmeStoreTransports({ ...options, phase: postSave, faultMode: "pre-send",
    openProtectedResults: async () => ({ agentUrl: "https://10.64.0.6", claimSignal: scopeSignal, faultMode: "pre-send", close() {} }) });
  t.after(() => injected.close());
  assert.throws(() => bindAcmeStorePhaseObservation({ ...observation, phase: postSave, transports: injected,
    preparedOrigin: "https://10.64.0.6", requireControllerRole: true }), /reviewed Windows-to-Linux result role/);
  const observer = bindAcmeStorePhaseObservation(observation);
  assert.throws(() => bindAcmeStorePhaseObservation(observation), /already have an observation lifetime/);
  await assert.rejects(observer.readRefusal(scopeSignal), /empty CA baseline/);
  await observer.start(scopeSignal);
  await assert.rejects(observer.start(scopeSignal), /single-use/);
  await assert.rejects(observer.checkAfterCut(scopeSignal), /original held refusal/);
  isolationLoss.abort(new Error("independent isolation ended"));
  await assert.rejects(observer.readRefusal(scopeSignal), /independent isolation ended/);
  assert.deepEqual(calls, [], "Proof-only admission must not contact the API");
  const { startOwnedAcmeProxy } = require("../tests/e2e/helpers/certops-acme-transparent-proxy");
  const directoryPort = Number(new URL(before.ca.directory).port);
  const proxyOptions = { ...proxyTls, port: directoryPort, upstreamDirectory: pebble.CERTOPS_PEBBLE_DIRECTORY,
    upstreamCaPem: serverCertificate.cert, fixtureSignal: scopeSignal };
  await assert.rejects(startOwnedAcmeProxy(proxyOptions), { code: "EADDRINUSE" });
  await Promise.all([before.close(), before.close()]);
  const fixedProxy = await startOwnedAcmeProxy(proxyOptions);
  t.after(() => fixedProxy.close());
  assert.equal(fixedProxy.directory, before.ca.directory);
  function start(options = {}) {
    return startAcmeStoreIssuedEvidenceOutage({ upstreamUrl: target, upstreamTls,
      phase: "after-save-upload-lost", claimRoute: fixture.claimRoute, ...options });
  }
  await assert.rejects(start({ upstreamUrl: "https://example.test" }), /private controller HTTPS/);
  await assert.rejects(start({ upstreamTls: { ...upstreamTls, memberVmId: crypto.randomUUID() } }), /admitted member/);
  await assert.rejects(start({ upstreamTls: { ...upstreamTls, preparedSha256: "0".repeat(64) } }), /context bytes changed/);
  await assert.rejects(start({ upstreamTls: { ...upstreamTls, controllerCertificatePem: replacedCertificate.cert } }), /TLS certificate changed/);
  await assert.rejects(start({ upstreamTls: scope(replacedCertificate) }), /IP SAN is missing/);
  await assert.rejects(start({ upstreamTls: scope(serverCertificate, { expiresAt: new Date(now - 1).toISOString() }) }), /lease is not active/);
  const privateTarget = await start({ upstreamUrl: "https://10.64.0.6" });
  await privateTarget.close();
  const gateway = await start();
  t.after(() => gateway.close());
  gateway.expectClaim(fixture.expected);
  const claimPath = "/api/v1/certops/agent/jobs/claim";
  const accepted = await fetch(gateway.agentUrl + claimPath, { method: "POST", body: "{}" });
  assert.equal(accepted.status, 200);
  assert.deepEqual(Buffer.from(await accepted.arrayBuffer()), original);
  assert.equal(await post(gateway.agentUrl, resultsPath, issuedFor(gateway.readOriginalClaim())), 503);
  redirect = true;
  assert.equal(await post(gateway.agentUrl, "/api/v1/certops/agent/heartbeat", Buffer.from("{}")), 502);
  assert.deepEqual(calls, [claimPath, "/api/v1/certops/agent/heartbeat"]);
  assert.throws(() => gateway.restoreDelivery(), /controller redirect refused/);
  server.setSecureContext(replacedCertificate);
  const changed = await start();
  t.after(() => changed.close());
  changed.expectClaim(fixture.expected);
  assert.equal(await post(changed.agentUrl, claimPath, Buffer.from("{}")), 502);
  assert.equal(changed.claimSignal.aborted, true);
  assert.deepEqual(calls, [claimPath, "/api/v1/certops/agent/heartbeat"]);

  const readbacks = [];
  let backendClaim = original;
  const backend = https.createServer(serverCertificate, async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const raw = Buffer.concat(chunks);
    readbacks.push({ route: request.url, raw });
    if (request.url === claimPath) response.writeHead(200).end(backendClaim);
    else response.writeHead(200).end('{"ok":true,"evidenceCount":1}');
  });
  await new Promise(resolve => backend.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => backend.close(resolve)));
  const reserve = http.createServer();
  await new Promise(resolve => reserve.listen(0, "127.0.0.1", resolve));
  const origin = `https://127.0.0.1:${reserve.address().port}`;
  await new Promise(resolve => reserve.close(resolve));
  const signingKeySpkiSha256 = crypto.createHash("sha256").update(crypto.createPublicKey(fixture.expected.publicKeyPem)
    .export({ type: "spki", format: "der" })).digest("hex");
  const ingress = { origin, memberAddress: "127.0.0.1", certificatePem: serverCertificate.cert,
    privateKeyPem: serverCertificate.key, signingKeySpkiSha256, signal: scopeSignal };
  const optionsProtected = { upstreamUrl: `https://127.0.0.1:${backend.address().port}`, upstreamTls,
    ingress, phase: postSave, claimRoute: fixture.claimRoute };
  const request = (route, bytes, headers = {}) => new Promise((resolve, reject) => {
    const req = https.request(origin + route, { method: "POST", ca: serverCertificate.cert, agent: false,
      checkServerIdentity: (_, peer) => require("node:tls").checkServerIdentity("127.0.0.1", peer),
      headers: { "content-length": bytes.length, ...headers } }, res => {
      res.resume();
      res.once("end", () => resolve(res.statusCode));
    });
    req.once("error", reject);
    req.end(bytes);
  });
  const wire = (messageType, body) => Buffer.from(JSON.stringify({
    workspaceId: null, agentId: fixture.expected.agentId, messageType, body,
  }));
  await assert.rejects(startAcmeStoreIssuedEvidenceOutage({ ...optionsProtected, faultMode: "committed-ack-loss" }),
    /independent ACME commit reader/);
  await assert.rejects(startAcmeStoreIssuedEvidenceOutage({ ...optionsProtected,
    ingress: { ...ingress, certificatePem: replacedCertificate.cert } }), /ingress TLS certificate changed/);
  for (const faultMode of ["pre-send", "committed-ack-loss", "unproved-commit"]) {
    readbacks.length = 0;
    let commitReads = 0;
    const protectedGateway = await startAcmeStoreIssuedEvidenceOutage({ ...optionsProtected,
      faultMode: faultMode === "pre-send" ? "pre-send" : "committed-ack-loss",
      ...(faultMode !== "pre-send" && { async readIssuedCommit(attempt, signal) {
        commitReads++;
        signal.throwIfAborted();
        assert.equal(attempt.evidenceSha256, crypto.createHash("sha256").update(readbacks[1].raw).digest("hex"));
        assert.equal(attempt.agentRowId, fixture.expected.agentRowId);
        const { evidenceSha256: _wireDigest, ...identity } = attempt;
        return { ...identity, ...(faultMode === "unproved-commit" && { claimId: crypto.randomUUID() }),
          state: "issued", commitObservedAtUnixMs: Date.now() };
      } }),
    });
    try {
      assert.equal(protectedGateway.agentUrl, origin);
      assert.equal(await request(claimPath, wire("claim", {}), { host: "foreign.test" }), 404);
      assert.throws(() => protectedGateway.expectClaim({ ...fixture.expected, publicKeyPem: crypto.generateKeyPairSync("ed25519")
        .publicKey.export({ type: "spki", format: "pem" }) }), /job signing key changed/);
      assert.equal(await request(claimPath, wire("claim", {})), 409, "No claim may reach the backend before selection");
      protectedGateway.expectClaim(fixture.expected);
      assert.equal(await request(claimPath, wire("claim", { maxJobs: 2 })), 409);
      assert.equal(await request(claimPath, wire("claim", { maxJobs: 1 })), 200);
      const proof = protectedGateway.readOriginalClaim();
      assert.equal(await request(resultsPath, wire("result", { jobId: proof.jobId, claimId: proof.claimId })), 503);
      const issued = wire("evidence", JSON.parse(issuedFor(proof)).body);
      if (faultMode === "pre-send") {
        assert.equal(await request(resultsPath, issued), 503);
        assert.equal(readbacks.length, 1);
        assert.equal(commitReads, 0);
        assert.equal(protectedGateway.readFirstIssuedRefusal().claimId, proof.claimId);
        assert.throws(() => protectedGateway.readFirstAcknowledgementLoss(), /unavailable/);
      } else {
        await assert.rejects(request(resultsPath, issued), { code: "ECONNRESET" });
        assert.deepEqual(readbacks[1], { route: resultsPath, raw: issued });
        assert.equal(commitReads, 1);
        if (faultMode === "unproved-commit") {
          assert.equal(protectedGateway.claimSignal.aborted, true);
          assert.throws(() => protectedGateway.restoreDelivery(), /not proved/);
        } else {
          const loss = protectedGateway.readFirstAcknowledgementLoss();
          assert.equal(loss.claimId, proof.claimId);
          assert.ok(loss.acknowledgementLostAtUnixMs >= loss.commitObservedAtUnixMs);
          assert.throws(() => protectedGateway.readFirstIssuedRefusal(), /unavailable/);
          assert.equal(await request(resultsPath, issued), 503);
          assert.equal(readbacks.length, 2, "Retries must stay parked until restoration");
        }
      }
    } finally { await protectedGateway.close(); }
  }

  const marker = "a".repeat(64);
  const { readAcmeResultApproval } = require("../infra/certops-adcs/store-acme-result-controller.cjs");
  const { renderProofOnlyIngress } = require("../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");
  const stock = Buffer.from([
    "server {", "  listen 10.64.0.6:443 ssl;", "  ssl_certificate /etc/ttqualification/api.pem;",
    "  ssl_certificate_key /etc/ttqualification/api.key;", "  location / {",
    "    proxy_pass http://127.0.0.1:4000;", "  }", "}", "",
  ].join("\n"));
  const hash = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
  const pem = key => key.export({ type: "spki", format: "pem" });
  const approver = crypto.generateKeyPairSync("ed25519"), native = crypto.generateKeyPairSync("ed25519");
  const preparedReview = scope(serverCertificate, { registrationDigest: marker, prepareWorkflowSha: "1".repeat(40) });
  const preparedFacts = JSON.parse(preparedReview.preparedBytes);
  const expectedReplay = { workspaceId: fixture.expected.workspaceId, agentRowId: fixture.expected.agentRowId,
    wireAgentId: fixture.expected.agentId, candidateArchiveSha256: marker };
  const originalDrainage = { approvalBinding: { retentionSha256: marker }, readQuiesced() {} };
  const approvalRecord = Buffer.from(JSON.stringify({
    schema: "certops-acme-store-result-ingress-v1", apiOrigin: "https://10.64.0.6", phase: postSave,
    faultMode: "committed-ack-loss", claimRoute: fixture.claimRoute, memberVmId,
    preparationSha256: preparedFacts.preparationDigest, preparedBytesSha256: preparedReview.preparedSha256,
    controllerTlsCertificateSha256: preparedFacts.controllerTlsCertificateSha256, expiresAt: preparedFacts.expiresAt,
    replay: expectedReplay, claimFence: { databaseSha256: marker, actorUserId: 1 },
    nativeDrainageSpkiSha256: hash(native.publicKey.export({ format: "der", type: "spki" })),
    originalDrainage: originalDrainage.approvalBinding, acmeMemberAddress: "10.64.0.7", signingKeySpkiSha256,
    stockConfigurationSha256: hash(stock), upstreamPort: backend.address().port,
  }));
  const approvalInput = {
    approval: { receiptBase64: approvalRecord.toString("base64"),
      signatureBase64: crypto.sign(null, approvalRecord, approver.privateKey).toString("base64") },
    ...preparedReview, controllerCertificate: serverCertificate.cert, approvalPublicKey: pem(approver.publicKey),
    nativePublicKey: pem(native.publicKey), originalDrainage, expectedReplay, phase: postSave,
    faultMode: "committed-ack-loss", claimRoute: fixture.claimRoute,
  };
  const { approved, approvalSha256 } = readAcmeResultApproval(approvalInput);
  const { bindAcmeResultRole, readAcmeResultRoleReview, verifyAcmeResultRoleControllerBinding } =
    require("../infra/certops-adcs/store-acme-result-role.cjs");
  const { connectAcmeResultRole, listenAcmeResultRole } = require("../infra/certops-adcs/store-acme-result-role-wire.cjs");
  const member = makeCertificate("member", "IP:127.0.0.1");
  const memberLeafSha256 = hash(new crypto.X509Certificate(member.cert).raw);
  const transportReviewer = crypto.generateKeyPairSync("ed25519");
  const document = { schema: "certops-acme-store-result-role-v1", endpoint: "tls://10.64.0.6:3445",
    memberAddress: approved.acmeMemberAddress, memberLeafSha256, ingressApprovalSha256: approvalSha256,
    phase: postSave, faultMode: "committed-ack-loss", claimRoute: fixture.claimRoute, preparedIdentity: {
      origin: "https://10.64.0.6", memberVmId, preparationSha256: preparedFacts.preparationDigest,
      controllerTlsCertificateSha256: preparedFacts.controllerTlsCertificateSha256, expiresUnixMs: Date.parse(preparedFacts.expiresAt),
    } };
  const reviewerPublicKey = pem(transportReviewer.publicKey);
  const reviewerSpkiSha256 = hash(transportReviewer.publicKey.export({ format: "der", type: "spki" }));
  function roleReview(changes = {}) {
    const receipt = Buffer.from(JSON.stringify({ ...document, ...changes }));
    return { reviewerPublicKey, reviewerSpkiSha256, identity: serverCertificate, review: { receiptBase64: receipt.toString("base64"),
      signatureBase64: crypto.sign(null, receipt, transportReviewer.privateKey).toString("base64") } };
  }
  const reviewInput = roleReview();
  const reviewed = verifyAcmeResultRoleControllerBinding(reviewInput, approvalInput);
  assert.throws(() => readAcmeResultRoleReview({ ...reviewInput, reviewerSpkiSha256: marker }), /reviewer pin changed/);
  for (const change of [{ faultMode: "pre-send" }, { claimRoute: { ...document.claimRoute, caDirectory: "https://127.0.0.1:14444/dir" } },
    { ingressApprovalSha256: marker }]) {
    assert.throws(() => readAcmeResultRoleReview({ ...reviewInput, review: { ...reviewInput.review,
      receiptBase64: Buffer.from(JSON.stringify({ ...document, ...change })).toString("base64") } }), /Untrusted Store review/);
    assert.throws(() => verifyAcmeResultRoleControllerBinding(roleReview(change), approvalInput), /original run|another ingress approval/);
  }
  assert.throws(() => readAcmeResultApproval({ ...approvalInput, faultMode: "pre-send" }), /original run/);
  assert.throws(() => readAcmeResultApproval({ ...approvalInput, controllerCertificate: replacedCertificate.cert }));
  assert.throws(() => readAcmeResultApproval({ ...approvalInput, nativePublicKey: approvalInput.approvalPublicKey }), /independent/);
  const rendered = renderProofOnlyIngress(stock, { gatewayPort: 42001, upstreamPort: approved.upstreamPort,
    approvalSha256, acmeMemberAddress: approved.acmeMemberAddress }).toString();
  assert.deepEqual([...rendered.matchAll(/location = ([^ ]+) /g)].map(match => match[1]),
    [claimPath, resultsPath, claimPath, resultsPath]);
  assert.equal(rendered.match(/proxy_next_upstream off;/g).length, 2);
  assert.equal(rendered.match(/\$remote_addr != 10\.64\.0\.7/g).length, 2);
  assert.equal(rendered.match(/listen 10\.64\.0\.6:443/g).length, 1);
  const managed = await startAcmeStoreIssuedEvidenceOutage({
    ...optionsProtected, upstreamUrl: `https://10.64.0.6:${backend.address().port}`, faultMode: "committed-ack-loss",
    ingress: { nginx: true, origin: "https://10.64.0.6", memberAddress: "10.64.0.7", approvalSha256: marker,
      certificatePem: serverCertificate.cert, signingKeySpkiSha256, signal: scopeSignal },
    async readIssuedCommit({ evidenceSha256, ...identity }) {
      assert.equal(evidenceSha256, crypto.createHash("sha256").update(readbacks.at(-1).raw).digest("hex"));
      return { ...identity, state: "issued", commitObservedAtUnixMs: Date.now() };
    },
  });
  t.after(() => managed.close());
  const local = (route, bytes, headers = {}) => new Promise((resolve, reject) => {
    const req = http.request({ hostname: "127.0.0.1", port: managed.gatewayPort, path: route, method: "POST", agent: false,
      headers: { host: "10.64.0.6", "content-length": bytes.length, ...headers } }, res => {
      res.resume();
      res.once("end", () => resolve(res.statusCode));
    });
    req.once("error", reject);
    req.end(bytes);
  });
  const provenProxy = { "x-tokentimer-acme-ingress": marker };
  assert.equal(managed.agentUrl, "https://10.64.0.6");
  assert.equal(await local(claimPath, wire("claim", {})), 404);
  assert.equal(await local(claimPath, wire("claim", {}), provenProxy), 409);
  let opens = 0;
  const roleListener = await listenAcmeResultRole({ host: "127.0.0.1", port: 0, memberAddress: "127.0.0.1",
    memberPin: memberLeafSha256, identity: { ...serverCertificate, ca: [member.cert, replacedCertificate.cert] },
    binding: reviewed.binding, signal: scopeSignal, open() { opens++; return bindAcmeResultRole(managed, reviewed); } });
  t.after(() => roleListener.close());
  const connectOptions = { host: "127.0.0.1", port: roleListener.port, localAddress: "127.0.0.1",
    controllerPin: document.preparedIdentity.controllerTlsCertificateSha256, binding: reviewed.binding, signal: scopeSignal };
  await assert.rejects(connectAcmeResultRole({ ...connectOptions, identity: { ...replacedCertificate, ca: serverCertificate.cert } }));
  assert.equal(opens, 0, "Even a trusted but unpinned member must not open the controller");
  const role = await connectAcmeResultRole({ ...connectOptions, identity: { ...member, ca: serverCertificate.cert } });
  t.after(() => role.close());
  assert.deepEqual(role.info, { agentUrl: managed.agentUrl, faultMode: reviewed.faultMode, preparedIdentity: managed.preparedIdentity });
  await role.invoke("expectClaim", fixture.expected);
  assert.equal(await local(claimPath + "?alias=true", wire("claim", {}), provenProxy), 404);
  assert.equal(await local("/api/v1/certops/agent/heartbeat", wire("heartbeat", {}), provenProxy), 404);
  assert.equal(await local(claimPath, wire("claim", {}), { ...provenProxy, host: "wrong.test" }), 404);
  assert.equal(await local(claimPath, wire("claim", {}), provenProxy), 200);
  const originalClaim = await role.invoke("readOriginalClaim");
  const issued = wire("evidence", JSON.parse(issuedFor(originalClaim)).body);
  await assert.rejects(local(resultsPath, issued, provenProxy), { code: "ECONNRESET" });
  const fault = await role.invoke("readFault");
  assert.deepEqual(fault.originalClaim, originalClaim);
  assert.equal(fault.transport.claimId, originalClaim.claimId);
  assert.equal(fault.transport.faultMode, "committed-ack-loss");
  assert.ok(fault.transport.acknowledgementLostAtUnixMs >= fault.transport.commitObservedAtUnixMs);
  assert.equal(await local(resultsPath, issued, provenProxy), 503);
  const jobId = crypto.randomUUID();
  await role.invoke("expectContinuation", { jobId });
  await role.invoke("restoreDelivery");
  backendClaim = claimBytes([fixture.continuation(jobId)]);
  assert.equal(await local(claimPath, wire("claim", {}), provenProxy), 200);
  const continuation = await role.invoke("readContinuationClaim");
  assert.equal(continuation.jobId, jobId);
  assert.equal(continuation.originalJobId, originalClaim.jobId);
  assert.equal(continuation.enrollmentId, originalClaim.enrollmentId);
  assert.notEqual(continuation.claimId, originalClaim.claimId);
  await role.close();
  await roleListener.done;
  assert.equal(managed.hasLiveResource(), false);

  const controllerIdentity = { ...serverCertificate, ca: member.cert };
  const memberIdentity = { ...member, ca: serverCertificate.cert };
  async function openLocal(open, signal = scopeSignal) {
    const listener = await listenAcmeResultRole({ host: "127.0.0.1", port: 0, memberAddress: "127.0.0.1",
      memberPin: memberLeafSha256, identity: controllerIdentity, binding: reviewed.binding, signal, open });
    t.after(() => listener.close().catch(() => {}));
    return { listener, connect: (options = {}) => connectAcmeResultRole({ ...connectOptions, port: listener.port,
      identity: memberIdentity, ...options }) };
  }

  await t.test("another controller or review cannot open ingress", async () => {
    const wrongPin = await openLocal(() => assert.fail("Unpinned controller must not receive an open"));
    await assert.rejects(wrongPin.connect({ controllerPin: marker }), /TLS pin changed/);
    await wrongPin.listener.close().catch(error => {
      assert.ok(error.errors.every(item => item.message === "Original ACME member channel closed"));
    });
    const wrongReview = await openLocal(() => assert.fail("Another review must not open ingress"));
    await assert.rejects(wrongReview.connect({ binding: marker }));
    await assert.rejects(wrongReview.listener.done, error => error.errors.some(item => /review binding changed/.test(item.message)));
  });

  await t.test("member cancellation during open cancels and drains controller startup", async () => {
    const memberStop = new AbortController();
    const starting = Promise.withResolvers();
    let drained = false;
    const fixtureRole = await openLocal(async signal => {
      starting.resolve();
      await require("node:events").once(signal, "abort");
      drained = true;
      signal.throwIfAborted();
    });
    const connected = fixtureRole.connect({ signal: memberStop.signal });
    await starting.promise;
    memberStop.abort();
    await assert.rejects(connected);
    await assert.rejects(fixtureRole.listener.done);
    assert.equal(drained, true);
  });

  await t.test("an unlisted role operation drains without executing another capability", async () => {
    let cleaned = false;
    const fixtureRole = await openLocal(() => bindAcmeResultRole({ ...role.info, claimSignal: scopeSignal,
      close() { cleaned = true; },
    }, reviewed));
    const client = await fixtureRole.connect();
    await assert.rejects(client.invoke("request", { route: "/arbitrary" }));
    await assert.rejects(fixtureRole.listener.done, error => error.errors.some(item => /outside the ACME result role/.test(item.message)));
    assert.equal(cleaned, true);
    assert.equal(client.signal.aborted, true);
  });

  await t.test("controller loss withdraws the member signal before restoration completes", async () => {
    const stop = new AbortController();
    const restoration = Promise.withResolvers();
    const cleanupStarted = Promise.withResolvers();
    const fixtureRole = await openLocal(signal => ({ info: role.info, signal, async close() {
      cleanupStarted.resolve();
      await restoration.promise;
    } }), stop.signal);
    const client = await fixtureRole.connect();
    try {
      stop.abort();
      await cleanupStarted.promise;
      if (!client.signal.aborted) await require("node:events").once(client.signal, "abort", { signal: AbortSignal.timeout(3000) });
      await assert.rejects(client.close(), /channel closed/);
    } finally { restoration.resolve(); }
    await assert.rejects(fixtureRole.listener.done, error => error.errors.some(item => /lease ended/.test(item.message)));
  });

  await t.test("a failed native restoration never acknowledges close", async () => {
    const fixtureRole = await openLocal(signal => ({ info: role.info, signal, close() { throw new Error("restoration witness missing"); } }));
    const client = await fixtureRole.connect();
    await assert.rejects(client.close(), /channel closed/);
    await assert.rejects(fixtureRole.listener.done, error => error.errors.some(item => /restoration witness missing/.test(item.message)));
  });
});
