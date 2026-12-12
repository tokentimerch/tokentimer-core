"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { createServer } = require("node:http");
const { mkdtemp, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { test } = require("node:test");
const { openProofOnlyRunnerPorts } = require("../infra/certops-adcs/store-proof-only-runner-ports.cjs");
const { proofOnlyFenceSha256 } = require("../infra/certops-adcs/store-proof-only-admission-fence.cjs");
const { verifyRetainedNativeBytes } = require("../tests/e2e/helpers/certops-adcs-store-ca-exports");

const digest = value => createHash("sha256").update(value).digest("hex");
const hex = digit => digit.repeat(64);
const guid = digit => `${digit.repeat(8)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(12)}`;
const pem = pair => pair.publicKey.export({ type: "spki", format: "pem" });

function config(roleDirectory) {
  const keys = Object.fromEntries(["approval", "native", "observation", "drainage", "ca"].map(name => [name, generateKeyPairSync("ed25519")]));
  const now = Date.now();
  const binding = { archiveSha256: hex("a"), collectorSha256: hex("b"), preparationSha256: hex("c"),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: now + 60000 };
  const receipt = Buffer.from("approved test scope");
  const payload = {
    roleDirectory, lifetime: AbortSignal.timeout(10000), observationCustodyPublicKey: pem(keys.observation),
    ingress: { nativePublicKey: pem(keys.native), approvalPublicKey: pem(keys.approval),
      approval: { receiptBase64: receipt.toString("base64") },
      prepared: { preparationDigest: binding.preparationSha256, memberVmId: guid("c") },
      replay: { candidateArchiveSha256: binding.archiveSha256, workspaceId: guid("b") },
      claimFence: { observationCustodySpkiSha256: digest(keys.observation.publicKey.export({ type: "spki", format: "der" })) } },
    caExport: { publicKey: pem(keys.ca), binding, auditBinding: { lifetimeId: "f".repeat(32) },
      campaign: { manifestSha256: hex("f"), caCertificateSha256: hex("1"), caVmId: guid("a"),
        subject: "certops-adcs-0123456789abcdef-store.example.test", notBeforeUnixMs: now, expiresUnixMs: binding.expiresUnixMs } },
    drainage: { publicKey: pem(keys.drainage), trace: { observationRunId: binding.observationRunId }, captureId: binding.captureId },
  };
  return { keys, payload, approvalSha256: digest(receipt) };
}

test("protected runner does not enter from an unmarked host", () => {
  const env = { ...process.env };
  delete env.CERTOPS_ADCS_DISPOSABLE_LAB;
  const result = spawnSync(process.execPath, [
    join(__dirname, "../infra/certops-adcs/run-store-proof-only-protected.cjs"), "not-a-role-input",
  ], { encoding: "utf8", env });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /^CERTOPS_STORE_PROOF_ONLY_PROTECTED_FAILED\s*$/);
});

test("proof-only protected ports reject merged authorities and mixed preparations", () => {
  const { payload } = config("/not-used");
  assert.throws(() => openProofOnlyRunnerPorts({ ...payload, drainage: { ...payload.drainage,
    publicKey: payload.observationCustodyPublicKey } }), /authorities must be distinct/);
  assert.throws(() => openProofOnlyRunnerPorts({ ...payload, drainage: { ...payload.drainage,
    captureId: "0".repeat(32) } }), /bind different runs/);
});

test("original role sockets keep observation custody separate and allow drain after cancellation",
  { skip: process.platform === "win32" ? "Requires Unix role sockets" : false }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "ttproof-"));
    const { keys, payload, approvalSha256 } = config(dir);
    const observed = [];
    const servers = [];
    const bytes = Buffer.from("test retained native bytes");
    async function listen(name, answer) {
      const server = createServer(async (req, res) => {
        try {
          const chunks = [];
          for await (const chunk of req) chunks.push(chunk);
          const { scope, input } = JSON.parse(Buffer.concat(chunks));
          assert.equal(scope.approvalSha256, approvalSha256);
          assert.equal(scope.observationRunId, payload.drainage.trace.observationRunId);
          observed.push([name, req.url]);
          const reply = answer(req.url, input);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(reply));
        } catch (error) {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: String(error) }));
        }
      });
      servers.push(server);
      await new Promise((resolve, reject) => server.once("error", reject).listen(join(dir, name + ".sock"), resolve));
    }
    try {
      await listen("witness", (route, input) => {
        if (route === "/arm") return { armedReceiptId: hex("1") };
        assert.equal(route, "/drain");
        assert.equal(input.fenceReceipt.auditId, "12");
        return { drainageFixture: true };
      });
      await listen("observation", (route, { receiptId, nonce, maxBytes }) => {
        assert.equal(route, "/reopen");
        assert.equal(receiptId, hex("1"));
        assert.equal(maxBytes, 512);
        const storeId = payload.ingress.claimFence.observationCustodySpkiSha256;
        const signature = sign(null, Buffer.from(JSON.stringify({ receiptId, storeId, nonce,
          contentSha256: digest(bytes) })), keys.observation.privateKey);
        return { bytes: bytes.toString("base64"), signature: signature.toString("base64") };
      });
      const ports = openProofOnlyRunnerPorts(payload);
      const active = new AbortController();
      const binding = { ...payload.ingress.replay, memberVmId: payload.ingress.prepared.memberVmId };
      await ports.withOriginalObserver(binding, async ({ armedReceiptId, waitForCompleteReceipt }) => {
        const nonce = hex("2");
        const reopened = await ports.nativeRetention.readBack({ receiptId: armedReceiptId, nonce, maxBytes: 512, signal: active.signal });
        verifyRetainedNativeBytes({ ...reopened, receiptId: armedReceiptId, nonce }, ports.caRetention);
        active.abort(new Error("test active run cancelled"));
        await assert.rejects(waitForCompleteReceipt(guid("b"), { jobId: guid("b") }), /test active run cancelled/);
      }, active.signal);
      const nonce = hex("3");
      const fenceReceipt = { approvalSha256, nonce, workspaceId: binding.workspaceId, auditId: "12" };
      assert.deepEqual(await ports.drainOriginal({ approvalSha256, nonce, fenceReceipt,
        claimFenceSha256: proofOnlyFenceSha256(fenceReceipt) },
        AbortSignal.timeout(5000)), { drainageFixture: true });
      assert.deepEqual(observed, [["witness", "/arm"], ["observation", "/reopen"], ["witness", "/drain"]]);
    } finally {
      await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
      await rm(dir, { recursive: true, force: true });
    }
  });
