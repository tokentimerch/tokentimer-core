"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createControlPlane, STATUS_PATH } = require("./windows-bundle-control-plane");
const { createProtocolClient } = require("../packages/agent/src/protocol");
const { buildEvidenceBody, buildEvidenceItem } = require("../packages/agent/src/evidence");

const TOKEN = "ttboot_acceptance_0123456789abcdef";
const FINGERPRINT = "ab".repeat(32);

async function start(t) {
  const { server } = createControlPlane({ bootstrapToken: TOKEN });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => { server.close(resolve); server.closeAllConnections(); }));
  const url = `http://127.0.0.1:${server.address().port}`;
  let credential = null;
  const client = createProtocolClient({
    serverUrl: url, agentId: "acceptance-agent", protocolVersion: "1.0.0",
    allowInsecureLocalHttp: true, getCredential: () => credential,
  });
  return {
    client,
    status: async () => (await fetch(url + STATUS_PATH)).json(),
    register: async (bootstrapToken) => {
      const result = await client.register({ bootstrapToken, bootstrapTokenId: "unknown", agentVersion: "0.23.0", nodeVersion: "v24.22.3" });
      credential = result.credential;
      return result;
    },
  };
}

test("the shipped agent client registers once, beats and reports a certificate", async (t) => {
  const plane = await start(t);
  await plane.register(TOKEN);
  await plane.client.heartbeat({ agentVersion: "0.23.0" });
  await plane.client.reportEvidence(buildEvidenceBody({
    jobId: null,
    evidenceItems: [buildEvidenceItem({
      eventType: "certificate.observed", observedAt: new Date().toISOString(), fingerprintSha256: FINGERPRINT,
      summary: "Observed certificate", metadata: [{ name: "locationKind", value: "windows_store" }],
    })],
  }));
  const status = await plane.status();
  assert.deepEqual(
    [status.registrations, status.rejected, status.heartbeats, status.agentId, status.nodeVersion, status.observedFingerprints],
    [1, 0, 1, "acceptance-agent", "v24.22.3", [FINGERPRINT]],
  );
  assert.equal(JSON.stringify(status).includes("ttagent_"), false, "The status must not expose the credential");
});

test("a second registration, a wrong token and an unknown credential are refused", async (t) => {
  const plane = await start(t);
  await assert.rejects(plane.client.heartbeat({ agentVersion: "0.23.0" }), /HTTP 401/);
  await assert.rejects(plane.register("ttboot_wrong_0123456789abcdef"), /HTTP 401/);
  await plane.register(TOKEN);
  await assert.rejects(plane.register(TOKEN), /HTTP 401/);
  assert.equal((await plane.status()).rejected, 3);
});

test("a bootstrap token is mandatory", () => {
  assert.throws(() => createControlPlane({ bootstrapToken: undefined }), /bootstrap token/);
});
