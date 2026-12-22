"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { randomBytes, randomUUID } = require("node:crypto");
const { once } = require("node:events");
const { createServer } = require("node:http");
const path = require("node:path");
const { promisify } = require("node:util");

const run = promisify(execFile);

async function seedIntegrationCredential(client, admin, workspaceId) {
  const token = "ghp_" + randomBytes(24).toString("hex");
  const created = await admin.request(`/api/v1/workspaces/${workspaceId}/auto-sync`, "POST", {
    name: "Historical encrypted GitHub connection", provider: "github",
    credentials: { token }, frequency: "daily", cleanup_obsolete: false,
  });
  assert.equal(created.status, 201, "Historical integration settings could not save credentials");
  const id = created.body?.id;
  assert.ok(id, "Integration config did not return an ID");
  const { rows } = await client.query("SELECT credentials_encrypted FROM auto_sync_configs WHERE id=$1", [id]);
  const ciphertext = rows[0]?.credentials_encrypted;
  assert.ok(ciphertext && !ciphertext.includes(token), "Integration credential was not stored encrypted");
  return { id, workspaceId, token, ciphertext };
}

async function assertWorkerContinuity(directory, env, client, fixture, secret) {
  // The real worker must decrypt the historical ciphertext, but its scan and
  // import requests stay on loopback and never reach a live integration.
  const calls = [];
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://127.0.0.1");
      let data = "";
      for await (const chunk of req) data += chunk;
      const body = JSON.parse(data);
      const scan = url.pathname === "/api/v1/integrations/github/scan";
      const importRequest = url.pathname === "/api/v1/integrations/import";
      const accepted = req.method === "POST" && req.headers.authorization === `Bearer ${secret}` &&
        url.searchParams.get("workspace_id") === fixture.workspaceId &&
        ((scan && body.token === fixture.token) || (importRequest && body.scan_id === scanId));
      calls.push(accepted ? (scan ? "scan" : "import") : "unexpected");
      res.writeHead(accepted ? 200 : 403, { "content-type": "application/json" });
      res.end(JSON.stringify(scan ? { items: [], scan_id: scanId } : { scan_complete: true }));
    } catch { res.writeHead(400).end(); }
  });
  const scanId = randomUUID();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const runWithKey = async key => {
    await client.query("UPDATE auto_sync_configs SET next_sync_at=NOW()-interval '1 second' WHERE id=$1", [fixture.id]);
    let output;
    try {
      output = await run(process.execPath, [path.join(directory, "apps/worker/src/auto-sync-worker.js")], {
        cwd: directory, env: { ...env, SESSION_SECRET: key, API_URL: `http://127.0.0.1:${server.address().port}` },
        timeout: 20000,
      });
    } catch (error) {
      assert.fail(`Disposable auto-sync worker failed to exit successfully (${error.code || error.signal || "unknown"})`);
    }
    const { rows } = await client.query("SELECT credentials_encrypted,last_sync_status FROM auto_sync_configs WHERE id=$1", [fixture.id]);
    return { ...rows[0], decryptionFailure: (output.stdout + output.stderr).includes("Failed to decrypt auto-sync credentials") };
  };
  try {
    const wrong = await runWithKey(randomBytes(32).toString("hex"));
    assert.equal(calls.length, 0, "Worker dispatched with an incorrect encryption key");
    assert.equal(wrong.last_sync_status, "failed");
    assert.equal(wrong.decryptionFailure, true, "Worker did not diagnose the original ciphertext with a wrong key");
    const matching = await runWithKey(secret);
    assert.deepEqual(calls, ["scan", "import"], "Expected matching credentials at the loopback scan endpoint");
    assert.ok(matching.credentials_encrypted === fixture.ciphertext, "Stored integration ciphertext changed");
    assert.equal(matching.last_sync_status, "success");
    assert.equal(matching.decryptionFailure, false);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

module.exports = { seedIntegrationCredential, assertWorkerContinuity };
